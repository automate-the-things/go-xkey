// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build integration

package livepairing

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// xkmsdtest at go-xkms v0.67.0-alpha has no restart: calling Start again
// picks a new port and runs `xkmsd init` over a new data directory. daemon
// restarts the server Start set up by running the same binary with the
// config Start wrote, then unsealing it as Start does. Two values Start uses
// are unexported there, so they are repeated here:
//
//   - barrierPassphrase: go-xkms test/integration/xkmsdtest/xkmsdtest.go,
//     const barrierPassphrase, the passphrase Start gives `xkmsd init`.
//   - bootstrapCertPath: go-xkms test/integration/xkmsdtest/barrier.go,
//     func bootstrapCertPath, where xkmsd persists its bootstrap TLS
//     certificate under its datastore path.
const barrierPassphrase = "xkmsdtest-barrier-passphrase"

// bootstrapCertPath is where xkmsd persists its bootstrap TLS certificate
// under its datastore path data (xkmsdtest barrier.go).
func bootstrapCertPath(data string) string {
	return filepath.Join(data, "unified-tls", "cert.pem")
}

// startTimeout bounds each start-up step, as xkmsdtest's own startTimeout.
const startTimeout = 90 * time.Second

// daemon is an xkmsd that can be stopped and started again on the same data
// directory, config and address. The first process is the one
// xkmsdtest.Start runs; every later one is owned, and stopped, by daemon.
type daemon struct {
	// URL is the REST base URL; it is the same for every process.
	URL string
	// CAFile, AdminCert and AdminKey are the files xkmsdtest.Start left.
	CAFile, AdminCert, AdminKey string
	// Dir is the server's work directory, Data its data directory.
	Dir, Data string

	bin, config string
	// first is the server xkmsdtest.Start runs; firstStopped is set once
	// it has been closed.
	first        *xkmsdtest.Server
	firstStopped bool
	// proc is the process daemon started last, nil before the first restart.
	proc *process
}

// process is an xkmsd process daemon started.
type process struct {
	cmd    *exec.Cmd
	exited chan struct{}
	err    error
}

// startDaemon starts xkmsd at bin over a new data directory under dir
// through xkmsdtest.Start (REST over TLS).
func startDaemon(bin, dir string) (*daemon, error) {
	srv, err := xkmsdtest.Start(bin, dir)
	if err != nil {
		return nil, err
	}
	return &daemon{
		URL: srv.URL, CAFile: srv.CAFile, AdminCert: srv.AdminCert, AdminKey: srv.AdminKey,
		Dir: srv.Dir, Data: srv.Data,
		bin: bin, config: filepath.Join(srv.Dir, "xkmsd.yaml"),
		first: srv,
	}, nil
}

// Running reports whether an xkmsd process of this daemon is running.
func (d *daemon) Running() bool {
	if d.proc != nil {
		select {
		case <-d.proc.exited:
			return false
		default:
			return true
		}
	}
	return !d.firstStopped
}

// PID returns the process id of the running xkmsd.
func (d *daemon) PID() (int, error) {
	if !d.Running() {
		return 0, errors.New("xkmsd is not running")
	}
	if d.proc != nil {
		return d.proc.cmd.Process.Pid, nil
	}
	// xkmsdtest.Server keeps its process unexported: find it by the
	// command line Start ran it with.
	pids, err := findPIDs(d.bin, d.config)
	if err != nil {
		return 0, err
	}
	if len(pids) != 1 {
		return 0, fmt.Errorf("want one xkmsd process running %s -config %s, found %v", d.bin, d.config, pids)
	}
	return pids[0], nil
}

// Stop stops the running xkmsd and waits until it has exited.
func (d *daemon) Stop() error {
	if !d.Running() {
		return errors.New("xkmsd is not running")
	}
	if d.proc != nil {
		return d.proc.stop()
	}
	d.firstStopped = true
	return d.first.Close()
}

// Start runs xkmsd again with the config xkmsdtest.Start wrote, so it serves
// the same data directory on the same address, unseals its barrier through
// the sealed window as xkmsdtest.Start does, and waits until it serves the
// admin. A failed step stops the new process.
func (d *daemon) Start() error {
	if d.Running() {
		return errors.New("xkmsd is already running")
	}
	logFile, err := os.OpenFile(filepath.Join(d.Dir, "xkmsd.log"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(logFile, "\n--- livepairing: restart xkmsd at %s ---\n", time.Now().UTC().Format(time.RFC3339)); err != nil {
		return errors.Join(err, logFile.Close())
	}
	cmd := exec.Command(d.bin, "-config", d.config)
	cmd.Dir = d.Dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return errors.Join(err, logFile.Close())
	}
	p := &process{cmd: cmd, exited: make(chan struct{})}
	go func() {
		p.err = cmd.Wait()
		_ = logFile.Close()
		close(p.exited)
	}()
	d.proc = p

	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	go func() {
		select {
		case <-p.exited:
			cancel()
		case <-ctx.Done():
		}
	}()
	steps := []struct {
		name string
		run  func() error
	}{
		{"unseal the restarted barrier through the sealed window", func() error {
			client, err := xkmsdtest.SealedWindowClient(ctx, bootstrapCertPath(d.Data))
			if err != nil {
				return err
			}
			return xkmsdtest.OpenBarrier(ctx, client, d.URL, []byte(barrierPassphrase))
		}},
		{"wait for the restarted server to serve the admin", func() error { return d.waitHealthy(ctx) }},
	}
	for _, step := range steps {
		if err := step.run(); err != nil {
			select {
			case <-p.exited:
				err = errors.Join(xkmsdtest.ErrExited, p.err, err)
			default:
			}
			stepErr := &xkmsdtest.StepError{Step: step.name, Err: err, Log: d.LogTail(40)}
			return errors.Join(stepErr, p.stop())
		}
	}
	return nil
}

// Restart stops the running xkmsd and starts it again on the same data and
// address.
func (d *daemon) Restart() error {
	if err := d.Stop(); err != nil {
		return fmt.Errorf("stop xkmsd: %w", err)
	}
	return d.Start()
}

// Close stops xkmsd if it runs.
func (d *daemon) Close() error {
	if !d.Running() {
		return nil
	}
	return d.Stop()
}

// LogTail returns the last n lines of the server log, which every process
// of the daemon writes.
func (d *daemon) LogTail(n int) string {
	return d.first.LogTail(n)
}

// AdminClient returns an HTTPS client that trusts the server's CA and
// presents the first-boot admin credential.
func (d *daemon) AdminClient() (*http.Client, error) {
	return d.first.HTTPClient(d.AdminCert, d.AdminKey)
}

// ServerCert returns the leaf certificate the server presents on its REST
// address, verified against the CA bundle xkmsdtest.Start fetched.
func (d *daemon) ServerCert() (*x509.Certificate, error) {
	roots, err := d.first.RootCAs()
	if err != nil {
		return nil, err
	}
	addr, err := d.restAddr()
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		RootCAs:    roots,
		ServerName: xkmsdtest.RelyingParty,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		return nil, err
	}
	certs := conn.ConnectionState().PeerCertificates
	if err := conn.Close(); err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	return certs[0], nil
}

// restAddr is the loopback address of the REST listener.
func (d *daemon) restAddr() (string, error) {
	u, err := url.Parse(d.URL)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort("127.0.0.1", u.Port()), nil
}

// waitHealthy polls GET /health as the admin until the server answers 200.
func (d *daemon) waitHealthy(ctx context.Context) error {
	client, err := d.AdminClient()
	if err != nil {
		return err
	}
	var last error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL+"/health", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = &xkmsdtest.StatusError{URL: req.URL.String(), Code: resp.StatusCode}
		}
		last = err
		select {
		case <-ctx.Done():
			return errors.Join(xkmsdtest.ErrTimeout, last)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// stop sends SIGTERM and waits for the process to exit, killing it after
// 30 s, as xkmsdtest.Server.Close does.
func (p *process) stop() error {
	select {
	case <-p.exited:
		return nil
	default:
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	select {
	case <-p.exited:
		return nil
	case <-time.After(30 * time.Second):
		if err := p.cmd.Process.Kill(); err != nil {
			return err
		}
		<-p.exited
		return nil
	}
}

// findPIDs returns the ids of the processes whose command line is exactly
// bin -config config, from /proc.
func findPIDs(bin, config string) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	want := []byte(bin + "\x00-config\x00" + config + "\x00")
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			// The process exited, or is not ours to read.
			continue
		}
		if bytes.Equal(cmdline, want) {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}
