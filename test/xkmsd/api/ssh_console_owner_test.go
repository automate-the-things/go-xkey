//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// consoleOwnerTimeout bounds one `xkey ssh console` run, so a console
// that never sees the echoed "exit" fails the test instead of hanging it.
const consoleOwnerTimeout = 30 * time.Second

// TestXkeySSHConsoleNoKeyOwner drives `xkey ssh console` against the
// server over every remote transport with a user-scope key owned by the
// caller, generated with the caller's subject as --owner: a key write needs
// an explicit owner, and `keys generate` without --owner sends $USER, not
// the subject the server resolves for the client certificate. With no
// --key-owner the console resolves the caller's own key and opens a shell
// on a loopback echo target; with a foreign --key-owner the key lookup is
// refused as not found and no shell opens.
func TestXkeySSHConsoleNoKeyOwner(t *testing.T) {
	cfg := LoadTestConfig()
	bin := xkeyBinary(t)
	tlsCA := getEnv("KEYSTORE_TLS_CA", "/etc/xkms/certs/ca.crt")

	for _, proto := range RemoteProtocols() {
		proto := proto
		t.Run(string(proto), func(t *testing.T) {
			if !cfg.IsProtocolAvailable(t, proto) {
				t.Fatalf("server not available for protocol %s", proto)
			}
			serverURL := sshServerURL(cfg, proto)
			home := t.TempDir()
			keyName := "xkey-console-" + string(proto) + "-" + sshRunSuffix
			host, port, hostKey := startOwnerConsoleEcho(t)

			// The key is generated against the server under the caller's
			// own subject, the owner an omitted --key-owner resolves to.
			owner := sshOwner(t)
			if out, errOut, err := runXkeySSH(t, bin, serverURL, tlsCA, home,
				"keys", "generate", "--scope", "user", "--owner", owner, "--name", keyName, "--type", "ecdsa-p256"); err != nil {
				t.Fatalf("generate failed: %v\nstdout: %s\nstderr: %s", err, out, errOut)
			}
			t.Cleanup(func() {
				_, _, _ = runXkeySSH(t, bin, serverURL, tlsCA, home,
					"keys", "delete", "--scope", "user", "--owner", owner, "--name", keyName)
			})

			// A console against a server verifies the target's host key in
			// the local pin store, under "local" when no owner is given.
			if out, errOut, err := runXkeySSH(t, bin, "", "", home,
				"host-keys", "add", "--scope", "user", "--owner", "local",
				"--host", host, "--key", hostKey, "--source", "manual"); err != nil {
				t.Fatalf("pin host key failed: %v\nstdout: %s\nstderr: %s", err, out, errOut)
			}

			consoleArgs := []string{"console", "ittest@" + host,
				"--key", keyName, "--key-scope", "user", "--port", strconv.Itoa(port)}

			marker := "xkey-console-no-key-owner-" + string(proto) + "-" + sshRunSuffix
			out, errOut, err := runXkeySSHConsole(t, bin, serverURL, tlsCA, home,
				marker+"\nexit\n", consoleArgs...)
			if err != nil {
				t.Fatalf("console with no --key-owner failed: %v\nstdout: %s\nstderr: %s", err, out, errOut)
			}
			if !strings.Contains(out, marker) {
				t.Fatalf("console did not echo marker %q\nstdout: %s\nstderr: %s", marker, out, errOut)
			}

			foreign := "other-" + sshRunSuffix
			foreignMarker := "xkey-console-foreign-owner-" + string(proto) + "-" + sshRunSuffix
			out, errOut, err = runXkeySSHConsole(t, bin, serverURL, tlsCA, home,
				foreignMarker+"\nexit\n", append(consoleArgs, "--key-owner", foreign)...)
			if err == nil {
				t.Fatalf("console with foreign --key-owner %q succeeded\nstdout: %s\nstderr: %s", foreign, out, errOut)
			}
			if strings.Contains(out, foreignMarker) {
				t.Fatalf("console with foreign --key-owner echoed marker %q\nstdout: %s", foreignMarker, out)
			}
			if !strings.Contains(strings.ToLower(errOut), "not found") {
				t.Fatalf("console with foreign --key-owner: stderr lacks the not-found answer\nstderr: %s", errOut)
			}
		})
	}
}

// runXkeySSHConsole runs `xkey ssh <args>` like runXkeySSH, with stdin
// fed to the command and the run killed after consoleOwnerTimeout.
func runXkeySSHConsole(t *testing.T, bin, serverURL, tlsCA, home, stdin string, args ...string) (string, string, error) {
	t.Helper()
	full := append([]string{"ssh"}, args...)
	if serverURL != "" {
		full = append(full, "--server", serverURL)
		if tlsCA != "" && needsTLSScheme(serverURL) {
			full = append(full, "--tls-ca", tlsCA)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), consoleOwnerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, full...)
	cmd.Env = append(os.Environ(), "XKEY_HOME="+home, "USER=ittest", "LOGNAME=ittest")
	if cert, key := getEnv("KEYSTORE_TLS_CERT", ""), getEnv("KEYSTORE_TLS_KEY", ""); cert != "" && key != "" {
		cmd.Env = append(cmd.Env, "XKMSD_TLS_CERT="+cert, "XKMSD_TLS_KEY="+key)
	}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("xkey %s did not finish within %s\nstdout: %s\nstderr: %s",
			strings.Join(full, " "), consoleOwnerTimeout, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String(), err
}

// startOwnerConsoleEcho starts a loopback SSH server that accepts any
// client key, grants pty and shell requests and echoes the session until
// it reads "exit". It returns the host, port and the authorized-key form
// of its host key, generated for this test.
func startOwnerConsoleEcho(t *testing.T) (host string, port int, hostKey string) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	cfg := &gossh.ServerConfig{
		// Any client key is accepted: the test covers which key the
		// console resolves through the server, not target authorization.
		PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) {
			return &gossh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.Atoi(p)
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return // listener closed on cleanup
			}
			go serveOwnerConsoleEcho(conn, cfg)
		}
	}()
	return h, port, strings.TrimSpace(string(gossh.MarshalAuthorizedKey(hostSigner.PublicKey())))
}

func serveOwnerConsoleEcho(conn net.Conn, cfg *gossh.ServerConfig) {
	defer conn.Close()
	sc, chans, reqs, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go gossh.DiscardRequests(reqs)

	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(gossh.UnknownChannelType, "only session channels")
			continue
		}
		ch, requests, aerr := nc.Accept()
		if aerr != nil {
			continue
		}
		go func(ch gossh.Channel, in <-chan *gossh.Request) {
			for req := range in {
				switch req.Type {
				case "pty-req", "window-change", "env":
					_ = req.Reply(true, nil)
				case "shell":
					_ = req.Reply(true, nil)
					go ownerEchoUntilExit(ch)
				default:
					_ = req.Reply(false, nil)
				}
			}
		}(ch, requests)
	}
}

func ownerEchoUntilExit(ch gossh.Channel) {
	buf := make([]byte, 256)
	for {
		n, rerr := ch.Read(buf)
		if n > 0 {
			_, _ = ch.Write(buf[:n])
			if bytes.Contains(buf[:n], []byte("exit")) {
				_ = ch.Close()
				return
			}
		}
		if rerr != nil {
			_ = ch.Close()
			return
		}
	}
}
