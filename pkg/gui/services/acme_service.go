// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package services

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"golang.org/x/crypto/acme"
)

// ACMEConnection names the ACME server and the account key file. The GUI
// passes paths only; the key never crosses the binding.
type ACMEConnection struct {
	DirectoryURL     string   `json:"directoryUrl"`
	AccountKeyPath   string   `json:"accountKeyPath"`
	TrustedRootPaths []string `json:"trustedRootPaths"`
	SystemRoots      bool     `json:"systemRoots"`
	// EABKeyID and EABHMACKeyPath name the external account binding a
	// server that requires one issued: the key ID and the file holding the
	// base64url HMAC key (the view handles the path, never the key).
	EABKeyID       string `json:"eabKeyId,omitempty"`
	EABHMACKeyPath string `json:"eabHmacKeyPath,omitempty"`
}

// ACMEAccountInfo is the account as the server reports it.
type ACMEAccountInfo struct {
	URI      string   `json:"uri"`
	Status   string   `json:"status"`
	Contacts []string `json:"contacts"`
}

// ACMERenewRequest names the certificate to renew and the identifier to
// authorize, as xkey acme renew takes them.
type ACMERenewRequest struct {
	CertPath  string `json:"certPath"`
	Domain    string `json:"domain"`
	AuthzType string `json:"authzType"`
	Challenge string `json:"challenge"`
	CSRPath   string `json:"csrPath"`
	// HTTPAddr is where an http-01 token is served (DefaultACMEHTTP01Addr
	// when empty).
	HTTPAddr string `json:"httpAddr"`
	// TimeoutSeconds bounds the whole renewal (ACMEDefaultRenewTimeout when 0).
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

// ACMEEnrollRequest names the device challenge and its listener for
// EnrollDevice and EndorseDevice. Zero Port and TimeoutSeconds take the
// client defaults.
type ACMEEnrollRequest struct {
	Challenge      string `json:"challenge"`
	IPAddress      string `json:"ipAddress"`
	Port           int    `json:"port"`
	ListenHost     string `json:"listenHost"`
	CommonName     string `json:"commonName"`
	TimeoutSeconds int    `json:"timeoutSeconds"`
}

// ACMEEnrollmentInfo is the PEM view of an enrollment result: certificates
// only, never key material.
type ACMEEnrollmentInfo struct {
	// Role is the role of CertificatePEM: idevid, ek or attested.
	Role string `json:"role"`
	// Label is the display name of Role.
	Label          string `json:"label"`
	CertificatePEM string `json:"certificatePem"`
	IAKPEM         string `json:"iakPem"`
	ChainPEM       string `json:"chainPem"`
}

// ACMEService is the Wails-bound ACME client of the GUI: a thin caller of
// the sdk/go ACME client, sharing NewACMEClient with the xkey acme CLI.
type ACMEService struct {
	ctx       context.Context
	log       *slog.Logger
	newClient func(ACMEClientOptions) (ACMEClient, error)
	tpmSource func() (sdkacme.ACMETPMModule, func(), error)

	// opMu guards opCtx, opCancel and shut. Every operation runs under
	// opCtx, which ShutdownACMEService cancels, and is counted in ops until it returns.
	opMu     sync.Mutex
	opCtx    context.Context
	opCancel context.CancelFunc
	shut     bool
	ops      sync.WaitGroup
}

// ErrACMEShutDown is returned by an ACME operation started after
// ShutdownACMEService.
var ErrACMEShutDown = errors.New("acme: the service is shut down")

// NewACMEService returns a service that builds sdk/go ACME clients.
func NewACMEService() *ACMEService {
	return &ACMEService{
		log:       slog.Default().With("service", "acme"),
		newClient: NewACMEClient,
	}
}

// SetContext sets the Wails runtime context.
func (s *ACMEService) SetContext(ctx context.Context) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.ctx = ctx
	if s.opCtx != nil && !s.shut {
		s.opCancel()
		s.opCtx, s.opCancel = nil, nil
	}
}

// SetTPMSource sets the TPM that EnrollDevice and EndorseDevice use: fn
// returns the module and a release func. app.go wires it to the shared
// TPMAccessor through NewACMETPMSource, so the GUI never opens a second TPM.
func (s *ACMEService) SetTPMSource(fn func() (sdkacme.ACMETPMModule, func(), error)) {
	s.tpmSource = fn
}

func (s *ACMEService) context() context.Context {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.contextLocked()
}

func (s *ACMEService) contextLocked() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// opContext is the context of the operations in flight: the Wails runtime
// context, cancelled by ShutdownACMEService.
func (s *ACMEService) opContext() context.Context {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.opContextLocked()
}

func (s *ACMEService) opContextLocked() context.Context {
	if s.opCtx == nil {
		s.opCtx, s.opCancel = context.WithCancel(s.contextLocked())
	}
	return s.opCtx
}

// begin counts an operation in flight until the returned end runs; after
// ShutdownACMEService it refuses with ErrACMEShutDown.
func (s *ACMEService) begin() (end func(), err error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.shut {
		return nil, ErrACMEShutDown
	}
	s.opContextLocked()
	s.ops.Add(1)
	return s.ops.Done, nil
}

// ShutdownACMEService refuses new operations of s, cancels those in flight
// and waits for them to return, at most timeout; past it, it returns an
// error wrapping context.DeadlineExceeded. The GUI calls it before the TPM
// closes, so no enrollment sees the TPM close under it. It is a package
// function, not a method: Wails binds every exported method of
// ACMEService, and a package function is never a binding, so the frontend
// cannot shut the service down.
func ShutdownACMEService(s *ACMEService, timeout time.Duration) error {
	return s.shutdown(timeout)
}

// shutdown is ShutdownACMEService.
func (s *ACMEService) shutdown(timeout time.Duration) error {
	s.opMu.Lock()
	s.shut = true
	s.opContextLocked()
	s.opCancel()
	s.opMu.Unlock()

	drained := make(chan struct{})
	go func() {
		s.ops.Wait()
		close(drained)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-drained:
		return nil
	case <-timer.C:
		return fmt.Errorf("acme: operations still running after %s: %w", timeout, context.DeadlineExceeded)
	}
}

// recoverPanic converts a panic in a Wails-bound method into an error.
func (s *ACMEService) recoverPanic(method string, retErr *error) {
	if r := recover(); r != nil {
		s.log.Error("panic in "+method, "recover", r)
		*retErr = &MessageError{Msg: fmt.Sprintf("acme_service: panic in %s: %v", method, r)}
	}
}

// withClient counts an operation with begin and runs runClient under it.
func (s *ACMEService) withClient(conn ACMEConnection, contact string, fn func(ACMEClient) error) error {
	end, err := s.begin()
	if err != nil {
		return err
	}
	defer end()
	return s.runClient(conn, contact, fn)
}

// runClient validates conn, loads the account key and trusted roots,
// builds a client, runs fn and closes the client. The caller holds an
// operation from begin for the whole call.
func (s *ACMEService) runClient(conn ACMEConnection, contact string, fn func(ACMEClient) error) (err error) {
	if conn.DirectoryURL == "" {
		return errors.New("acme: directory URL is required")
	}
	if conn.AccountKeyPath == "" {
		return errors.New("acme: account key path is required")
	}
	eabKID, eabKey, err := LoadACMEEAB(conn.EABKeyID, conn.EABHMACKeyPath, "the EAB key ID", "the EAB HMAC key file")
	if err != nil {
		return err
	}
	// The key is zeroed on every return from here: a load error below, a
	// client that cannot be built, and fn's error or success.
	defer secure.Wipe(eabKey)
	signer, err := LoadACMEAccountKey(conn.AccountKeyPath)
	if err != nil {
		return err
	}
	roots := make([]string, 0, len(conn.TrustedRootPaths))
	for _, path := range conn.TrustedRootPaths {
		data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
		if err != nil {
			return fmt.Errorf("acme: trusted root %s: %w", path, err)
		}
		roots = append(roots, string(data))
	}
	client, err := s.newClient(ACMEClientOptions{
		DirectoryURL: conn.DirectoryURL,
		Contact:      strings.TrimPrefix(contact, "mailto:"),
		Signer:       signer,
		TrustedRoots: roots,
		SystemRoots:  conn.SystemRoots,
		Logger:       s.log,
		EABKeyID:     eabKID,
		EABHMACKey:   eabKey,
	})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := client.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("acme: close client: %w", cerr)
		}
	}()
	return fn(client)
}

func acmeAccountInfo(a *acme.Account) *ACMEAccountInfo {
	if a == nil {
		return nil
	}
	return &ACMEAccountInfo{URI: a.URI, Status: a.Status, Contacts: a.Contact}
}

// ACMERenewInputsMissing reports, as one input error, the renew inputs the
// acme client's CertificateRequest.Validate would reject: the client supplies
// no default challenge type and cannot derive a CSR from the old certificate.
// challengeName and csrName are how the front end names the two inputs.
func ACMERenewInputsMissing(challenge, csrPath, challengeName, csrName string) error {
	var missing []string
	if challenge == "" {
		missing = append(missing, challengeName)
	}
	if csrPath == "" {
		missing = append(missing, csrName)
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("acme: renew needs %s", strings.Join(missing, " and "))
}

// DefaultACMEHTTP01Addr is where renewal serves an http-01 token when no
// address is given: port 80 on every interface, where the CA fetches it.
const DefaultACMEHTTP01Addr = ":80"

// SetACMERenewSolver picks the challenge solver of a renewal, shared by the
// GUI and the xkey acme renew command. For http-01 it sets only
// req.HTTP01Addr (DefaultACMEHTTP01Addr when httpAddr is empty); the ACME
// client serves the key authorization there and stops once the
// authorization is done. xkey has no DNS provider, so dns-01, like any other
// challenge without a solver, is an error.
func SetACMERenewSolver(req *sdkacme.ACMECertificateRequest, httpAddr string) error {
	switch req.ChallengeType {
	case "http-01":
	case "dns-01":
		return errors.New("acme: renew: dns-01 needs a DNS provider and xkey has none configured; use http-01")
	default:
		return fmt.Errorf("acme: renew: no solver for challenge %q; use http-01", req.ChallengeType)
	}
	if httpAddr == "" {
		httpAddr = DefaultACMEHTTP01Addr
	}
	req.HTTP01Addr = httpAddr
	return nil
}

// ACMEDefaultEnrollTimeout is the acme client's own default for
// ACMEEnrollmentConfig.Timeout (pkg/acme/client/enrollment.go).
const ACMEDefaultEnrollTimeout = 30 * time.Second

// ACMEEnrollContext bounds a whole enrollment by its timeout, or by the
// client's default when timeout is 0. The client only defaults the config
// field; x/crypto acme polls a pending authorization or order until the
// context ends, so without this deadline a stalled enrollment never returns
// and the GUI keeps the TPM accessor for the whole wait.
func ACMEEnrollContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = ACMEDefaultEnrollTimeout
	}
	return context.WithTimeout(parent, timeout)
}

// ACMEDefaultRenewTimeout bounds a renewal whose caller names no timeout.
const ACMEDefaultRenewTimeout = 2 * time.Minute

// ACMERenewContext bounds a whole renewal by its timeout, or by
// ACMEDefaultRenewTimeout when timeout is 0, so a pending authorization
// cannot keep the http-01 listener bound indefinitely.
func ACMERenewContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = ACMEDefaultRenewTimeout
	}
	return context.WithTimeout(parent, timeout)
}

// ACMEMaxTimeoutSeconds caps the timeout the GUI accepts for an enrollment,
// endorsement or renewal: the operation holds the TPM (or the http-01
// listener) for that long, and shutdown cancels it rather than waiting.
const ACMEMaxTimeoutSeconds = 600

// checkACMETimeout refuses a GUI timeout below zero or above
// ACMEMaxTimeoutSeconds; zero takes the operation's default.
func checkACMETimeout(op string, seconds int) error {
	if seconds < 0 {
		return fmt.Errorf("acme: %s: timeout must not be negative", op)
	}
	if seconds > ACMEMaxTimeoutSeconds {
		return fmt.Errorf("acme: %s: timeout must be at most %d seconds", op, ACMEMaxTimeoutSeconds)
	}
	return nil
}

// RegisterAccount registers the account key with the server, or finds the
// existing account, with an optional contact email.
func (s *ACMEService) RegisterAccount(conn ACMEConnection, contact string) (info *ACMEAccountInfo, err error) {
	defer s.recoverPanic("RegisterAccount", &err)
	err = s.withClient(conn, contact, func(c ACMEClient) error {
		account, err := c.RegisterAccount()
		if err != nil {
			return fmt.Errorf("acme: register account: %w", err)
		}
		info = acmeAccountInfo(account)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// UpdateAccount replaces the account contacts.
func (s *ACMEService) UpdateAccount(conn ACMEConnection, contacts []string) (info *ACMEAccountInfo, err error) {
	defer s.recoverPanic("UpdateAccount", &err)
	err = s.withClient(conn, "", func(c ACMEClient) error {
		account, err := c.UpdateAccount(s.opContext(), contacts)
		if err != nil {
			return fmt.Errorf("acme: update account: %w", err)
		}
		info = acmeAccountInfo(account)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// DeactivateAccount deactivates the account for good; it refuses unless
// confirm is set, as the CLI refuses without --yes.
func (s *ACMEService) DeactivateAccount(conn ACMEConnection, confirm bool) (err error) {
	defer s.recoverPanic("DeactivateAccount", &err)
	if !confirm {
		return errors.New("acme: deactivation is permanent; confirm it to proceed")
	}
	return s.withClient(conn, "", func(c ACMEClient) error {
		if err := c.DeactivateAccount(s.opContext()); err != nil {
			return fmt.Errorf("acme: deactivate account: %w", err)
		}
		return nil
	})
}

// RevokeCertificate revokes the PEM certificate at certPath with an
// RFC 5280 reason name or number.
func (s *ACMEService) RevokeCertificate(conn ACMEConnection, certPath, reason string) (err error) {
	defer s.recoverPanic("RevokeCertificate", &err)
	if reason == "" {
		reason = "unspecified"
	}
	code, err := ParseACMERevocationReason(reason)
	if err != nil {
		return err
	}
	cert, err := LoadCertificatePEM(certPath)
	if err != nil {
		return err
	}
	return s.withClient(conn, "", func(c ACMEClient) error {
		if err := c.RevokeCertificate(s.opContext(), cert, code); err != nil {
			return fmt.Errorf("acme: revoke certificate: %w", err)
		}
		return nil
	})
}

// RenewCertificate requests a new certificate for the identifier of the
// certificate at req.CertPath and returns it as PEM. No key material is
// returned.
func (s *ACMEService) RenewCertificate(conn ACMEConnection, req ACMERenewRequest) (out string, err error) {
	defer s.recoverPanic("RenewCertificate", &err)
	if req.CertPath == "" {
		return "", errors.New("acme: renew needs a certificate path")
	}
	if req.Domain == "" {
		return "", errors.New("acme: renew needs a domain")
	}
	if err := ACMERenewInputsMissing(req.Challenge, req.CSRPath, "a challenge type", "a CSR"); err != nil {
		return "", err
	}
	if err := checkACMETimeout("renew", req.TimeoutSeconds); err != nil {
		return "", err
	}
	oldCert, err := LoadCertificatePEM(req.CertPath)
	if err != nil {
		return "", err
	}
	authzType := req.AuthzType
	if authzType == "" {
		authzType = "dns"
	}
	certReq := &sdkacme.ACMECertificateRequest{
		AuthzType:     authzType,
		AuthzValue:    req.Domain,
		ChallengeType: req.Challenge,
	}
	if certReq.CSR, err = LoadACMECSR(req.CSRPath); err != nil {
		return "", err
	}
	if err := certReq.Validate(); err != nil {
		return "", fmt.Errorf("acme: renew: %w", err)
	}
	if err := SetACMERenewSolver(certReq, req.HTTPAddr); err != nil {
		return "", err
	}
	err = s.withClient(conn, "", func(c ACMEClient) error {
		ctx, cancel := ACMERenewContext(s.opContext(), time.Duration(req.TimeoutSeconds)*time.Second)
		defer cancel()
		cert, err := c.RenewCertificate(ctx, oldCert, certReq)
		if err != nil {
			return fmt.Errorf("acme: renew certificate: %w", err)
		}
		if cert == nil {
			return errors.New("acme: renew certificate: server returned no certificate")
		}
		out = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

// EnrollDevice runs a device enrollment challenge (enroll-01, endorse-01 or
// device-attest-01; empty means enroll-01) on the GUI's shared TPM and
// returns the issued certificates as PEM. No key material is returned.
func (s *ACMEService) EnrollDevice(conn ACMEConnection, req ACMEEnrollRequest) (info *ACMEEnrollmentInfo, err error) {
	defer s.recoverPanic("EnrollDevice", &err)
	if req.Challenge == "" {
		req.Challenge = sdkacme.ACMEChallengeTypeEnroll01
	}
	err = s.withDeviceTPM(conn, req, "enroll", func(c ACMEClient, cfg *sdkacme.ACMEEnrollmentConfig) error {
		ctx, cancel := ACMEEnrollContext(s.opContext(), cfg.Timeout)
		defer cancel()
		res, err := RunACMEEnrollment(ctx, c, req.Challenge, cfg)
		if err != nil {
			return err
		}
		info = &ACMEEnrollmentInfo{
			Role:           string(res.Role),
			Label:          res.Role.Label(),
			CertificatePEM: certificatesPEM(res.Certificate),
			IAKPEM:         certificatesPEM(res.IAKCertificate),
			ChainPEM:       certificatesPEM(res.Chain...),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return info, nil
}

// RunACMEEnrollment runs the client protocol of the selected device
// challenge, shared by the GUI and the xkey acme enroll command:
// enroll-01 runs EnrollDevice (IDevID and IAK), device-attest-01 runs
// DeviceAttest (attObj on the permanent-identifier order) and endorse-01
// runs RequestEndorsementKeyCertificate (EK identifier and finalize). The
// result carries the role of the certificate issued: IDevID, EK or attested.
// An unknown challenge is an error.
func RunACMEEnrollment(ctx context.Context, c ACMEClient, challenge string, cfg *sdkacme.ACMEEnrollmentConfig) (*ACMEEnrollment, error) {
	role := ACMERoleAttested
	var single func(context.Context, *sdkacme.ACMEEnrollmentConfig) (*x509.Certificate, error)
	switch challenge {
	case sdkacme.ACMEChallengeTypeEnroll01:
		res, err := c.EnrollDevice(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("acme: enroll device: %w", err)
		}
		if res == nil {
			return nil, errors.New("acme: enroll device: no result")
		}
		return &ACMEEnrollment{
			Role:           ACMERoleIDevID,
			Certificate:    res.IDevIDCertificate,
			IAKCertificate: res.IAKCertificate,
			Chain:          res.Chain,
		}, nil
	case sdkacme.ACMEChallengeTypeDeviceAttest01:
		single = c.DeviceAttest
	case sdkacme.ACMEChallengeTypeEndorse01:
		single, role = c.RequestEndorsementKeyCertificate, ACMERoleEK
	default:
		return nil, fmt.Errorf("acme: unknown enroll challenge %q", challenge)
	}
	cert, err := single(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("acme: %s: %w", challenge, err)
	}
	if cert == nil {
		return nil, fmt.Errorf("acme: %s: no certificate", challenge)
	}
	return &ACMEEnrollment{Role: role, Certificate: cert}, nil
}

// ACMECertificateRole is the role of the certificate an enrollment
// challenge issues.
type ACMECertificateRole string

const (
	// ACMERoleIDevID is the device identity enroll-01 issues.
	ACMERoleIDevID ACMECertificateRole = "idevid"
	// ACMERoleEK is the endorsement key certificate endorse-01 issues.
	ACMERoleEK ACMECertificateRole = "ek"
	// ACMERoleAttested is the attested certificate device-attest-01 issues.
	ACMERoleAttested ACMECertificateRole = "attested"
)

// FileName is the file the CLI writes a certificate of this role to.
func (r ACMECertificateRole) FileName() string { return string(r) + ".pem" }

// Label is the display name of the role.
func (r ACMECertificateRole) Label() string {
	switch r {
	case ACMERoleIDevID:
		return "IDevID"
	case ACMERoleEK:
		return "EK"
	default:
		return "Attested"
	}
}

// ACMEEnrollment is the outcome of RunACMEEnrollment: the certificate
// issued and its role, plus the IAK certificate and chain enroll-01 adds.
type ACMEEnrollment struct {
	Role           ACMECertificateRole
	Certificate    *x509.Certificate
	IAKCertificate *x509.Certificate
	Chain          []*x509.Certificate
}

// EndorseDevice requests an EK certificate with the endorse-01 challenge on
// the GUI's shared TPM and returns it as PEM.
func (s *ACMEService) EndorseDevice(conn ACMEConnection, req ACMEEnrollRequest) (out string, err error) {
	defer s.recoverPanic("EndorseDevice", &err)
	req.Challenge = sdkacme.ACMEChallengeTypeEndorse01
	err = s.withDeviceTPM(conn, req, "endorse", func(c ACMEClient, cfg *sdkacme.ACMEEnrollmentConfig) error {
		ctx, cancel := ACMEEnrollContext(s.opContext(), cfg.Timeout)
		defer cancel()
		cert, err := c.RequestEndorsementKeyCertificate(ctx, cfg)
		if err != nil {
			return fmt.Errorf("acme: request EK certificate: %w", err)
		}
		if cert == nil {
			return errors.New("acme: request EK certificate: no certificate")
		}
		out = certificatesPEM(cert)
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

// withDeviceTPM validates req, takes the shared TPM, builds the enrollment
// config and runs fn on a client. The TPM is released, never closed.
func (s *ACMEService) withDeviceTPM(conn ACMEConnection, req ACMEEnrollRequest, op string,
	fn func(ACMEClient, *sdkacme.ACMEEnrollmentConfig) error) error {
	switch req.Challenge {
	case sdkacme.ACMEChallengeTypeEnroll01, sdkacme.ACMEChallengeTypeEndorse01:
		if req.IPAddress == "" {
			return fmt.Errorf("acme: %s needs an IP address", op)
		}
	case sdkacme.ACMEChallengeTypeDeviceAttest01:
		// The attested key is named by the common name; without it the
		// TPM refuses the key only after the ACME order exists.
		if req.CommonName == "" {
			return fmt.Errorf("acme: %s needs a common name", op)
		}
	default:
		return fmt.Errorf("acme: %s: unknown challenge %q", op, req.Challenge)
	}
	if err := checkACMETimeout(op, req.TimeoutSeconds); err != nil {
		return err
	}
	if req.Port < 0 {
		return fmt.Errorf("acme: %s: port must not be negative", op)
	}
	if s.tpmSource == nil {
		return ErrTPMNotAvailable
	}
	// The TPM is taken inside the operation, so ShutdownACMEService waits for its
	// release before the TPM closes. This one begin covers the whole
	// enrollment: runClient takes none, so a shutdown that lands after the
	// TPM is taken cancels the enrollment instead of refusing it.
	end, err := s.begin()
	if err != nil {
		return err
	}
	defer end()
	tpm, release, err := s.tpmSource()
	if err != nil {
		return err
	}
	defer release()
	port := ""
	if req.Port > 0 {
		port = strconv.Itoa(req.Port)
	}
	cfg := &sdkacme.ACMEEnrollmentConfig{
		Challenge:  req.Challenge,
		IPAddress:  req.IPAddress,
		TPMModule:  tpm,
		Port:       port,
		ListenHost: req.ListenHost,
		CommonName: req.CommonName,
		Timeout:    time.Duration(req.TimeoutSeconds) * time.Second,
	}
	return s.runClient(conn, "", func(c ACMEClient) error { return fn(c, cfg) })
}

// certificatesPEM concatenates CERTIFICATE PEM blocks, skipping nil.
func certificatesPEM(certs ...*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		if c != nil {
			b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
	}
	return b.String()
}
