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

package services

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/agent"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// Agent service errors.
var (
	ErrAgentServiceNotReady      = errors.New("agent_service: not initialized")
	ErrAgentServerNotStarted     = errors.New("agent_service: server not started")
	ErrAgentServerAlreadyRunning = errors.New("agent_service: server already running")
	ErrAgentInvalidAddress       = errors.New("agent_service: invalid listen address")
	ErrAgentNilCAService         = errors.New("agent_service: CA service required")
	ErrAgentNilStore             = errors.New("agent_service: enrollment store required")
	ErrAgentEnrollmentFailed     = errors.New("agent_service: enrollment operation failed")
	ErrAgentNotFound             = errors.New("agent_service: agent not found")
	ErrAgentEmptyID              = errors.New("agent_service: agent ID is empty")
	ErrAgentEmptyRequestID       = errors.New("agent_service: request ID is empty")

	// ErrAgentServerCertificateRequired is returned by StartServer when no
	// TLS certificate and key are configured, or the configuration cannot
	// be read. The server serves TLS 1.3 only.
	ErrAgentServerCertificateRequired = errors.New("agent_service: the agent server needs a TLS certificate and key: set agent.tls_cert_file and agent.tls_key_file, and agent.tls_ca_file to check client certificates")
)

// AgentTLSFiles names the TLS files the agent server is started with.
type AgentTLSFiles struct {
	CertFile string
	KeyFile  string
	CAFile   string
}

// AgentServiceOption configures an AgentService at construction.
type AgentServiceOption func(*AgentService)

// WithAgentTLSFiles makes StartServer call load on each start for the TLS
// certificate, key and CA files of the agent server. The files are chosen
// by the host application, never by the frontend.
func WithAgentTLSFiles(load func() (AgentTLSFiles, error)) AgentServiceOption {
	return func(s *AgentService) {
		s.tlsFiles = load
	}
}

// AgentDeviceInfo describes an enrolled agent for the Devices page.
type AgentDeviceInfo struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	Address                string `json:"address"`
	CertificateFingerprint string `json:"certificate_fingerprint"`
	EnrolledAt             string `json:"enrolled_at"`
	LastSeen               string `json:"last_seen"`
	Status                 string `json:"status"` // "active", "revoked", "connected"
	Connected              bool   `json:"connected"`
}

// AgentServerStatus describes the current agent server state.
type AgentServerStatus struct {
	Running           bool     `json:"running"`
	ListenAddress     string   `json:"listen_address"`
	ConnectedCount    int      `json:"connected_count"`
	EnrolledCount     int      `json:"enrolled_count"`
	EnrollmentMethods []string `json:"enrollment_methods"`
}

// PendingEnrollmentInfo describes a pending enrollment request for the UI.
type PendingEnrollmentInfo struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	RequestedAt string `json:"requested_at"`
	Status      string `json:"status"`
}

// EnrollmentCodeInfo describes a generated one-time enrollment code.
type EnrollmentCodeInfo struct {
	Code      string `json:"code"`
	ExpiresAt string `json:"expires_at"`
}

// AgentService manages the network agent server and enrolled agents.
// It exposes agent server lifecycle, enrollment management, and device
// listing to the Wails frontend. All exported methods are safe for
// concurrent use.
type AgentService struct {
	ctx        context.Context
	log        *slog.Logger
	mu         sync.RWMutex
	server     *agent.Server
	enrollment *agent.EnrollmentService
	store      agent.EnrollmentStore
	client     transport.Client
	emitter    func(events.Event)
	tlsFiles   func() (AgentTLSFiles, error)
}

// NewAgentService creates a new AgentService. Without WithAgentTLSFiles,
// StartServer returns ErrAgentServerCertificateRequired.
func NewAgentService(opts ...AgentServiceOption) *AgentService {
	s := &AgentService{
		log: slog.Default().With("component", "agent_service"),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *AgentService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetEventEmitter sets the event callback for frontend notifications.
func (s *AgentService) SetEventEmitter(fn func(events.Event)) {
	s.emitter = fn
}

// SetEnrollmentService sets the enrollment service used for managing
// agent enrollment operations.
func (s *AgentService) SetEnrollmentService(svc *agent.EnrollmentService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollment = svc
}

// SetEnrollmentStore sets the backing enrollment store for agent persistence.
// With a client bound (see SetClient) it also rebuilds the enrollment
// service over the new store.
func (s *AgentService) SetEnrollmentStore(store agent.EnrollmentStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = store
	if s.client == nil {
		return
	}
	if err := s.bindEnrollmentLocked(); err != nil {
		s.log.Warn("agent enrollment could not be bound to the new store", "error", err)
	}
}

// SetClient binds agent enrollment to the connected xkmsd server: agents
// enrolled from the GUI are signed, revoked and revocation-checked by its
// certificate authority through agent.XKMSdCA, the CAService the CLI uses.
// A nil client drops the binding. A running agent server is stopped first
// either way, because its enrollment service holds the previous client.
// The binding completes once the enrollment store is also set, whichever
// arrives second.
func (s *AgentService) SetClient(client transport.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil && s.server.IsRunning() {
		if err := s.stopServerLocked(); err != nil {
			return err
		}
	}
	s.client = client
	return s.bindEnrollmentLocked()
}

// bindEnrollmentLocked rebuilds the enrollment service over the bound
// client's certificate authority and the enrollment store, or clears it
// when either is missing. The caller holds s.mu. The CA is never closed
// here: ConnectionService owns the client.
func (s *AgentService) bindEnrollmentLocked() error {
	s.enrollment = nil
	if s.client == nil || s.store == nil {
		return nil
	}

	ca, err := agent.NewXKMSdCA(s.client, agent.CertProfileDefault, 0)
	if err != nil {
		s.log.Error("failed to create the agent certificate authority", "error", err)
		return ErrAgentNilCAService
	}
	cfg := agent.DefaultConfig()
	cfg.EnrollmentMethods = agentEnrollmentMethods()
	enrollment, err := agent.NewEnrollmentService(cfg, ca, s.store, s.log)
	if err != nil {
		s.log.Error("failed to create the agent enrollment service", "error", err)
		return ErrAgentEnrollmentFailed
	}
	s.enrollment = enrollment
	return nil
}

// agentEnrollmentMethods are the enrollment methods the GUI's agent server
// offers: a one-time code handed out by the admin, or admin approval.
func agentEnrollmentMethods() []agent.EnrollmentMethod {
	return []agent.EnrollmentMethod{
		agent.EnrollOneTimeCode,
		agent.EnrollAdminApproval,
	}
}

// StartServer creates and starts the agent server on the given listen address.
// It configures the server with default enrollment methods (one_time_code and
// admin_approval) and the TLS files from WithAgentTLSFiles, and emits an
// "agent:server_started" event on success. Without a certificate and key it
// returns ErrAgentServerCertificateRequired and starts nothing.
func (s *AgentService) StartServer(listenAddress string) error {
	if listenAddress == "" {
		return ErrAgentInvalidAddress
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil && s.server.IsRunning() {
		return ErrAgentServerAlreadyRunning
	}

	if s.enrollment == nil {
		return ErrAgentServiceNotReady
	}

	cfg := agent.DefaultConfig()
	cfg.ListenAddress = listenAddress
	cfg.EnrollmentMethods = agentEnrollmentMethods()

	var files AgentTLSFiles
	if s.tlsFiles != nil {
		loaded, err := s.tlsFiles()
		if err != nil {
			s.log.Error("failed to read the agent TLS files from configuration", "error", err)
			return ErrAgentServerCertificateRequired
		}
		files = loaded
	}
	cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSCAFile = files.CertFile, files.KeyFile, files.CAFile
	if err := cfg.RequireTLSCertificate(); err != nil {
		return ErrAgentServerCertificateRequired
	}

	server, err := agent.NewServer(cfg, s.enrollment, s.log)
	if err != nil {
		s.log.Error("failed to create agent server", "error", err)
		return ErrAgentServiceNotReady
	}

	if err := server.Start(); err != nil {
		s.log.Error("failed to start agent server", "address", listenAddress, "error", err)
		return ErrAgentServerNotStarted
	}

	s.server = server

	s.log.Info("agent server started", "address", listenAddress)
	s.emit(events.EventAgentServerStarted, events.AgentServerStartedPayload{
		ListenAddress: listenAddress,
	})

	return nil
}

// StopServer stops the running agent server and emits an
// "agent:server_stopped" event on success.
func (s *AgentService) StopServer() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopServerLocked()
}

// stopServerLocked stops the running agent server. The caller holds s.mu.
func (s *AgentService) stopServerLocked() error {
	if s.server == nil || !s.server.IsRunning() {
		return ErrAgentServerNotStarted
	}

	if err := s.server.Stop(); err != nil {
		s.log.Error("failed to stop agent server", "error", err)
		return ErrAgentServerNotStarted
	}

	s.log.Info("agent server stopped")
	s.emit(events.EventAgentServerStopped, events.AgentServerStoppedPayload{})

	s.server = nil

	return nil
}

// GetServerStatus returns the current state of the agent server including
// running status, connected agent count, enrolled agent count, and the
// configured enrollment methods.
func (s *AgentService) GetServerStatus() *AgentServerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	status := &AgentServerStatus{}

	if s.server == nil || !s.server.IsRunning() {
		return status
	}

	status.Running = true
	status.ListenAddress = s.server.Addr()
	status.ConnectedCount = len(s.server.ConnectedAgents())

	// Count enrolled agents from the store.
	if s.store != nil {
		agents, err := s.store.ListAgents()
		if err == nil {
			status.EnrolledCount = len(agents)
		} else {
			s.log.Warn("failed to count enrolled agents", "error", err)
		}
	}

	// Report configured enrollment methods.
	status.EnrollmentMethods = []string{
		string(agent.EnrollOneTimeCode),
		string(agent.EnrollAdminApproval),
	}

	return status
}

// GenerateEnrollmentCode generates a one-time enrollment code using the
// configured default validity period. Emits an "agent:code_generated" event
// on success.
func (s *AgentService) GenerateEnrollmentCode() (*EnrollmentCodeInfo, error) {
	return s.GenerateEnrollmentCodeWithValidity(0)
}

// GenerateEnrollmentCodeWithValidity generates a one-time enrollment code
// valid for the given duration. A zero duration uses the enrollment
// service's configured default. Emits an "agent:code_generated" event on
// success.
func (s *AgentService) GenerateEnrollmentCodeWithValidity(validity time.Duration) (*EnrollmentCodeInfo, error) {
	s.mu.RLock()
	enrollment := s.enrollment
	s.mu.RUnlock()

	if enrollment == nil {
		return nil, ErrAgentServiceNotReady
	}

	otc, err := enrollment.GenerateOneTimeCode(validity)
	if err != nil {
		s.log.Error("failed to generate enrollment code", "error", err)
		return nil, ErrAgentEnrollmentFailed
	}

	info := &EnrollmentCodeInfo{
		Code:      otc.Code,
		ExpiresAt: otc.ExpiresAt.Format(time.RFC3339),
	}

	s.log.Info("enrollment code generated", "expires_at", info.ExpiresAt)
	s.emit(events.EventAgentCodeGenerated, events.AgentCodeGeneratedPayload{
		ExpiresAt: info.ExpiresAt,
	})

	return info, nil
}

// ListPendingEnrollments returns all pending enrollment requests awaiting
// administrator approval.
func (s *AgentService) ListPendingEnrollments() ([]PendingEnrollmentInfo, error) {
	s.mu.RLock()
	enrollment := s.enrollment
	s.mu.RUnlock()

	if enrollment == nil {
		return nil, ErrAgentServiceNotReady
	}

	pending, err := enrollment.ListPending()
	if err != nil {
		s.log.Error("failed to list pending enrollments", "error", err)
		return nil, ErrAgentEnrollmentFailed
	}

	infos := make([]PendingEnrollmentInfo, 0, len(pending))
	for _, p := range pending {
		infos = append(infos, PendingEnrollmentInfo{
			ID:          p.ID,
			Fingerprint: p.Fingerprint,
			RequestedAt: p.RequestedAt.Format(time.RFC3339),
			Status:      p.Status,
		})
	}

	return infos, nil
}

// ApproveEnrollment approves a pending enrollment request identified by
// the given request ID. Emits an "agent:enrollment_approved" event on success.
func (s *AgentService) ApproveEnrollment(requestID string) error {
	_, err := s.ApproveEnrollmentWithCertificate(requestID)
	return err
}

// EnrollmentApprovalResult carries the certificate material issued when a
// pending enrollment request is approved, so a caller that needs to deliver
// it to the enrolling agent (the CLI, printing it for the operator to
// forward out of band) can do so.
type EnrollmentApprovalResult struct {
	RequestID        string `json:"request_id"`
	CertificatePEM   []byte `json:"certificate_pem"`
	CACertificatePEM []byte `json:"ca_certificate_pem"`
}

// ApproveEnrollmentWithCertificate approves a pending enrollment request
// and returns the issued certificate alongside the CA certificate. Emits an
// "agent:enrollment_approved" event on success.
func (s *AgentService) ApproveEnrollmentWithCertificate(requestID string) (*EnrollmentApprovalResult, error) {
	if requestID == "" {
		return nil, ErrAgentEmptyRequestID
	}

	s.mu.RLock()
	enrollment := s.enrollment
	s.mu.RUnlock()

	if enrollment == nil {
		return nil, ErrAgentServiceNotReady
	}

	certPEM, caPEM, err := enrollment.ApproveEnrollment(requestID)
	if err != nil {
		s.log.Error("failed to approve enrollment", "request_id", requestID, "error", err)
		return nil, ErrAgentEnrollmentFailed
	}

	s.log.Info("enrollment approved", "request_id", requestID)
	s.emit(events.EventAgentEnrollmentApproved, events.AgentEnrollmentPayload{
		RequestID: requestID,
	})

	return &EnrollmentApprovalResult{
		RequestID:        requestID,
		CertificatePEM:   certPEM,
		CACertificatePEM: caPEM,
	}, nil
}

// RejectEnrollment rejects a pending enrollment request with the given reason.
// Emits an "agent:enrollment_rejected" event on success.
func (s *AgentService) RejectEnrollment(requestID, reason string) error {
	if requestID == "" {
		return ErrAgentEmptyRequestID
	}

	s.mu.RLock()
	enrollment := s.enrollment
	s.mu.RUnlock()

	if enrollment == nil {
		return ErrAgentServiceNotReady
	}

	if err := enrollment.RejectEnrollment(requestID, reason); err != nil {
		s.log.Error("failed to reject enrollment",
			"request_id", requestID, "reason", reason, "error", err)
		return ErrAgentEnrollmentFailed
	}

	s.log.Info("enrollment rejected", "request_id", requestID, "reason", reason)
	s.emit(events.EventAgentEnrollmentRejected, events.AgentEnrollmentPayload{
		RequestID: requestID,
		Reason:    reason,
	})

	return nil
}

// ListAgents returns all enrolled agents with their connected state resolved
// against the server's active connections.
func (s *AgentService) ListAgents() ([]AgentDeviceInfo, error) {
	s.mu.RLock()
	store := s.store
	server := s.server
	s.mu.RUnlock()

	if store == nil {
		return nil, ErrAgentNilStore
	}

	agents, err := store.ListAgents()
	if err != nil {
		s.log.Error("failed to list agents", "error", err)
		return nil, ErrAgentEnrollmentFailed
	}

	// Build a set of connected agent IDs for O(1) lookup.
	connectedIDs := make(map[string]struct{})
	if server != nil && server.IsRunning() {
		for _, ca := range server.ConnectedAgents() {
			if ca.Info != nil {
				connectedIDs[ca.Info.ID] = struct{}{}
			}
		}
	}

	infos := make([]AgentDeviceInfo, 0, len(agents))
	for _, a := range agents {
		_, isConnected := connectedIDs[a.ID]

		status := a.Status
		if isConnected {
			status = "connected"
		}

		infos = append(infos, AgentDeviceInfo{
			ID:                     a.ID,
			Name:                   a.Name,
			Address:                a.Address,
			CertificateFingerprint: a.CertificateFingerprint,
			EnrolledAt:             a.EnrolledAt.Format(time.RFC3339),
			LastSeen:               a.LastSeen.Format(time.RFC3339),
			Status:                 status,
			Connected:              isConnected,
		})
	}

	return infos, nil
}

// RemoveAgent revokes the agent's certificate through the certificate
// authority and, only once that succeeds, removes its enrollment record.
// If revocation fails, the record is left in place and the error is
// returned so removal can be retried; the agent never ends up "removed"
// while its certificate is still valid. Emits an "agent:removed" event on
// success.
func (s *AgentService) RemoveAgent(agentID string) error {
	if agentID == "" {
		return ErrAgentEmptyID
	}

	s.mu.RLock()
	store := s.store
	enrollment := s.enrollment
	s.mu.RUnlock()

	if store == nil {
		return ErrAgentNilStore
	}
	if enrollment == nil {
		return ErrAgentServiceNotReady
	}

	if err := enrollment.RemoveAgent(agentID); err != nil {
		s.log.Error("failed to remove agent", "agent_id", agentID, "error", err)
		if errors.Is(err, agent.ErrAgentNotFound) {
			return ErrAgentNotFound
		}
		return ErrAgentEnrollmentFailed
	}

	s.log.Info("agent removed", "agent_id", agentID)
	s.emit(events.EventAgentRemoved, events.AgentRemovedPayload{
		AgentID: agentID,
	})

	return nil
}

// emit sends an event to the frontend if an emitter is registered.
func (s *AgentService) emit(eventType events.EventType, payload any) {
	if s.emitter != nil {
		s.emitter(events.Event{
			Type:    eventType,
			Payload: payload,
			Time:    time.Now(),
		})
	}
}
