package iamtest

import (
	"context"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/domains/iam/internal/ports"
	"github.com/felinics/memoh/v2/domains/iam/public"
	iamspi "github.com/felinics/memoh/v2/domains/iam/spi"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const defaultAuthorizeOrigin = "https://idp.example.com"

var (
	_ ports.PendingOAuthLinkStore = (*MemPendingOAuthLinks)(nil)
	_ public.NegativeCache        = (*FakeNegativeCache)(nil)
	_ ports.WebAuthnProvider      = (*FakeWebAuthnProvider)(nil)
	_ iamspi.IdentityProvider     = (*StubIdentityProvider)(nil)
	_ iamspi.OutboundMailer       = (*FakeOutboundMailer)(nil)
)

// MemPendingOAuthLinks is a thread-safe in-memory PendingOAuthLinkStore.
type MemPendingOAuthLinks struct {
	mu    sync.Mutex
	items map[[32]byte]ports.PendingOAuthLink
}

// FakeNegativeCache is a thread-safe in-memory NegativeCache tracking cache hits.
type FakeNegativeCache struct {
	mu      sync.Mutex
	missing map[string]bool
	hits    int
}

// FakeWebAuthnProvider implements ports.WebAuthnProvider without nil-interface panics.
type FakeWebAuthnProvider struct {
	OptionsJSON        string
	StateJSON          []byte
	RegistrationResult ports.WebAuthnRegistrationResult
	AssertionResult    ports.WebAuthnAssertionResult
	RawCredentialID    []byte
	Err                error
}

// StubIdentityProvider is a configurable iamspi.IdentityProvider fake for customer and staff OAuth tests.
type StubIdentityProvider struct {
	ProviderName     string
	IdentityPlane    iamspi.IdentityPlane
	Method           string
	CrossSitePost    bool
	AuthEmail        bool
	AutoLink         bool
	Origins          []string
	HintsFn          func(params map[string]string) map[string]string
	AuthURLFn        func(ctx context.Context, state, codeChallenge, nonce string) (string, error)
	ExchangeIdentity iamspi.ExternalAuthIdentity
	ExchangeErr      error
}

// FakeOutboundMailJobArgs is a test-only jobs.JobArgs returned by FakeOutboundMailer.
type FakeOutboundMailJobArgs struct {
	MailKind string `json:"mail_kind"`
	DedupKey string `json:"dedup_key"`
}

// FakeOutboundMailer implements iamspi.OutboundMailer in memory for unit and integration tests.
type FakeOutboundMailer struct {
	mu                  sync.Mutex
	Err                 error
	ReturnNilArgs       bool
	authOTPs            []iamspi.AuthOTPMail
	emailChangeConfirms []iamspi.EmailChangeConfirmMail
	securityAlerts      []iamspi.SecurityAlertMail
	breakGlassAlerts    []iamspi.BreakGlassAlertMail
	teamInvitations     []iamspi.TeamInvitationMail
}

// NewMemPendingOAuthLinks constructs an initialized MemPendingOAuthLinks store.
func NewMemPendingOAuthLinks() *MemPendingOAuthLinks {
	return &MemPendingOAuthLinks{items: make(map[[32]byte]ports.PendingOAuthLink)}
}

func (m *MemPendingOAuthLinks) Save(_ context.Context, ticketDigest []byte, link ports.PendingOAuthLink, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[[32]byte]ports.PendingOAuthLink)
	}
	m.items[[32]byte(ticketDigest)] = link
	return nil
}

func (m *MemPendingOAuthLinks) Load(_ context.Context, ticketDigest []byte) (ports.PendingOAuthLink, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.items[[32]byte(ticketDigest)]
	return v, ok, nil
}

func (m *MemPendingOAuthLinks) Delete(_ context.Context, ticketDigest []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, [32]byte(ticketDigest))
}

// NewFakeNegativeCache constructs an initialized FakeNegativeCache.
func NewFakeNegativeCache() *FakeNegativeCache {
	return &FakeNegativeCache{missing: make(map[string]bool)}
}

func (f *FakeNegativeCache) IsMissing(_ context.Context, key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing[key] {
		f.hits++
		return true
	}
	return false
}

func (f *FakeNegativeCache) MarkMissing(_ context.Context, key string, _ time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing == nil {
		f.missing = make(map[string]bool)
	}
	f.missing[key] = true
}

func (f *FakeNegativeCache) Hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

func (f *FakeWebAuthnProvider) BeginRegistration(public.User, []ports.Passkey, *uuid.UUID) (string, []byte, error) {
	return f.beginOutputs()
}

func (f *FakeWebAuthnProvider) FinishRegistration(public.User, []ports.Passkey, []byte, *uuid.UUID, string) (ports.WebAuthnRegistrationResult, error) {
	if f.Err != nil {
		return ports.WebAuthnRegistrationResult{}, f.Err
	}
	return f.RegistrationResult, nil
}

func (f *FakeWebAuthnProvider) BeginDiscoverableLogin() (string, []byte, error) {
	return f.beginOutputs()
}

func (f *FakeWebAuthnProvider) ParseAssertionRawID(string) ([]byte, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return append([]byte(nil), f.RawCredentialID...), nil
}

func (f *FakeWebAuthnProvider) FinishDiscoverableLogin(public.User, []ports.Passkey, []byte, string) (ports.WebAuthnAssertionResult, error) {
	if f.Err != nil {
		return ports.WebAuthnAssertionResult{}, f.Err
	}
	return f.AssertionResult, nil
}

func (f *FakeWebAuthnProvider) BeginUserLogin(public.User, []ports.Passkey, *uuid.UUID) (string, []byte, error) {
	return f.beginOutputs()
}

func (f *FakeWebAuthnProvider) FinishUserLogin(public.User, []ports.Passkey, []byte, *uuid.UUID, string) (ports.WebAuthnAssertionResult, error) {
	if f.Err != nil {
		return ports.WebAuthnAssertionResult{}, f.Err
	}
	return f.AssertionResult, nil
}

func (f *FakeWebAuthnProvider) beginOutputs() (string, []byte, error) {
	if f.Err != nil {
		return "", nil, f.Err
	}
	opts := f.OptionsJSON
	if opts == "" {
		opts = "{}"
	}
	state := f.StateJSON
	if len(state) == 0 {
		state = []byte("{}")
	}
	return opts, append([]byte(nil), state...), nil
}

func (p *StubIdentityProvider) Name() string                { return p.ProviderName }
func (p *StubIdentityProvider) Plane() iamspi.IdentityPlane { return p.IdentityPlane }

func (p *StubIdentityProvider) CallbackMethod() string {
	if p.Method != "" {
		return p.Method
	}
	return http.MethodGet
}

func (p *StubIdentityProvider) AllowsCrossSitePost() bool { return p.CrossSitePost }
func (p *StubIdentityProvider) AuthoritativeEmail() bool  { return p.AuthEmail }
func (p *StubIdentityProvider) AllowsAutoLink() bool      { return p.AutoLink }

func (p *StubIdentityProvider) AllowedAuthorizeOrigins() []string {
	if len(p.Origins) > 0 {
		return append([]string(nil), p.Origins...)
	}
	return []string{defaultAuthorizeOrigin}
}

func (p *StubIdentityProvider) ExtractCallbackHints(params map[string]string) map[string]string {
	if p.HintsFn != nil {
		return p.HintsFn(params)
	}
	return nil
}

func (p *StubIdentityProvider) AuthURL(ctx context.Context, state, codeChallenge, nonce string) (string, error) {
	if p.AuthURLFn != nil {
		return p.AuthURLFn(ctx, state, codeChallenge, nonce)
	}
	origin := defaultAuthorizeOrigin
	if len(p.Origins) > 0 && p.Origins[0] != "" {
		origin = p.Origins[0]
	}
	return origin + "/authorize?state=" + state, nil
}

func (p *StubIdentityProvider) Exchange(context.Context, string, string, string) (iamspi.ExternalAuthIdentity, error) {
	if p.ExchangeErr != nil {
		return iamspi.ExternalAuthIdentity{}, p.ExchangeErr
	}
	return p.ExchangeIdentity, nil
}

// Kind implements jobs.JobArgs.
func (FakeOutboundMailJobArgs) Kind() string { return "iam.test.outbound_mail" }

// InsertPolicy implements jobs.JobArgs.
func (FakeOutboundMailJobArgs) InsertPolicy() jobs.InsertOpts {
	return jobs.InsertOpts{Queue: jobs.QueueDefault, MaxAttempts: 1}
}

func (m *FakeOutboundMailer) PrepareAuthOTP(_ context.Context, mail iamspi.AuthOTPMail) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, err := m.batchItem("auth_otp", mail.DedupKey)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	m.authOTPs = append(m.authOTPs, mail)
	return item, nil
}

func (m *FakeOutboundMailer) PrepareEmailChangeConfirm(_ context.Context, mail iamspi.EmailChangeConfirmMail) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, err := m.batchItem("email_change_confirm", mail.DedupKey)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	m.emailChangeConfirms = append(m.emailChangeConfirms, mail)
	return item, nil
}

func (m *FakeOutboundMailer) PrepareSecurityAlert(_ context.Context, mail iamspi.SecurityAlertMail) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, err := m.batchItem("security_alert", mail.DedupKey)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	m.securityAlerts = append(m.securityAlerts, mail)
	return item, nil
}

func (m *FakeOutboundMailer) PrepareBreakGlassAlert(_ context.Context, mail iamspi.BreakGlassAlertMail) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, err := m.batchItem("break_glass_alert", mail.DedupKey)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	m.breakGlassAlerts = append(m.breakGlassAlerts, mail)
	return item, nil
}

func (m *FakeOutboundMailer) PrepareTeamInvitation(_ context.Context, mail iamspi.TeamInvitationMail) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, err := m.batchItem("team_invitation", mail.DedupKey)
	if err != nil {
		return jobs.BatchItem{}, err
	}
	m.teamInvitations = append(m.teamInvitations, mail)
	return item, nil
}

// AuthOTPs returns a snapshot of prepared AuthOTPMail payloads.
func (m *FakeOutboundMailer) AuthOTPs() []iamspi.AuthOTPMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]iamspi.AuthOTPMail(nil), m.authOTPs...)
}

// EmailChangeConfirms returns a snapshot of prepared EmailChangeConfirmMail payloads.
func (m *FakeOutboundMailer) EmailChangeConfirms() []iamspi.EmailChangeConfirmMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]iamspi.EmailChangeConfirmMail(nil), m.emailChangeConfirms...)
}

// SecurityAlerts returns a snapshot of prepared SecurityAlertMail payloads.
func (m *FakeOutboundMailer) SecurityAlerts() []iamspi.SecurityAlertMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]iamspi.SecurityAlertMail(nil), m.securityAlerts...)
}

// BreakGlassAlerts returns a snapshot of prepared BreakGlassAlertMail payloads.
func (m *FakeOutboundMailer) BreakGlassAlerts() []iamspi.BreakGlassAlertMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]iamspi.BreakGlassAlertMail(nil), m.breakGlassAlerts...)
}

// TeamInvitations returns a snapshot of prepared TeamInvitationMail payloads.
func (m *FakeOutboundMailer) TeamInvitations() []iamspi.TeamInvitationMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]iamspi.TeamInvitationMail(nil), m.teamInvitations...)
}

func (m *FakeOutboundMailer) batchItem(kind, dedupKey string) (jobs.BatchItem, error) {
	if m.Err != nil {
		return jobs.BatchItem{}, m.Err
	}
	if m.ReturnNilArgs {
		return jobs.BatchItem{}, nil
	}
	return jobs.BatchItem{
		Args: FakeOutboundMailJobArgs{MailKind: kind, DedupKey: dedupKey},
	}, nil
}
