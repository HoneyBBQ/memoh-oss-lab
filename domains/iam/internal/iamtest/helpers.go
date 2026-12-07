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
	notif "github.com/felinics/memoh/v2/domains/notifications/public"
	"github.com/felinics/memoh/v2/kernel/jobs"
)

const defaultAuthorizeOrigin = "https://idp.example.com"

var (
	_ ports.PendingOAuthLinkStore = (*MemPendingOAuthLinks)(nil)
	_ public.NegativeCache        = (*FakeNegativeCache)(nil)
	_ ports.WebAuthnProvider      = (*FakeWebAuthnProvider)(nil)
	_ iamspi.IdentityProvider     = (*StubIdentityProvider)(nil)
	_ notif.DefaultDispatcher     = (*FakeDefaultMailer)(nil)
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

// FakeDefaultMailer records prepared and enqueued default transactional emails.
type FakeDefaultMailer struct {
	mu       sync.Mutex
	prepared []notif.DefaultEmailMessage
	enqueued []notif.DefaultEmailMessage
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

func (m *FakeDefaultMailer) EnqueueDefault(_ context.Context, msg notif.DefaultEmailMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enqueued = append(m.enqueued, msg)
	return nil
}

func (m *FakeDefaultMailer) PrepareDefault(_ context.Context, msg notif.DefaultEmailMessage) (jobs.BatchItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prepared = append(m.prepared, msg)
	return jobs.BatchItem{}, nil
}

func (m *FakeDefaultMailer) Enqueued() []notif.DefaultEmailMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]notif.DefaultEmailMessage(nil), m.enqueued...)
}

func (m *FakeDefaultMailer) Prepared() []notif.DefaultEmailMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]notif.DefaultEmailMessage(nil), m.prepared...)
}
