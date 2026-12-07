package main

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestParsePrefixesAndCIDRMatching(t *testing.T) {
	prefixes, err := parsePrefixes("203.0.113.8, 198.51.100.0/24 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		ip      string
		matches bool
	}{
		{"203.0.113.8", true},
		{"198.51.100.42", true},
		{"198.51.101.1", false},
		{"2001:db8::10", true},
		{"2001:dead::10", false},
	} {
		ip := netip.MustParseAddr(test.ip)
		if got := containsIP(prefixes, ip); got != test.matches {
			t.Errorf("containsIP(%s) = %v; want %v", test.ip, got, test.matches)
		}
	}
}

func TestNetworkRestrictionAppliesToAllSiteAPIs(t *testing.T) {
	allowed, err := parsePrefixes("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{cfg: config{networkRestricted: true, allowedIPs: allowed}, logger: slogDiscard()}
	handler := a.routes()

	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	request.RemoteAddr = "198.51.100.12:9000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized network access to sign-in API: got %d; want 403", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.RemoteAddr = "198.51.100.12:9000"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("health check should remain available to infrastructure: got %d; want 200", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/auth/csrf", nil)
	request.RemoteAddr = "203.0.113.21:9000"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowed network access to sign-in API: got %d; want 204", response.Code)
	}
}

func TestProductionConfigurationRequiresAllowlist(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("JWT_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("NETWORK_RESTRICTION_ENABLED", "true")
	t.Setenv("UNIVERSITY_ALLOWED_IPS", "")
	t.Setenv("TRUSTED_PROXIES", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected production startup to reject an empty network allowlist")
	}
	t.Setenv("UNIVERSITY_ALLOWED_IPS", "not-an-ip")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected production startup to reject an invalid allowlist")
	}
}

func TestClientIPDoesNotTrustForwardedHeaderByDefault(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "198.51.100.9:4000"
	req.Header.Set("X-Forwarded-For", "203.0.113.55")
	ip, err := clientIP(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("198.51.100.9"); ip != want {
		t.Fatalf("got %s; want direct peer %s", ip, want)
	}
}

func TestClientIPUsesForwardingOnlyFromTrustedProxy(t *testing.T) {
	trusted, _ := parsePrefixes("10.0.0.0/8")
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.1.2.3:4000"
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.2.3.4")
	ip, err := clientIP(req, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddr("203.0.113.7"); ip != want {
		t.Fatalf("got %s; want client %s", ip, want)
	}
}

func TestNetworkMiddlewareBlocksUnapprovedClients(t *testing.T) {
	allowed, _ := parsePrefixes("203.0.113.0/24")
	a := &app{cfg: config{networkRestricted: true, allowedIPs: allowed}, logger: slogDiscard()}
	handler := a.networkOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/check-in", nil)
	req.RemoteAddr = "198.51.100.12:9000"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("got status %d; want 403", response.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/check-in", nil)
	req.RemoteAddr = "203.0.113.21:9000"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowed client got status %d; want 204", response.Code)
	}
}

func TestLoginAttemptsPruneExpiredKeysAndEnforceMapLimit(t *testing.T) {
	now := time.Now()
	a := &app{
		loginAttempts: map[string][]time.Time{
			"expired": {now.Add(-loginAttemptWindow - time.Second)},
		},
		loginLastSweep: now.Add(-loginAttemptSweep),
	}
	if !a.allowLogin("active") {
		t.Fatal("expected a fresh key to be allowed after expired keys are pruned")
	}
	if _, exists := a.loginAttempts["expired"]; exists {
		t.Fatal("expired login key was retained")
	}

	a.loginAttempts = make(map[string][]time.Time, maxLoginAttemptKeys)
	for i := 0; i < maxLoginAttemptKeys; i++ {
		a.loginAttempts[fmt.Sprintf("key-%d", i)] = []time.Time{now}
	}
	a.loginLastSweep = time.Now()
	if a.allowLogin("overflow") {
		t.Fatal("expected a new login key to be rejected at the map limit")
	}
	if len(a.loginAttempts) != maxLoginAttemptKeys {
		t.Fatalf("login key map size = %d; want %d", len(a.loginAttempts), maxLoginAttemptKeys)
	}
}

func TestLoginAttemptsAllowOneHundredPerWindow(t *testing.T) {
	a := &app{}
	for i := 0; i < maxLoginAttemptsPerWindow; i++ {
		if !a.allowLogin("client") {
			t.Fatalf("attempt %d was rejected before the limit", i+1)
		}
	}
	if a.allowLogin("client") {
		t.Fatal("attempt beyond the per-window limit was allowed")
	}
}

func TestPaginationRejectsExcessiveOffsets(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?limit=25&offset=10001", nil)
	response := httptest.NewRecorder()
	if _, _, ok := pagination(response, req); ok {
		t.Fatal("expected an excessive pagination offset to be rejected")
	}
	if response.Code != http.StatusBadRequest {
		t.Fatalf("got status %d; want 400", response.Code)
	}
}

func TestAPIRequestTimeoutAddsDeadline(t *testing.T) {
	var hasDeadline bool
	handler := requestTimeout(time.Second)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, hasDeadline = r.Context().Deadline()
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !hasDeadline {
		t.Fatal("request timeout middleware did not add a context deadline")
	}
}

func TestDurationAndOpenSession(t *testing.T) {
	in := time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)
	out := in.Add(90 * time.Minute)
	if got := duration(in, &out); got != 90*60 {
		t.Fatalf("got %d seconds; want 5400", got)
	}
	if got := duration(in, nil); got != 0 {
		t.Fatalf("incomplete session duration should not be counted, got %d", got)
	}
}

func TestCSVFormulaCellsAreEscaped(t *testing.T) {
	for _, value := range []string{"=SUM(A1:A2)", "+123", "-formula", "@cmd", "  =1+1"} {
		if got := csvSafeCell(value); got == value {
			t.Errorf("unsafe CSV cell %q was not escaped", value)
		}
	}
	if got := csvSafeCell("ordinary student"); got != "ordinary student" {
		t.Fatalf("ordinary cell unexpectedly changed to %q", got)
	}
}

func TestPasswordHashVerification(t *testing.T) {
	hash, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword(hash, "correct horse battery") {
		t.Fatal("expected password hash to verify")
	}
	if verifyPassword(hash, "incorrect password") {
		t.Fatal("incorrect password verified")
	}
}
