// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestUIDenyOnMissingApplicationGrant(t *testing.T) {

	tests := []struct {
		name              string
		bypassAppCapCheck bool
		expectedStatus    int
	}{
		{name: "No UI Application Capability", bypassAppCapCheck: false, expectedStatus: http.StatusForbidden},
		{name: "Has UI application Capability", bypassAppCapCheck: true, expectedStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &IDPServer{
				bypassAppCapCheck: tt.bypassAppCapCheck,
			}
			req := httptest.NewRequest("GET", "/", nil)
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

func TestValidateRedirectURI(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{
			name: "valid HTTPS URL",
			uri:  "https://example.com/callback",
			want: "",
		},
		{
			name: "valid HTTP URL",
			uri:  "http://localhost:3000/callback",
			want: "",
		},
		{
			name: "valid mobile app scheme",
			uri:  "myapp://auth/callback",
			want: "",
		},
		{
			name: "valid custom scheme with subdomain",
			uri:  "com.example.app://callback",
			want: "",
		},
		{
			name: "valid scheme with path and query",
			uri:  "myapp://auth/callback?state=123",
			want: "",
		},
		{
			name: "missing scheme",
			uri:  "example.com/callback",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "empty URI",
			uri:  "",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "invalid URI",
			uri:  "ht tp://invalid",
			want: "must be a valid URI with a scheme",
		},
		{
			name: "HTTP URL missing host",
			uri:  "http:///callback",
			want: "HTTP and HTTPS URLs must have a host",
		},
		{
			name: "HTTPS URL missing host",
			uri:  "https:///callback",
			want: "HTTP and HTTPS URLs must have a host",
		},
		{
			name: "custom scheme without host is valid",
			uri:  "myapp:///callback",
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := validateRedirectURI(tt.uri)
			if got != tt.want {
				t.Errorf("validateRedirectURI(%q) = %q, want %q", tt.uri, got, tt.want)
			}
		})
	}
}

func TestUserInterfaceCSRF(t *testing.T) {
	tests := []struct {
		name           string
		secFetchSite   string
		origin         string
		expectedStatus int
	}{
		{
			name:           "cross-site request blocked",
			secFetchSite:   "cross-site",
			origin:         "https://evil.example.com",
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "same-origin request allowed",
			secFetchSite:   "same-origin",
			origin:         "https://idp.test.ts.net",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "same-site request allowed",
			secFetchSite:   "same-site",
			origin:         "https://idp.test.ts.net",
			expectedStatus: http.StatusOK,
		},
		{
			name:           "no header allowed",
			secFetchSite:   "",
			origin:         "",
			expectedStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &IDPServer{
				serverURL:         "https://idp.test.ts.net",
				bypassAppCapCheck: true,
			}
			req := httptest.NewRequest("POST", "/new", nil)
			if tt.secFetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tt.secFetchSite)
			}
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, rr.Code)
			}
		})
	}
}

// TestEditClientDeleteRevokesTokens checks that deleting a client in the web
// UI also removes its codes and tokens, as DELETE /clients/{id} does, and
// leaves other clients' tokens alone.
func TestEditClientDeleteRevokesTokens(t *testing.T) {
	alice := refreshRecheckWhoIs(501, "alice@example.com", nil)
	srv := setupTestServer(t, newTestWhoIsClient(t, alice, false))
	srv.refreshToken = make(map[string]*AuthRequest)
	srv.funnelClients["other-client"] = &FunnelClient{ID: "other-client", Secret: "other-secret"}

	for _, id := range []string{"test-client", "other-client"} {
		ar := &AuthRequest{
			ClientID:   id,
			FunnelRP:   srv.funnelClients[id],
			RemoteUser: alice,
			ValidTill:  time.Now().Add(time.Hour),
		}
		srv.code[id+"-code"] = ar
		srv.accessToken[id+"-at"] = ar
		srv.refreshToken[id+"-rt"] = ar
	}

	form := url.Values{"action": {"delete"}}
	req := httptest.NewRequest("POST", "/edit/test-client", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	srv.handleEditClient(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("delete: got %d: %s", rr.Code, rr.Body.String())
	}
	if _, ok := srv.funnelClients["test-client"]; ok {
		t.Fatal("client still registered after delete")
	}

	stores := []struct {
		suffix string
		m      map[string]*AuthRequest
	}{
		{"-code", srv.code},
		{"-at", srv.accessToken},
		{"-rt", srv.refreshToken},
	}
	for _, st := range stores {
		if _, ok := st.m["test-client"+st.suffix]; ok {
			t.Errorf("test-client%s still present after delete", st.suffix)
		}
		if _, ok := st.m["other-client"+st.suffix]; !ok {
			t.Errorf("other-client%s was removed", st.suffix)
		}
	}

	// The deleted client's refresh token no longer works.
	form = url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {"test-client-rt"},
		"client_id":     {"test-client"},
		"client_secret": {"test-secret"},
	}
	req = httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	srv.serveToken(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), ecInvalidGrant) {
		t.Errorf("refresh after delete: got %d, want 400 invalid_grant", rr.Code)
	}
}

// TestCreatedClientForm checks the page that a create returns. A second
// submit of that page must edit the new client, and that page must show
// the secret only once.
func TestCreatedClientForm(t *testing.T) {
	srv := setupTestServer(t, nil)
	srv.bypassAppCapCheck = true
	delete(srv.funnelClients, "test-client")

	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("POST %s: got %d: %s", path, rr.Code, rr.Body.String())
		}
		return rr
	}

	created := post("/new", url.Values{"name": {"App"}, "redirect_uris": {"https://rp.example.com/cb"}})
	if len(srv.funnelClients) != 1 {
		t.Fatalf("after create: got %d clients, want 1", len(srv.funnelClients))
	}
	var client *FunnelClient
	for _, c := range srv.funnelClients {
		client = c
	}
	if !strings.Contains(created.Body.String(), client.Secret) {
		t.Error("create response does not show the client secret")
	}

	form := regexp.MustCompile(`<form[^>]*>`).FindString(created.Body.String())
	if form == "" {
		t.Fatal("create response has no form")
	}
	// A browser posts a form that has no action to the URL of the page.
	action := "/new"
	if m := regexp.MustCompile(`action="([^"]+)"`).FindStringSubmatch(form); m != nil {
		action = m[1]
	}
	post(action, url.Values{"name": {"Renamed"}, "redirect_uris": {"https://rp.example.com/cb"}})
	if len(srv.funnelClients) != 1 {
		t.Fatalf("after second submit: got %d clients, want 1", len(srv.funnelClients))
	}
	if client.Name != "Renamed" {
		t.Errorf("client name = %q, want %q", client.Name, "Renamed")
	}

	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, httptest.NewRequest("GET", "/edit/"+client.ID, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /edit/%s: got %d", client.ID, rr.Code)
	}
	if strings.Contains(rr.Body.String(), client.Secret) {
		t.Error("edit page shows the client secret again")
	}
}
