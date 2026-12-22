// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

// A Funnel request's RemoteAddr is the Funnel relay node, which WhoIs
// resolves. Over Funnel, only funnel client credentials may identify a caller.

func funnelWhoIs(t *testing.T) *IDPServer {
	t.Helper()
	lc := newTestWhoIsClient(t, &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{ID: 999, Name: "funnel-relay"},
		UserProfile: &tailcfg.UserProfile{LoginName: "relay@example.com"},
	}, false)
	s := setupTestServer(t, lc)
	s.accessToken["live-token"] = &AuthRequest{
		ClientID:       "test-client",
		ValidTill:      time.Now().Add(5 * time.Minute),
		IssuedAt:       time.Now(),
		NotValidBefore: time.Now(),
		RemoteUser: &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{ID: 1, User: 42},
			UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
		},
	}
	return s
}

func introspect(t *testing.T, s *IDPServer, form url.Values, funnel bool, remote string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("POST", "/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remote
	if funnel {
		req.Header.Set("Tailscale-Funnel-Request", "true")
	}
	rr := httptest.NewRecorder()
	s.serveIntrospect(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rr.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp
}

func TestIdentifyClientRefusesNodeAndLocalOverFunnel(t *testing.T) {
	s := funnelWhoIs(t)
	for _, remote := range []string{"100.64.0.9:4242", "127.0.0.1:4242"} {
		req := httptest.NewRequest("POST", "/introspect", nil)
		req.RemoteAddr = remote
		req.Header.Set("Tailscale-Funnel-Request", "true")
		if got := s.identifyClient(req); got != "" {
			t.Errorf("over funnel from %s: identifyClient = %q, want \"\"", remote, got)
		}
	}
}

func TestIntrospectOverFunnelWithoutCredentialsIsInactive(t *testing.T) {
	s := funnelWhoIs(t)
	resp := introspect(t, s, url.Values{"token": {"live-token"}}, true, "100.64.0.9:4242")
	if resp["active"] != false {
		t.Fatalf("active = %v, want false", resp["active"])
	}
	for _, k := range []string{"username", "sub", "client_id", "aud"} {
		if _, ok := resp[k]; ok {
			t.Errorf("response discloses %q over funnel without credentials", k)
		}
	}
}

func TestIntrospectOverFunnelWithClientCredentialsStillWorks(t *testing.T) {
	s := funnelWhoIs(t)
	form := url.Values{"token": {"live-token"}, "client_id": {"test-client"}, "client_secret": {"test-secret"}}
	resp := introspect(t, s, form, true, "100.64.0.9:4242")
	if resp["active"] != true {
		t.Fatalf("active = %v, want true for an authenticated funnel client", resp["active"])
	}
}

// funnelConnRequest marks req as a Funnel request the way production does:
// tsidp-server.go stores the accepted net.Conn in the context under CtxConn,
// and over Funnel that conn is an *ipn.FunnelConn, possibly inside TLS. No
// Tailscale-Funnel-Request header is set.
func funnelConnRequest(t *testing.T, req *http.Request, wrapTLS bool) *http.Request {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	var c net.Conn = &ipn.FunnelConn{Conn: a}
	if wrapTLS {
		c = tls.Server(c, &tls.Config{})
	}
	return req.WithContext(context.WithValue(req.Context(), CtxConn{}, c))
}

func TestIdentifyClientRefusesFunnelConnWithoutHeader(t *testing.T) {
	s := funnelWhoIs(t)
	for _, wrapTLS := range []bool{false, true} {
		req := httptest.NewRequest("POST", "/introspect", nil)
		req.RemoteAddr = "100.64.0.9:4242"
		req = funnelConnRequest(t, req, wrapTLS)
		if got := s.identifyClient(req); got != "" {
			t.Errorf("FunnelConn in context (tls=%v): identifyClient = %q, want \"\"", wrapTLS, got)
		}
	}
}

func TestIntrospectOverFunnelConnWithoutCredentialsIsInactive(t *testing.T) {
	s := funnelWhoIs(t)
	form := url.Values{"token": {"live-token"}}
	req := httptest.NewRequest("POST", "/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "100.64.0.9:4242"
	req = funnelConnRequest(t, req, true)
	rr := httptest.NewRecorder()
	s.serveIntrospect(rr, req)
	var resp map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["active"] != false || resp["username"] != nil {
		t.Fatalf("over a FunnelConn without credentials: %v, want active false and no username", resp)
	}
}

func TestIntrospectOverFunnelWithWrongSecretIsInactive(t *testing.T) {
	s := funnelWhoIs(t)
	form := url.Values{"token": {"live-token"}, "client_id": {"test-client"}, "client_secret": {"wrong"}}
	resp := introspect(t, s, form, true, "100.64.0.9:4242")
	if resp["active"] != false {
		t.Fatalf("active = %v, want false for a wrong secret over funnel", resp["active"])
	}
}

func TestTokenExchangeOverFunnelWithoutCredentialsIsRefused(t *testing.T) {
	s := funnelWhoIs(t)
	s.enableSTS = true
	// The subject user may exchange for any audience, so without the fix the
	// exchange succeeds (200, a new token) rather than failing on the grant.
	s.accessToken["live-token"].RemoteUser.CapMap = tailcfg.PeerCapMap{
		tailcfg.PeerCapabilityTsIDP: {mustMarshalJSON(t, capRule{Users: []string{"*"}, Resources: []string{"*"}})},
	}
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {"live-token"},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"audience":           {"https://resource.example.com"},
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "100.64.0.9:4242"
	req = funnelConnRequest(t, req, true)
	rr := httptest.NewRecorder()
	s.serveToken(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("token exchange over funnel without credentials: status %d, want 401; body %s", rr.Code, rr.Body)
	}
}

func TestIntrospectFromTailnetNodeStillWorks(t *testing.T) {
	s := funnelWhoIs(t)
	resp := introspect(t, s, url.Values{"token": {"live-token"}}, false, "100.64.0.9:4242")
	if resp["active"] != true {
		t.Fatalf("active = %v, want true for a tailnet node not over funnel", resp["active"])
	}
}
