// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

const firstToken = "first-refresh-token"

// rotationServer returns a server that holds firstToken, and the WhoIs
// transport that answers its user re-checks.
func rotationServer() (*IDPServer, *whoisRoundTripper) {
	user := func() *apitype.WhoIsResponse {
		return &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				ID:        123,
				Name:      "laptop.example.ts.net.",
				User:      456,
				Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
			},
			UserProfile: &tailcfg.UserProfile{ID: 456, LoginName: "user@example.com"},
		}
	}
	whois := &whoisRoundTripper{response: user()}
	s := New(&local.Client{Transport: whois}, "", false, false, false)
	s.SetServerURL("idp.example.ts.net", 443)
	client := &FunnelClient{ID: "test-client", Secret: "test-secret", RedirectURIs: []string{"https://rp.example.com/callback"}}
	s.SetFunnelClients(map[string]*FunnelClient{client.ID: client})
	s.refreshToken = map[string]*AuthRequest{firstToken: {
		ClientID:    client.ID,
		FunnelRP:    client,
		RedirectURI: client.RedirectURIs[0],
		Scopes:      []string{"openid"},
		ValidTill:   time.Now().Add(RefreshTokenDuration),
		RemoteUser:  user(),
	}}
	return s, whois
}

func refreshForm(token, secret string) string {
	return url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
		"client_id":     {"test-client"},
		"client_secret": {secret},
	}.Encode()
}

// replacement returns the refresh token in a token response.
func replacement(t *testing.T, body []byte) string {
	t.Helper()
	var resp oidcTokenResponse
	if err := json.Unmarshal(body, &resp); err != nil || resp.RefreshToken == "" {
		t.Fatalf("no refresh token in response: %v %s", err, body)
	}
	return resp.RefreshToken
}

// grant refreshes with token and returns the replacement, if one was issued.
func grant(t *testing.T, s *IDPServer, token, secret string, want int) string {
	t.Helper()
	req := httptest.NewRequest("POST", "/token", strings.NewReader(refreshForm(token, secret)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	if rr.Code != want {
		t.Fatalf("status %d, want %d: %s", rr.Code, want, rr.Body)
	}
	if want == http.StatusBadRequest && !strings.Contains(rr.Body.String(), "invalid_grant") {
		t.Fatalf("got %s, want invalid_grant", rr.Body)
	}
	if want != http.StatusOK {
		return ""
	}
	return replacement(t, rr.Body.Bytes())
}

// A browser can drop the request after tsidp has answered it, so it comes back
// much later with the old token.
func TestUnreceivedRefreshTokenCanBeRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := rotationServer()
		grant(t, s, firstToken, "test-secret", http.StatusOK)
		time.Sleep(11 * time.Second)
		s.CleanupExpiredTokens()
		grant(t, s, firstToken, "test-secret", http.StatusOK)
	})
}

// Two browser tabs can refresh with one cookie at the same moment.
func TestConcurrentRefreshWithOneToken(t *testing.T) {
	s, _ := rotationServer()
	srv := httptest.NewServer(s)
	defer srv.Close()

	bodies := make(chan []byte, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(refreshForm(firstToken, "test-secret")))
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status %d: %s", resp.StatusCode, body)
				return
			}
			bodies <- body
		}()
	}
	wg.Wait()
	close(bodies)
	for body := range bodies {
		grant(t, s, replacement(t, body), "test-secret", http.StatusOK)
	}
}

func TestUsingReplacementRetiresRefreshToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := rotationServer()
		next := grant(t, s, firstToken, "test-secret", http.StatusOK)

		// A refused request leaves the old token alone.
		grant(t, s, next, "wrong-secret", http.StatusUnauthorized)
		time.Sleep(11 * time.Second)
		grant(t, s, firstToken, "test-secret", http.StatusOK)

		grant(t, s, next, "test-secret", http.StatusOK)
		time.Sleep(6 * time.Second)
		grant(t, s, firstToken, "test-secret", http.StatusOK)
		time.Sleep(5 * time.Second)
		grant(t, s, firstToken, "test-secret", http.StatusBadRequest)
	})
}

// A refresh that fails the user re-check must not touch any token, and neither
// the used token nor its replacement may get past it.
func TestFailedUserRecheckRefusesBothRefreshTokens(t *testing.T) {
	tests := map[string]func(*whoisRoundTripper){
		"node gone":                  func(rt *whoisRoundTripper) { rt.err = true },
		"node owned by someone else": func(rt *whoisRoundTripper) { rt.response.Node.User = 999 },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			s, whois := rotationServer()
			next := grant(t, s, firstToken, "test-secret", http.StatusOK)
			ends := map[string]time.Time{next: s.refreshToken[next].ValidTill, firstToken: s.refreshToken[firstToken].ValidTill}

			change(whois)
			for token, end := range ends {
				grant(t, s, token, "test-secret", http.StatusBadRequest)
				if ar := s.refreshToken[token]; ar == nil || !ar.ValidTill.Equal(end) {
					t.Error("a refused refresh changed a token")
				}
			}
		})
	}
}
