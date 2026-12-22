// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// savedTokens is a saved token file, with made-up values.
const savedTokens = `{"made-up-refresh-token":{
	"client_id":"test-client","nonce":"n-1","redirect_uri":"https://rp.example.com/callback",
	"scopes":["openid","email"],"valid_till":"2099-01-01T00:00:00Z",
	"node_id":123,"node_name":"laptop.example.ts.net.",
	"node_key":"nodekey:0102030405060708091011121314151617181920212223242526272829303132",
	"user_id":456,"addresses":["100.64.0.1/32"],
	"login_name":"user@example.com","display_name":"Test User","profile_pic_url":"https://example.com/p.png",
	"cap_map":{"tailscale.com/cap/tsidp":[{"extraClaims":{"groups":["group:example"]}}]}}}
`

// savedUser is what WhoIs returns for the node that savedTokens was issued to.
func savedUser() *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:        123,
			Name:      "laptop.example.ts.net.",
			User:      456,
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		},
		UserProfile: &tailcfg.UserProfile{ID: 456, LoginName: "user@example.com", DisplayName: "Test User"},
	}
}

func startFromDir(t *testing.T, dir string) *IDPServer {
	t.Helper()
	return startWithWhoIs(t, dir, &whoisRoundTripper{response: savedUser()})
}

// startWithWhoIs starts a server from the state in dir, answering WhoIs
// lookups with rt.
func startWithWhoIs(t *testing.T, dir string, rt http.RoundTripper) *IDPServer {
	t.Helper()
	s := New(&local.Client{Transport: rt}, dir, false, false, false)
	s.SetServerURL("idp.example.ts.net", 443)
	s.SetFunnelClients(map[string]*FunnelClient{
		"test-client": {ID: "test-client", Secret: "test-secret", RedirectURIs: []string{"https://rp.example.com/callback"}},
	})
	if err := s.LoadRefreshTokens(); err != nil {
		t.Fatalf("LoadRefreshTokens: %v", err)
	}
	return s
}

func refresh(s *IDPServer, token, secret string) *httptest.ResponseRecorder {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
		"client_id":     {"test-client"},
		"client_secret": {secret},
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr
}

func savedTokensDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, refreshTokensFile), []byte(savedTokens), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadSavedRefreshTokens(t *testing.T) {
	s := startFromDir(t, savedTokensDir(t))
	ar := s.refreshToken["made-up-refresh-token"]
	if ar == nil {
		t.Fatal("saved token was not loaded")
	}
	if ar.ClientID != "test-client" || ar.FunnelRP == nil || ar.ValidTill.Year() != 2099 {
		t.Errorf("unexpected request: %+v", ar)
	}
	who := ar.RemoteUser
	if who.Node.User != tailcfg.UserID(456) || who.Node.ID != 123 || len(who.Node.Addresses) != 1 ||
		who.UserProfile.LoginName != "user@example.com" || len(who.CapMap) != 1 {
		t.Errorf("unexpected user: %+v %+v %v", who.Node, who.UserProfile, who.CapMap)
	}
	if rr := refresh(s, "made-up-refresh-token", "test-secret"); rr.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", rr.Code, rr.Body)
	}
}

// The user re-check after a restart has only the saved record to go on.
func TestSavedTokenIsRecheckedAtTheSavedAddress(t *testing.T) {
	rec := &addrRecorder{whoisRoundTripper: &whoisRoundTripper{response: savedUser()}}
	s := startWithWhoIs(t, savedTokensDir(t), rec)
	if rr := refresh(s, "made-up-refresh-token", "test-secret"); rr.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", rr.Code, rr.Body)
	}
	if len(rec.addrs) != 1 || rec.addrs[0] != "100.64.0.1" {
		t.Errorf("WhoIs lookups %q, want one for 100.64.0.1", rec.addrs)
	}
}

func TestDeletedClientTokensStayDeletedAfterRestart(t *testing.T) {
	dir := savedTokensDir(t)
	s := startFromDir(t, dir)
	rr := httptest.NewRecorder()
	s.serveDeleteClient(rr, httptest.NewRequest("DELETE", "/clients/test-client", nil), "test-client")
	if rr.Code != http.StatusNoContent {
		t.Fatalf("delete client: %d %s", rr.Code, rr.Body)
	}
	if rr := refresh(startFromDir(t, dir), "made-up-refresh-token", "test-secret"); rr.Code != http.StatusBadRequest {
		t.Errorf("refresh after delete and restart: %d %s", rr.Code, rr.Body)
	}
}

func TestRefreshedTokenSurvivesRestart(t *testing.T) {
	dir := savedTokensDir(t)
	rr := refresh(startFromDir(t, dir), "made-up-refresh-token", "test-secret")
	if rr.Code != http.StatusOK {
		t.Fatalf("first refresh: %d %s", rr.Code, rr.Body)
	}
	next := refreshTokenFrom(t, rr)
	if rr := refresh(startFromDir(t, dir), next, "test-secret"); rr.Code != http.StatusOK {
		t.Fatalf("refresh after restart: %d %s", rr.Code, rr.Body)
	}
}

func refreshTokenFrom(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var resp oidcTokenResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || resp.RefreshToken == "" {
		t.Fatalf("no refresh token in response: %v %s", err, rr.Body)
	}
	return resp.RefreshToken
}
