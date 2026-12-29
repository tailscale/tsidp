// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testCodeVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" // S256, from RFC 7636 appendix B
)

// newMetadataTestServer returns a tsidp server that accepts metadata documents
// from a local HTTPS server, and the client_id of the document that handler
// serves there.
func newMetadataTestServer(t *testing.T, handler func(w http.ResponseWriter, clientID string)) (srv *IDPServer, clientID string) {
	t.Helper()
	docs := httptest.NewUnstartedServer(nil)
	docs.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, docs.URL+r.URL.Path)
	})
	docs.StartTLS()
	t.Cleanup(docs.Close)

	srv = setupTestServer(t, newTestWhoIsClient(t, refreshRecheckWhoIs(501, "alice@example.com", nil), false))
	srv.SetCIMDAllowedHosts([]string{strings.TrimPrefix(docs.URL, "https://")})
	srv.cimdTransport = docs.Client().Transport
	return srv, docs.URL + "/client.json"
}

// serveTestMetadata serves a document like the one that Claude publishes.
func serveTestMetadata(w http.ResponseWriter, clientID string) {
	json.NewEncoder(w).Encode(map[string]any{
		"client_id":                  clientID,
		"client_name":                "Test <App>",
		"redirect_uris":              []string{"https://app.example.com/callback", "http://app.example.com/callback"},
		"token_endpoint_auth_method": "none",
	})
}

func testAuthorizeParams(clientID string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"https://app.example.com/callback"},
		"resource":              {"https://mcp.example.com/mcp"},
		"state":                 {`test "state" & <more>`},
		"scope":                 {"openid email"},
		"code_challenge":        {testCodeChallenge},
		"code_challenge_method": {"S256"},
	}
}

// serve sends a request through the whole server. A nil form makes it a GET,
// otherwise it is posted.
func serve(srv *IDPServer, target string, form url.Values, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	if form != nil {
		req = httptest.NewRequest("POST", target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

var (
	hiddenInputRE = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
	formRE        = regexp.MustCompile(`<form method="POST" action="([^"]*)"`)
)

// submitConsentPage sends what a browser does when the user presses the
// button with the given consent value.
func submitConsentPage(t *testing.T, srv *IDPServer, page, consent string) *httptest.ResponseRecorder {
	t.Helper()
	action := formRE.FindStringSubmatch(page)
	if action == nil || !strings.Contains(page, `<button type="submit" name="consent" value="`+consent+`"`) {
		t.Fatalf("consent page has no form with a %q button:\n%s", consent, page)
	}
	form := url.Values{}
	for _, m := range hiddenInputRE.FindAllStringSubmatch(page, -1) {
		form.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	form.Add("consent", consent) // after the inputs, as in the page
	return serve(srv, action[1], form, "Sec-Fetch-Site", "same-origin")
}

func redirectParams(t *testing.T, rr *httptest.ResponseRecorder) url.Values {
	t.Helper()
	if rr.Code != http.StatusFound {
		t.Fatalf("got status %d, want a redirect: %s", rr.Code, rr.Body)
	}
	u, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// TestMetadataClientSignIn signs a client in with nothing but its metadata
// document: the user approves in the browser, then the client gets its tokens
// over Funnel, without a secret.
func TestMetadataClientSignIn(t *testing.T) {
	srv, clientID := newMetadataTestServer(t, serveTestMetadata)
	params := testAuthorizeParams(clientID)
	clientHost := srv.cimdAllowedHosts[0]

	page := serve(srv, "/authorize?"+params.Encode(), nil)
	if page.Code != http.StatusOK {
		t.Fatalf("got status %d, want the consent page: %s", page.Code, page.Body)
	}
	shown := hiddenInputRE.ReplaceAllString(page.Body.String(), "")
	for _, want := range []string{
		clientHost, "Test &lt;App&gt;", "alice@example.com", "openid, email", params.Get("redirect_uri"), params.Get("resource"),
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("consent page doesn't show %q", want)
		}
	}
	if got := page.Header().Get("Content-Security-Policy"); got != "frame-ancestors 'none'" {
		t.Errorf("consent page can be framed: Content-Security-Policy = %q", got)
	}
	if len(srv.code) != 0 {
		t.Fatal("a code was issued before the user approved")
	}

	answer := redirectParams(t, submitConsentPage(t, srv, page.Body.String(), "approve"))
	if got, want := answer.Get("state"), params.Get("state"); got != want {
		t.Errorf("state = %q, want %q", got, want)
	}

	getTokens := func(form url.Values) (code int, tokens oidcTokenResponse) {
		t.Helper()
		rr := serve(srv, "/token", form, "Tailscale-Funnel-Request", "true")
		if rr.Code == http.StatusOK {
			if err := json.Unmarshal(rr.Body.Bytes(), &tokens); err != nil {
				t.Fatal(err)
			}
		}
		return rr.Code, tokens
	}
	code, tokens := getTokens(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {answer.Get("code")},
		"redirect_uri":  {params.Get("redirect_uri")},
		"code_verifier": {testCodeVerifier},
	})
	if code != http.StatusOK {
		t.Fatalf("token request: got status %d, want 200", code)
	}
	idToken, err := jwt.ParseSigned(tokens.IDToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var claims jwt.Claims
	if err := idToken.Claims(oidcTestingPublicKey(t), &claims); err != nil {
		t.Fatal(err)
	}
	if !claims.Audience.Contains(clientID) {
		t.Errorf("aud = %q, want %q", claims.Audience, clientID)
	}

	refresh := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {tokens.RefreshToken},
	}
	if code, _ := getTokens(refresh); code != http.StatusOK {
		t.Errorf("refresh: got status %d, want 200", code)
	}
	if code, _ := getTokens(refresh); code != http.StatusBadRequest {
		t.Errorf("second use of a refresh token: got status %d, want 400", code)
	}
}

func TestMetadataClientAuthorize(t *testing.T) {
	tests := []struct {
		name      string
		post      bool
		params    url.Values // replaces the default ones; an empty value removes one
		header    []string
		noHosts   bool
		wantCode  int
		wantError string // in the redirect
	}{
		{name: "approval from another site", post: true, params: url.Values{"consent": {"approve"}}, header: []string{"Sec-Fetch-Site", "cross-site"}, wantCode: 403},
		{name: "no PKCE", params: url.Values{"code_challenge": nil}, wantCode: 302, wantError: ecInvalidRequest},
		{name: "plain PKCE", params: url.Values{"code_challenge_method": {"plain"}}, wantCode: 302, wantError: ecInvalidRequest},
		{name: "redirect URI not in the document", params: url.Values{"redirect_uri": {"https://evil.example.com/callback"}}, wantCode: 400},
		{name: "http redirect URI", params: url.Values{"redirect_uri": {"http://app.example.com/callback"}}, wantCode: 400},
		{name: "no allowed hosts", noHosts: true, wantCode: 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, clientID := newMetadataTestServer(t, serveTestMetadata)
			if tt.noHosts {
				srv.SetCIMDAllowedHosts(nil)
			}
			params := testAuthorizeParams(clientID)
			for k, v := range tt.params {
				params[k] = v
			}
			var rr *httptest.ResponseRecorder
			if tt.post {
				rr = serve(srv, "/authorize", params, tt.header...)
			} else {
				rr = serve(srv, "/authorize?"+params.Encode(), nil, tt.header...)
			}
			if rr.Code != tt.wantCode {
				t.Fatalf("got status %d, want %d: %s", rr.Code, tt.wantCode, rr.Body)
			}
			if tt.wantError != "" {
				if got := redirectParams(t, rr); got.Get("error") != tt.wantError || got.Get("state") != params.Get("state") {
					t.Errorf("redirected with %v, want error %q and the state", got, tt.wantError)
				}
			}
			if len(srv.code) != 0 {
				t.Error("a code was issued")
			}
		})
	}
}

// TestMetadataClientCancel starts from a URL that already holds an approval,
// which must count for nothing.
func TestMetadataClientCancel(t *testing.T) {
	srv, clientID := newMetadataTestServer(t, serveTestMetadata)
	params := testAuthorizeParams(clientID)
	params.Set("consent", "approve")
	page := serve(srv, "/authorize?"+params.Encode(), nil)
	if page.Code != http.StatusOK {
		t.Fatalf("got status %d, want the consent page: %s", page.Code, page.Body)
	}
	got := redirectParams(t, submitConsentPage(t, srv, page.Body.String(), "cancel"))
	if got.Get("error") != ecAccessDenied || got.Get("state") != params.Get("state") {
		t.Errorf("redirected with %v, want error %q and the state", got, ecAccessDenied)
	}
	if len(srv.code) != 0 {
		t.Error("a code was issued")
	}
}

func TestMetadataClientTokenNeedsItsClientID(t *testing.T) {
	srv, clientID := newMetadataTestServer(t, serveTestMetadata)
	params := testAuthorizeParams(clientID)
	params.Set("consent", "approve")
	code := redirectParams(t, serve(srv, "/authorize", params)).Get("code")

	rr := serve(srv, "/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"test-client"},
		"client_secret": {"test-secret"},
		"code":          {code},
		"redirect_uri":  {params.Get("redirect_uri")},
		"code_verifier": {testCodeVerifier},
	})
	if rr.Code != http.StatusBadRequest {
		t.Errorf("got status %d, want 400: %s", rr.Code, rr.Body)
	}
}

func TestFetchMetadataClient(t *testing.T) {
	const redirects = `"redirect_uris":["https://app.example.com/callback"]`
	doc := func(format string) func(http.ResponseWriter, string) {
		return func(w http.ResponseWriter, clientID string) { fmt.Fprintf(w, format, clientID) }
	}
	tests := []struct {
		name     string
		clientID string // if set, used instead of the test document's URL
		serve    func(w http.ResponseWriter, clientID string)
		wantErr  string // empty if the client is accepted
	}{
		{name: "no auth method", serve: doc(`{"client_id":%q,"client_name":"App",` + redirects + `}`)},
		{name: "none is one of several auth methods", serve: doc(`{"client_id":%q,"client_name":"App",` + redirects + `,"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["private_key_jwt","none"]}`)},
		{name: "only private_key_jwt", serve: doc(`{"client_id":%q,"client_name":"App",` + redirects + `,"token_endpoint_auth_method":"private_key_jwt"}`), wantErr: `only "none" is supported`},
		{name: "another client_id", serve: doc(`{"client_id":"%s/","client_name":"App",` + redirects + `}`), wantErr: "is for client_id"},
		{name: "no name", serve: doc(`{"client_id":%q,` + redirects + `}`), wantErr: "must have a client_name"},
		{name: "no https redirect URI", serve: doc(`{"client_id":%q,"client_name":"App","redirect_uris":["http://localhost/callback"]}`), wantErr: "an https redirect URI"},
		{name: "not JSON", serve: doc(`<html>%s</html>`), wantErr: "is not valid"},
		{name: "too large", serve: doc(`{"client_id":%q,"client_name":"` + strings.Repeat("A", clientMetadataMaxSize) + `",` + redirects + `}`), wantErr: "could not fetch"},
		{name: "not found", serve: func(w http.ResponseWriter, _ string) { w.WriteHeader(404) }, wantErr: "could not fetch"},
		{name: "redirect is not followed", serve: func(w http.ResponseWriter, clientID string) {
			if original, ok := strings.CutSuffix(clientID, "/moved"); ok {
				serveTestMetadata(w, original)
				return
			}
			w.Header().Set("Location", clientID+"/moved")
			w.WriteHeader(302)
		}, wantErr: "could not fetch"},
		{name: "host not allowed", clientID: "https://evil.example.com/client.json", wantErr: "is not in -cimd-allowed-hosts"},
		{name: "allowed host as user name", clientID: "https://claude.ai@evil.example.com/client.json", wantErr: "no credentials"},
		{name: "no path", clientID: "https://claude.ai", wantErr: "must have a path"},
		{name: "encoded dot segments", clientID: "https://claude.ai/a/%2e%2e/client.json", wantErr: "dot segments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, clientID := newMetadataTestServer(t, func(w http.ResponseWriter, clientID string) {
				if tt.serve == nil {
					t.Error("the document was fetched")
					return
				}
				tt.serve(w, clientID)
			})
			if tt.clientID != "" {
				clientID = tt.clientID
			}
			_, err := srv.fetchMetadataClient(t.Context(), clientID)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("got error %v, want none", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("got error %v, want one with %q", err, tt.wantErr)
			}
		})
	}
}

// TestMetadataClientDiscovery checks that metadata documents are only offered
// over Funnel, where a client can't register.
func TestMetadataClientDiscovery(t *testing.T) {
	tests := []struct {
		name   string
		hosts  []string
		funnel bool
		want   bool
	}{
		{name: "allowed hosts, Funnel", hosts: []string{"claude.ai"}, funnel: true, want: true},
		{name: "allowed hosts, tailnet", hosts: []string{"claude.ai"}},
		{name: "no allowed hosts, Funnel", funnel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := setupTestServer(t, nil)
			srv.SetCIMDAllowedHosts(tt.hosts)
			var header []string
			if tt.funnel {
				header = []string{"Tailscale-Funnel-Request", "true"}
			}
			for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
				var got struct {
					Supported   bool     `json:"client_id_metadata_document_supported"`
					AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
				}
				rr := serve(srv, path, nil, header...)
				if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Supported != tt.want || slices.Contains(got.AuthMethods, "none") != tt.want {
					t.Errorf("%s: got %+v, want metadata documents supported = %v", path, got, tt.want)
				}
			}
		})
	}
}

// TestStylesheetWithoutAdminAccess makes sure that the consent page is styled
// for users who can't open the admin UI.
func TestStylesheetWithoutAdminAccess(t *testing.T) {
	srv := setupTestServer(t, nil)
	if rr := serve(srv, "/", nil); rr.Code != http.StatusForbidden {
		t.Errorf("admin UI: got status %d, want 403", rr.Code)
	}
	if rr := serve(srv, "/style.css", nil); rr.Code != http.StatusOK {
		t.Errorf("stylesheet: got status %d, want 200", rr.Code)
	}
}
