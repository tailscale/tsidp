// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// ported from https://github.com/tailscale/tailscale/blob/3e4b0c1516819ea47a90189a4f116a2e44b97e39/cmd/tsidp/tsidp_test.go#L702
// - changed idpServer -> IDPServer
// - changed authRequest -> AuthRequest
// all other logic kept the same as the original
func TestExtraUserInfo(t *testing.T) {
	tests := []struct {
		name           string
		caps           tailcfg.PeerCapMap
		tokenValidTill time.Time
		expected       map[string]any
		expectError    bool
	}{
		{
			name:           "extra claim",
			tokenValidTill: time.Now().Add(1 * time.Minute),
			caps: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: {
					mustMarshalJSON(t, capRule{
						IncludeInUserInfo: true,
						ExtraClaims: map[string]any{
							"foo": []string{"bar"},
						},
					}),
				},
			},
			expected: map[string]any{
				"foo": []any{"bar"},
			},
		},
		{
			name:           "duplicate claim distinct values",
			tokenValidTill: time.Now().Add(1 * time.Minute),
			caps: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: {
					mustMarshalJSON(t, capRule{
						IncludeInUserInfo: true,
						ExtraClaims: map[string]any{
							"foo": []string{"bar", "foobar"},
						},
					}),
				},
			},
			expected: map[string]any{
				"foo": []any{"bar", "foobar"},
			},
		},
		{
			name:           "multiple extra claims",
			tokenValidTill: time.Now().Add(1 * time.Minute),
			caps: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: {
					mustMarshalJSON(t, capRule{
						IncludeInUserInfo: true,
						ExtraClaims: map[string]any{
							"foo": "bar",
							"bar": "foo",
						},
					}),
				},
			},
			expected: map[string]any{
				"foo": "bar",
				"bar": "foo",
			},
		},
		{
			name:           "empty extra claims",
			caps:           tailcfg.PeerCapMap{},
			tokenValidTill: time.Now().Add(1 * time.Minute),
			expected:       map[string]any{},
		},
		{
			name:           "attempt to overwrite protected claim",
			tokenValidTill: time.Now().Add(1 * time.Minute),
			caps: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: {
					mustMarshalJSON(t, capRule{
						IncludeInUserInfo: true,
						ExtraClaims: map[string]any{
							"sub": "should-not-overwrite",
							"foo": "ok",
						},
					}),
				},
			},
			expectError: true,
		},
		{
			name:           "extra claim omitted",
			tokenValidTill: time.Now().Add(1 * time.Minute),
			caps: tailcfg.PeerCapMap{
				tailcfg.PeerCapabilityTsIDP: {
					mustMarshalJSON(t, capRule{
						IncludeInUserInfo: false,
						ExtraClaims: map[string]any{
							"foo": "ok",
						},
					}),
				},
			},
			expected: map[string]any{},
		},
		{
			name:           "expired token",
			caps:           tailcfg.PeerCapMap{},
			tokenValidTill: time.Now().Add(-1 * time.Minute),
			expected:       map[string]any{},
			expectError:    true,
		},
	}
	token := "valid-token"

	// Create a fake tailscale Node
	node := &tailcfg.Node{
		ID:   123,
		Name: "test-node.test.ts.net.",
		User: 456,
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			// Construct the remote user
			profile := tailcfg.UserProfile{
				LoginName:     "alice@example.com",
				DisplayName:   "Alice Example",
				ProfilePicURL: "https://example.com/alice.jpg",
			}

			remoteUser := &apitype.WhoIsResponse{
				Node:        node,
				UserProfile: &profile,
				CapMap:      tt.caps,
			}

			// Insert a valid token into the idpServer
			s := &IDPServer{
				accessToken: map[secretHash]*AuthRequest{
					hashSecret(token): {
						ValidTill:  tt.tokenValidTill,
						RemoteUser: remoteUser,
						Scopes:     []string{"openid", "email", "profile"},
					},
				},
			}

			// Construct request
			req := httptest.NewRequest("GET", "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()

			// Call the method under test
			s.serveUserInfo(rr, req)

			if tt.expectError {
				if rr.Code == http.StatusOK {
					t.Fatalf("expected error, got %d: %s", rr.Code, rr.Body.String())
				}
				return
			}

			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200 OK, got %d: %s", rr.Code, rr.Body.String())
			}

			var resp map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("failed to parse JSON response: %v", err)
			}

			// Construct expected
			tt.expected["sub"] = remoteUser.Node.User.String()
			tt.expected["name"] = profile.DisplayName
			tt.expected["email"] = profile.LoginName
			tt.expected["picture"] = profile.ProfilePicURL
			tt.expected["username"], _, _ = strings.Cut(profile.LoginName, "@")

			gotNormalized := normalizeMap(t, resp)
			expectedNormalized := normalizeMap(t, tt.expected)

			if !reflect.DeepEqual(gotNormalized, expectedNormalized) {
				t.Errorf("UserInfo mismatch:\n got: %#v\nwant: %#v", gotNormalized, expectedNormalized)
			}
		})
	}
}

func TestUserInfoRealishEmail(t *testing.T) {

	// Create a fake tailscale Node
	token := "valid-token"
	node := &tailcfg.Node{
		ID:   123,
		Name: "user-node.test.ts.net.",
		User: 456,
	}

	for _, loginName := range []string{"alice@github", "bob@passkey"} {
		t.Run("Testing: "+loginName, func(t *testing.T) {
			// Construct the remote user
			profile := tailcfg.UserProfile{
				LoginName: loginName,
			}

			remoteUser := &apitype.WhoIsResponse{
				Node:        node,
				UserProfile: &profile,
			}

			// Insert a valid token into the idpServer
			s := &IDPServer{
				accessToken: map[secretHash]*AuthRequest{
					hashSecret(token): {
						ValidTill:  time.Now().Add(1 * time.Minute),
						RemoteUser: remoteUser,
						Scopes:     []string{"openid", "email"},
					},
				},
			}
			s.SetServerURL("test-idp.test.ts.net", 443)

			// Construct request
			req := httptest.NewRequest("GET", "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()

			s.ServeHTTP(rr, req)

			var resp map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("failed to parse JSON response: %v", err)
			}

			expected := fmt.Sprintf("%s.%s", profile.LoginName, s.hostname)
			if resp["email"] != expected {
				t.Errorf("expected email to be %s, got %s", expected, resp["email"])
			}
		})
	}

}

// TestUserInfoScopeEnforcement tests that /userinfo only returns the email and
// profile claims when the corresponding scopes were granted to the token,
// matching the ID token behavior (OIDC Core section 5.4). A token granted
// only "openid" must not disclose the user's email, name, picture, or username.
func TestUserInfoScopeEnforcement(t *testing.T) {
	for _, tt := range []struct {
		name    string
		scopes  []string
		wantSet map[string]bool // claims that must be present
	}{
		{
			name:    "openid only",
			scopes:  []string{"openid"},
			wantSet: map[string]bool{"sub": true},
		},
		{
			name:    "openid email",
			scopes:  []string{"openid", "email"},
			wantSet: map[string]bool{"sub": true, "email": true},
		},
		{
			name:    "openid profile",
			scopes:  []string{"openid", "profile"},
			wantSet: map[string]bool{"sub": true, "name": true, "picture": true, "username": true},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			token := "scoped-token"
			profile := tailcfg.UserProfile{
				LoginName:     "alice@example.com",
				DisplayName:   "Alice Example",
				ProfilePicURL: "https://example.com/alice.jpg",
			}
			s := &IDPServer{
				accessToken: map[secretHash]*AuthRequest{
					hashSecret(token): {
						ValidTill: time.Now().Add(1 * time.Minute),
						Scopes:    tt.scopes,
						RemoteUser: &apitype.WhoIsResponse{
							Node:        &tailcfg.Node{ID: 123, User: 456},
							UserProfile: &profile,
						},
					},
				},
			}
			s.SetServerURL("test-idp.test.ts.net", 443)

			req := httptest.NewRequest("GET", "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(resp) != len(tt.wantSet) {
				t.Errorf("got claims %v, want exactly %v", resp, tt.wantSet)
			}
			for claim := range tt.wantSet {
				if _, ok := resp[claim]; !ok {
					t.Errorf("missing expected claim %q in %v", claim, resp)
				}
			}
			for claim := range resp {
				if !tt.wantSet[claim] {
					t.Errorf("claim %q disclosed without its scope in %v", claim, resp)
				}
			}
		})
	}
}
