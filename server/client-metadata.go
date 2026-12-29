// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// OAuth Client ID Metadata Documents (CIMD) let a client use an https URL as
// its client_id. The JSON document at that URL holds its redirect URIs, so the
// client needs neither registration nor a secret.
//
// https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00

const (
	clientMetadataTimeout = 5 * time.Second
	clientMetadataMaxSize = 5 << 10 // recommended maximum, section 6.6
)

// SetCIMDAllowedHosts sets the hosts whose client metadata documents tsidp
// accepts. With no hosts, clients can't use a URL as their client_id.
func (s *IDPServer) SetCIMDAllowedHosts(hosts []string) {
	s.cimdAllowedHosts = hosts
}

// isMetadataClientID reports whether clientID names a metadata document that
// tsidp is configured to look at.
func (s *IDPServer) isMetadataClientID(clientID string) bool {
	return len(s.cimdAllowedHosts) > 0 && strings.HasPrefix(clientID, "https://")
}

// fetchMetadataClient returns the client described by the metadata document at
// clientID. The document is fetched on every sign-in, so a change to it, such
// as a removed redirect URI, applies at once.
func (s *IDPServer) fetchMetadataClient(ctx context.Context, clientID string) (*FunnelClient, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return nil, errors.New("client_id is not a valid URL")
	}
	segments := strings.Split(u.Path, "/")
	if u.Path == "" || u.User != nil || strings.Contains(clientID, "#") ||
		slices.Contains(segments, ".") || slices.Contains(segments, "..") {
		return nil, errors.New("client_id URL must have a path and no credentials, fragment or dot segments")
	}
	// The allow-list also decides where tsidp sends requests.
	if !slices.Contains(s.cimdAllowedHosts, strings.ToLower(u.Host)) {
		return nil, fmt.Errorf("client_id host %q is not in -cimd-allowed-hosts", u.Host)
	}

	body, err := s.fetchMetadataDocument(ctx, clientID)
	if err != nil {
		slog.Warn("could not fetch client metadata", slog.String("client_id", clientID), slog.Any("error", err))
		return nil, errors.New("could not fetch client metadata")
	}
	var doc struct {
		ClientID     string   `json:"client_id"`
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
		AuthMethod   string   `json:"token_endpoint_auth_method"`
		// ChatGPT lists every method it can use here, and the one it prefers above.
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("client metadata is not valid: %w", err)
	}
	if doc.ClientID != clientID {
		return nil, fmt.Errorf("client metadata is for client_id %q", doc.ClientID)
	}
	// These clients run in the cloud, so a code only ever goes to an https URL.
	redirectURIs := slices.DeleteFunc(doc.RedirectURIs, func(uri string) bool {
		return !strings.HasPrefix(uri, "https://")
	})
	if doc.ClientName == "" || len(redirectURIs) == 0 {
		return nil, errors.New("client metadata must have a client_name and an https redirect URI")
	}
	if doc.AuthMethod != "" && doc.AuthMethod != "none" && !slices.Contains(doc.AuthMethods, "none") {
		return nil, fmt.Errorf("client metadata asks for token endpoint auth method %q, only \"none\" is supported", doc.AuthMethod)
	}

	return &FunnelClient{
		ID:           clientID,
		Name:         doc.ClientName,
		RedirectURIs: redirectURIs,
		fromMetadata: true,
	}, nil
}

func (s *IDPServer) fetchMetadataDocument(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, clientMetadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	hc := &http.Client{
		Transport: s.cimdTransport,
		// A redirect could lead to a host that isn't allowed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("got HTTP status %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, clientMetadataMaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > clientMetadataMaxSize {
		return nil, fmt.Errorf("document is larger than %d bytes", clientMetadataMaxSize)
	}
	return body, nil
}

// consentPageData is the data for the ui-consent.html template.
type consentPageData struct {
	ClientHost  string
	ClientName  string
	LoginName   string
	RedirectURI string
	Scopes      []string
	Params      url.Values // the authorization request, sent back with the answer
}

// confirmMetadataClient asks the user whether to sign in to the metadata client
// in ar. It reports whether they approved; if not, it has written the response.
//
// Nobody on the tailnet vouched for a metadata client by registering it. Without
// this question, any link on the internet could start a sign-in and have a code
// issued with no more than a click.
func (s *IDPServer) confirmMetadataClient(w http.ResponseWriter, r *http.Request, ar *AuthRequest) bool {
	// Only a form post counts as an answer, never the URL. The mux refuses
	// cross-origin posts, so the answer comes from the page below.
	switch r.PostForm.Get("consent") {
	case "approve":
		return true
	case "cancel":
		redirectAuthError(w, r, ar.RedirectURI, ecAccessDenied, "user canceled the sign-in", r.Form.Get("state"))
		return false
	}

	clientURL, _ := url.Parse(ar.ClientID) // parsed before, so it can't fail
	params := r.Form
	params.Del("consent") // or it would win over the button

	var buf bytes.Buffer
	if err := consentTmpl.ExecuteTemplate(&buf, "base", consentPageData{
		ClientHost:  clientURL.Host,
		ClientName:  ar.FunnelRP.Name,
		LoginName:   ar.RemoteUser.UserProfile.LoginName,
		RedirectURI: ar.RedirectURI,
		Scopes:      ar.Scopes,
		Params:      params,
	}); err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, ecServerError, "failed to render consent page", err)
		return false
	}
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := buf.WriteTo(w); err != nil {
		slog.Error("failed to write consent page", slog.Any("error", err))
	}
	return false
}
