// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/util/mak"
	"tailscale.com/util/rands"
)

// FunnelClient represents an OAuth/OIDC client configuration
type FunnelClient struct {
	ID                      string    `json:"client_id"`
	Secret                  string    `json:"client_secret,omitempty"`
	Name                    string    `json:"client_name,omitempty"`
	RedirectURIs            []string  `json:"redirect_uris"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string  `json:"grant_types,omitempty"`
	ResponseTypes           []string  `json:"response_types,omitempty"`
	Scope                   string    `json:"scope,omitempty"`
	ClientURI               string    `json:"client_uri,omitempty"`
	LogoURI                 string    `json:"logo_uri,omitempty"`
	Contacts                []string  `json:"contacts,omitempty"`
	ApplicationType         string    `json:"application_type,omitempty"`
	DynamicallyRegistered   bool      `json:"dynamically_registered,omitempty"`
	CreatedAt               time.Time `json:"created_at"`

	// backwards compatibility for old clients that used a single string
	RedirectURI string `json:"redirect_uri"`

	// Static is true for clients loaded from the -clients-file. They are not
	// persisted to the state directory and cannot be changed through the UI or API.
	Static bool `json:"-"`
}

const funnelClientsFile = "oidc-funnel-clients.json"

// SetFunnelClients sets the funnel clients
func (s *IDPServer) SetFunnelClients(clients map[string]*FunnelClient) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.funnelClients = clients
}

// getFunnelClientsPath returns the path to the funnel clients file
func (s *IDPServer) getFunnelClientsPath() string {
	if s.stateDir != "" {
		return filepath.Join(s.stateDir, funnelClientsFile)
	}
	return funnelClientsFile
}

// LoadFunnelClients loads funnel clients from disk
func (s *IDPServer) LoadFunnelClients() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.getFunnelClientsPath())
	if err != nil {
		if os.IsNotExist(err) {
			// File doesn't exist yet, which is okay
			return nil
		}
		return err
	}
	defer f.Close()

	var clients map[string]*FunnelClient
	if err := json.NewDecoder(f).Decode(&clients); err != nil {
		return err
	}

	s.funnelClients = clients

	// migrate old configurations that used a single redirect_uri field
	migrationPerformed := false
	for _, c := range s.funnelClients {

		// only perform migration if there's a redirect_uri and no redirect_uris yet
		if c.RedirectURI != "" && len(c.RedirectURIs) == 0 {
			c.RedirectURIs = append(c.RedirectURIs, c.RedirectURI)
			migrationPerformed = true
		}
	}
	if migrationPerformed {
		slog.Info("Migrated old funnel clients with single redirect_uri to redirect_uris field.")
		if err := s.storeFunnelClientsLocked(); err != nil {
			return fmt.Errorf("failed to store migrated clients: %w", err)
		}
	}

	return nil
}

// ReadStaticClients reads static clients from the JSON array in the file at
// path, such as a mounted Kubernetes secret. It is exported so that the
// clients file can be checked before tsidp joins the tailnet, which is
// before the IDPServer exists. Pass the result to AddStaticClients.
func ReadStaticClients(path string) ([]*FunnelClient, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	clients, err := parseStaticClients(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return clients, nil
}

// parseStaticClients parses a JSON array of static clients. It returns an
// error for unknown fields, data after the array, missing fields, invalid
// IDs, secrets or redirect URIs, and duplicate IDs.
func parseStaticClients(r io.Reader) ([]*FunnelClient, error) {
	var entries []*struct {
		ID           string   `json:"client_id"`
		Secret       string   `json:"client_secret"`
		Name         string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the clients array")
	}

	clients := make([]*FunnelClient, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, e := range entries {
		if e == nil {
			return nil, fmt.Errorf("entry %d: must be an object, not null", i)
		}
		if e.ID == "" || e.Secret == "" || len(e.RedirectURIs) == 0 {
			return nil, fmt.Errorf("entry %d (client_id %q): client_id, client_secret and redirect_uris are required", i, e.ID)
		}
		if !isUnreserved(e.ID) || !isUnreserved(e.Secret) {
			return nil, fmt.Errorf("entry %d (client_id %q): client_id and client_secret may only contain letters, digits, '-', '.', '_' and '~'", i, e.ID)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("entry %d: duplicate client_id %q", i, e.ID)
		}
		seen[e.ID] = true
		for _, uri := range e.RedirectURIs {
			errMsg := validateRedirectURI(uri)
			if errMsg == "" && strings.TrimSpace(uri) != uri {
				errMsg = "must not start or end with whitespace"
			}
			if errMsg != "" {
				return nil, fmt.Errorf("entry %d (client_id %q): invalid redirect URI %q: %s", i, e.ID, uri, errMsg)
			}
		}

		clients = append(clients, &FunnelClient{
			ID:           e.ID,
			Secret:       e.Secret,
			Name:         e.Name,
			RedirectURIs: e.RedirectURIs,
		})
	}
	return clients, nil
}

// isUnreserved reports whether s contains only RFC 3986 unreserved
// characters. Clients form-encode their ID and secret in HTTP Basic auth
// (RFC 6749 section 2.3.1), and these are the characters that encoding
// leaves unchanged, so they work whether or not a client encodes them.
func isUnreserved(s string) bool {
	for _, c := range s {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// AddStaticClients marks clients from ReadStaticClients as static and adds
// them. Static clients are never saved to the state directory and can't be
// changed through the UI or API. Call it after LoadFunnelClients, which
// replaces all clients. It returns an error if a client has the same ID as
// a stored client.
func (s *IDPServer) AddStaticClients(clients []*FunnelClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range clients {
		if _, ok := s.funnelClients[c.ID]; ok {
			return fmt.Errorf("client_id %q in the clients file is already used by a client in the state directory; change the client_id in the clients file, or remove the existing client from %s", c.ID, s.getFunnelClientsPath())
		}
	}
	for _, c := range clients {
		c.Static = true
		mak.Set(&s.funnelClients, c.ID, c)
	}
	return nil
}

// clientResponse is a client as returned by the /clients/ API.
type clientResponse struct {
	*FunnelClient
	Static bool `json:"static,omitempty"`
}

// storeFunnelClientsLocked persists the funnel clients to disk, except static clients
// Caller must hold s.mu lock
func (s *IDPServer) storeFunnelClientsLocked() error {
	var buf bytes.Buffer

	clients := make(map[string]*FunnelClient, len(s.funnelClients))
	for id, c := range s.funnelClients {
		if c.Static {
			continue
		}

		// backwards compat. add a redirect_uri field so clients are compatible with older tsidp versions
		if c.RedirectURI == "" && len(c.RedirectURIs) > 0 {
			c.RedirectURI = c.RedirectURIs[0] // Use the first redirect URI for backwards compatibility
		}

		clients[id] = c
	}

	if err := json.NewEncoder(&buf).Encode(clients); err != nil {
		return err
	}

	return os.WriteFile(s.getFunnelClientsPath(), buf.Bytes(), 0600)
}

// serveClients handles the /clients/ endpoints for managing OAuth clients
func (s *IDPServer) serveClients(w http.ResponseWriter, r *http.Request) {
	if isFunnelRequest(r) {
		writeHTTPError(w, r, http.StatusUnauthorized, ecAccessDenied, "not available over funnel", nil)
		return
	}

	access, ok := r.Context().Value(appCapCtxKey).(*accessGrantedRules)
	if !ok {
		writeHTTPError(w, r, http.StatusForbidden, ecAccessDenied, "application capability not found", nil)
		return
	}

	// require the same level of access as the main admin UI.
	// Note: the admin UI has its own endpoints /, /new, /edit/{id}, for managing clients.
	if !access.allowAdminUI {
		writeHTTPError(w, r, http.StatusForbidden, ecAccessDenied, "application capability not granted", nil)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/clients/")
	if path == "new" {
		s.serveNewClient(w, r)
		return
	}

	if path == "" {
		s.serveGetClientsList(w, r)
		return
	}

	s.mu.Lock()
	c, ok := s.funnelClients[path]
	s.mu.Unlock()

	if !ok {
		writeHTTPError(w, r, http.StatusNotFound, ecNotFound, "client not found", nil)
		return
	}

	switch r.Method {
	case "DELETE":
		if c.Static {
			writeHTTPError(w, r, http.StatusForbidden, ecAccessDenied, "static clients from the clients file can't be changed", nil)
			return
		}
		s.serveDeleteClient(w, r, path)
	case "GET":
		json.NewEncoder(w).Encode(clientResponse{
			FunnelClient: &FunnelClient{
				ID:           c.ID,
				Name:         c.Name,
				Secret:       "",
				RedirectURIs: c.RedirectURIs,
			},
			Static: c.Static,
		})
	default:
		writeHTTPError(w, r, http.StatusMethodNotAllowed, ecInvalidRequest, "method not allowed", nil)
	}
}

// serveNewClient creates a new OAuth client
func (s *IDPServer) serveNewClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeHTTPError(w, r, http.StatusMethodNotAllowed, ecInvalidRequest, "method not allowed", nil)
		return
	}
	redirectURI := r.FormValue("redirect_uri")
	name := r.FormValue("name")
	if redirectURI == "" || name == "" {
		writeHTTPError(w, r, http.StatusBadRequest, ecInvalidRequest, "missing redirect_uri or name", nil)
		return
	}

	clientID := generateClientID()
	clientSecret := generateClientSecret()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.funnelClients == nil {
		s.funnelClients = make(map[string]*FunnelClient)
	}

	client := &FunnelClient{
		ID:           clientID,
		Secret:       clientSecret,
		Name:         name,
		RedirectURIs: splitRedirectURIs(redirectURI),
		CreatedAt:    time.Now(),
	}

	s.funnelClients[clientID] = client

	if err := s.storeFunnelClientsLocked(); err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, ecServerError, "failed to store client", err)
		return
	}

	json.NewEncoder(w).Encode(client)
}

// serveGetClientsList returns a list of all OAuth clients
func (s *IDPServer) serveGetClientsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeHTTPError(w, r, http.StatusMethodNotAllowed, ecInvalidRequest, "method not allowed", nil)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	clients := make([]clientResponse, 0, len(s.funnelClients))
	for _, c := range s.funnelClients {
		clients = append(clients, clientResponse{
			FunnelClient: &FunnelClient{
				ID:           c.ID,
				Name:         c.Name,
				Secret:       "", // Don't return secrets
				RedirectURIs: c.RedirectURIs,
				CreatedAt:    c.CreatedAt,
			},
			Static: c.Static,
		})
	}

	json.NewEncoder(w).Encode(clients)
}

// serveDeleteClient deletes an OAuth client
func (s *IDPServer) serveDeleteClient(w http.ResponseWriter, r *http.Request, clientID string) {
	if r.Method != "DELETE" {
		writeHTTPError(w, r, http.StatusMethodNotAllowed, ecInvalidRequest, "method not allowed", nil)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.funnelClients[clientID]; !ok {
		writeHTTPError(w, r, http.StatusNotFound, ecNotFound, "client not found", nil)
		return
	}

	delete(s.funnelClients, clientID)
	s.deleteClientTokensLocked(clientID)

	if err := s.storeFunnelClientsLocked(); err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, ecServerError, "failed to store clients", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// deleteClientTokensLocked removes the authorization codes, access tokens and
// refresh tokens issued to clientID.
// Caller must hold s.mu lock
func (s *IDPServer) deleteClientTokensLocked(clientID string) {
	for code, ar := range s.code {
		if ar.ClientID == clientID {
			delete(s.code, code)
		}
	}
	for token, ar := range s.accessToken {
		if ar.ClientID == clientID {
			delete(s.accessToken, token)
		}
	}
	for token, ar := range s.refreshToken {
		if ar.ClientID == clientID {
			delete(s.refreshToken, token)
		}
	}
}

// serveDynamicClientRegistration handles OAuth 2.0 Dynamic Client Registration (RFC 7591)
func (s *IDPServer) serveDynamicClientRegistration(w http.ResponseWriter, r *http.Request) {
	// Block funnel requests - dynamic registration is only available over tailnet
	if isFunnelRequest(r) {
		writeHTTPError(w, r, http.StatusUnauthorized, ecAccessDenied, "not available over funnel", nil)
		return
	}

	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "*")

	if r.Method == "OPTIONS" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != "POST" {
		writeHTTPError(w, r, http.StatusMethodNotAllowed, ecInvalidRequest, "method not allowed", nil)
		return
	}

	access, ok := r.Context().Value(appCapCtxKey).(*accessGrantedRules)
	if !ok {
		writeHTTPError(w, r, http.StatusForbidden, ecAccessDenied, "application capability not found", nil)
		return
	}

	if !access.allowDCR {
		writeHTTPError(w, r, http.StatusForbidden, ecAccessDenied, "application capability not granted", nil)
		return
	}

	var registrationRequest struct {
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
		GrantTypes              []string `json:"grant_types,omitempty"`
		ResponseTypes           []string `json:"response_types,omitempty"`
		ClientName              string   `json:"client_name,omitempty"`
		ClientURI               string   `json:"client_uri,omitempty"`
		LogoURI                 string   `json:"logo_uri,omitempty"`
		Scope                   string   `json:"scope,omitempty"`
		Contacts                []string `json:"contacts,omitempty"`
		ApplicationType         string   `json:"application_type,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&registrationRequest); err != nil {
		writeHTTPError(w, r, http.StatusBadRequest, ecInvalidRequest, "invalid request body", err)
		return
	}

	// Validate required fields
	if len(registrationRequest.RedirectURIs) == 0 {
		writeHTTPError(w, r, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris is required", nil)
		return
	}

	clientID := generateClientID()
	clientSecret := generateClientSecret()

	// Set defaults
	if registrationRequest.TokenEndpointAuthMethod == "" {
		registrationRequest.TokenEndpointAuthMethod = "client_secret_basic"
	}
	if len(registrationRequest.GrantTypes) == 0 {
		registrationRequest.GrantTypes = []string{"authorization_code"}
	}
	if len(registrationRequest.ResponseTypes) == 0 {
		registrationRequest.ResponseTypes = []string{"code"}
	}
	if registrationRequest.ApplicationType == "" {
		registrationRequest.ApplicationType = "web"
	}

	client := &FunnelClient{
		ID:                      clientID,
		Secret:                  clientSecret,
		Name:                    registrationRequest.ClientName,
		RedirectURIs:            registrationRequest.RedirectURIs,
		TokenEndpointAuthMethod: registrationRequest.TokenEndpointAuthMethod,
		GrantTypes:              registrationRequest.GrantTypes,
		ResponseTypes:           registrationRequest.ResponseTypes,
		Scope:                   registrationRequest.Scope,
		ClientURI:               registrationRequest.ClientURI,
		LogoURI:                 registrationRequest.LogoURI,
		Contacts:                registrationRequest.Contacts,
		ApplicationType:         registrationRequest.ApplicationType,
		DynamicallyRegistered:   true,
		CreatedAt:               time.Now(),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.funnelClients == nil {
		s.funnelClients = make(map[string]*FunnelClient)
	}

	s.funnelClients[clientID] = client

	if err := s.storeFunnelClientsLocked(); err != nil {
		writeHTTPError(w, r, http.StatusInternalServerError, ecServerError, "failed to store client", err)
		return
	}

	// Return the client configuration as per RFC 7591
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(client)
}

// Helper functions for redirect URI handling

// splitRedirectURIs splits a multi-line string of redirect URIs into a slice
func splitRedirectURIs(uris string) []string {
	if uris == "" {
		return nil
	}

	var result []string
	lines := strings.SplitSeq(uris, "\n")
	for line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}

	if len(result) == 0 {
		return nil
	}

	return result
}

// joinRedirectURIs joins a slice of redirect URIs into a multi-line string
func joinRedirectURIs(uris []string) string {
	if len(uris) == 0 {
		return ""
	}
	return strings.Join(uris, "\n")
}

// generateClientID generates a random client ID
func generateClientID() string {
	return rands.HexString(32)
}

// generateClientSecret generates a random client secret
func generateClientSecret() string {
	return rands.HexString(64)
}
