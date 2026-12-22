// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/atomicfile"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// Refresh tokens are saved to disk so that a restart does not sign everyone out.
const refreshTokensFile = "oidc-refresh-tokens.json"

// refreshTokenRecord is the part of an AuthRequest a refresh grant needs.
// Changing a JSON name signs out every user at the next rollout.
type refreshTokenRecord struct {
	ClientID    string    `json:"client_id"`
	Nonce       string    `json:"nonce,omitempty"`
	RedirectURI string    `json:"redirect_uri"`
	Resources   []string  `json:"resources,omitempty"`
	Scopes      []string  `json:"scopes,omitempty"`
	ValidTill   time.Time `json:"valid_till"`

	NodeID    tailcfg.NodeID `json:"node_id"`
	NodeName  string         `json:"node_name,omitempty"`
	NodeKey   key.NodePublic `json:"node_key"`
	UserID    tailcfg.UserID `json:"user_id"`
	Addresses []netip.Prefix `json:"addresses,omitempty"`

	LoginName     string `json:"login_name,omitempty"`
	DisplayName   string `json:"display_name,omitempty"`
	ProfilePicURL string `json:"profile_pic_url,omitempty"`

	CapMap tailcfg.PeerCapMap `json:"cap_map,omitempty"`
}

func newRefreshTokenRecord(ar *AuthRequest) refreshTokenRecord {
	rec := refreshTokenRecord{
		ClientID:    ar.ClientID,
		Nonce:       ar.Nonce,
		RedirectURI: ar.RedirectURI,
		Resources:   ar.Resources,
		Scopes:      ar.Scopes,
		ValidTill:   ar.ValidTill,
	}
	if who := ar.RemoteUser; who != nil {
		if n := who.Node; n != nil {
			rec.NodeID = n.ID
			rec.NodeName = n.Name
			rec.NodeKey = n.Key
			rec.UserID = n.User
			rec.Addresses = n.Addresses
		}
		if u := who.UserProfile; u != nil {
			rec.LoginName = u.LoginName
			rec.DisplayName = u.DisplayName
			rec.ProfilePicURL = u.ProfilePicURL
		}
		rec.CapMap = who.CapMap
	}
	return rec
}

func (rec refreshTokenRecord) authRequest() *AuthRequest {
	return &AuthRequest{
		ClientID:    rec.ClientID,
		Nonce:       rec.Nonce,
		RedirectURI: rec.RedirectURI,
		Resources:   rec.Resources,
		Scopes:      rec.Scopes,
		ValidTill:   rec.ValidTill,
		RemoteUser: &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				ID:        rec.NodeID,
				Name:      rec.NodeName,
				User:      rec.UserID,
				Key:       rec.NodeKey,
				Addresses: rec.Addresses,
			},
			UserProfile: &tailcfg.UserProfile{
				LoginName:     rec.LoginName,
				DisplayName:   rec.DisplayName,
				ProfilePicURL: rec.ProfilePicURL,
			},
			CapMap: rec.CapMap,
		},
	}
}

func (s *IDPServer) getRefreshTokensPath() string {
	return filepath.Join(s.stateDir, refreshTokensFile)
}

// LoadRefreshTokens loads refresh tokens from disk, dropping expired ones.
// Call it after LoadFunnelClients, which it needs to restore each client.
func (s *IDPServer) LoadRefreshTokens() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stateDir == "" {
		return nil
	}
	f, err := os.Open(s.getRefreshTokensPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	var records map[string]refreshTokenRecord
	if err := json.NewDecoder(f).Decode(&records); err != nil {
		return err
	}

	now := time.Now()
	if s.refreshToken == nil {
		s.refreshToken = make(map[string]*AuthRequest)
	}
	for token, rec := range records {
		if !rec.ValidTill.IsZero() && now.After(rec.ValidTill) {
			continue
		}
		ar := rec.authRequest()
		if c, ok := s.funnelClients[ar.ClientID]; ok {
			ar.FunnelRP = c
		}
		s.refreshToken[token] = ar
	}
	return nil
}

// storeRefreshTokensLocked writes the refresh tokens to disk.
// Caller must hold s.mu lock
func (s *IDPServer) storeRefreshTokensLocked() error {
	if s.stateDir == "" {
		return nil
	}
	records := make(map[string]refreshTokenRecord, len(s.refreshToken))
	for token, ar := range s.refreshToken {
		records[token] = newRefreshTokenRecord(ar)
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(records); err != nil {
		return err
	}
	// Written atomically: a half-written file would stop the next start.
	return atomicfile.WriteFile(s.getRefreshTokensPath(), buf.Bytes(), 0600)
}

// persistRefreshTokensLocked stores the refresh tokens and only logs a failure,
// so that a full disk does not stop sign-ins. Caller must hold s.mu lock
func (s *IDPServer) persistRefreshTokensLocked() {
	if err := s.storeRefreshTokensLocked(); err != nil {
		slog.Error("failed to persist refresh tokens", slog.Any("error", err))
	}
}
