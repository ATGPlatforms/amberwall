package api

import (
	"net/http"

	"github.com/ATGPlatforms/amberwall/internal/reconcile"
)

// The VPN's five routes (M4b spec §10): the screen's read model, the on/off
// toggle, and the peers. The peer-creation route is the one place in this
// API a private key crosses the wire, and its handler is written like it.

// vpnEnableRequest is POST /api/v1/vpn/enable's body. It mirrors
// reconcile.EnableVPNInput, which carries no JSON tags of its own: the wire
// names are this API's to own, camelCase like every other body the screens
// send. A listenPort or subnet of zero/"" keeps the document's value, and an
// endpoint mode is required — the manager refuses to guess one (decision 3).
type vpnEnableRequest struct {
	EndpointMode string `json:"endpointMode"`
	EndpointHost string `json:"endpointHost"`
	ListenPort   int    `json:"listenPort"`
	Subnet       string `json:"subnet"`
}

// peerCreatedResponse is POST /api/v1/vpn/peers' answer, sent exactly once:
// Config carries the peer's private key, the only private key this API ever
// emits, and nothing anywhere stores it (spec decision 2) — a household that
// misses this response replaces the peer, it does not re-read it.
type peerCreatedResponse struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Config string `json:"config"`
}

// handleVPNGet is GET /api/v1/vpn: the VPN screen's whole read model — the
// document's WireGuard block, the carrier-NAT verdict and each peer's last
// known status. A read; it makes no router call of its own.
func (s *Server) handleVPNGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.cfg.Reconcile.VPNView(r.Context())
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleVPNEnable is POST /api/v1/vpn/enable: parks the draft that turns
// WireGuard on and answers the pending-change summary, exactly as a rule
// change does. It never applies — the review does.
func (s *Server) handleVPNEnable(w http.ResponseWriter, r *http.Request) {
	var req vpnEnableRequest
	if !readJSON(w, r, &req) {
		return
	}
	info, err := s.cfg.Reconcile.EnableVPN(r.Context(), userName(r), reconcile.EnableVPNInput{
		EndpointMode: req.EndpointMode,
		EndpointHost: req.EndpointHost,
		ListenPort:   req.ListenPort,
		Subnet:       req.Subnet,
	})
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	// Only a mode the manager accepted gets this far, so the detail is one
	// of two fixed words, not free text.
	s.audit(r, "vpn.enable", "endpointMode="+req.EndpointMode)
	writeJSON(w, http.StatusOK, info)
}

// handleVPNDisable is POST /api/v1/vpn/disable: parks the draft that turns
// WireGuard off. Peers stay in the document, so turning it back on restores
// the VPN the household had, every peer config still valid.
func (s *Server) handleVPNDisable(w http.ResponseWriter, r *http.Request) {
	info, err := s.cfg.Reconcile.DisableVPN(r.Context(), userName(r))
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "vpn.disable", "")
	writeJSON(w, http.StatusOK, info)
}

// handleVPNPeerCreate is POST /api/v1/vpn/peers: generate a keypair, put the
// peer on the router now, and answer 201 with the client config — once. The
// ordering lives in the manager (refusals before any key exists, the config
// only after the router has confirmed); the handler's job is the delivery:
//
// the response carries Cache-Control: no-store, because this is the only
// place a private key crosses the API and nothing anywhere keeps a copy —
// not the store, not the audit trail, and no cache either. The audit row
// names the peer; the key and the config are never logged, never echoed
// into an error, never written anywhere.
func (s *Server) handleVPNPeerCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		AllowLAN bool   `json:"allowLan"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	created, err := s.cfg.Reconcile.AddPeer(r.Context(), userName(r), req.Name, req.AllowLAN)
	if err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "vpn.peer.add", "name="+clipForAudit(req.Name))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, peerCreatedResponse{
		Key: created.Key, Name: created.Name, Config: created.Config,
	})
}

// handleVPNPeerDelete is DELETE /api/v1/vpn/peers/{key}: take the peer off
// the router now and answer 204. The path segment is intent.Peer.Key — the
// management slug MintKey derives from the peer's name — not the WireGuard
// PublicKey the peer was created with. Neither value is a secret.
func (s *Server) handleVPNPeerDelete(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if err := s.cfg.Reconcile.RemovePeer(r.Context(), userName(r), key); err != nil {
		s.reconcileError(w, err)
		return
	}
	s.audit(r, "vpn.peer.remove", "key="+clipForAudit(key))
	w.WriteHeader(http.StatusNoContent)
}
