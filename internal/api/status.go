// Package api serves a small loopback-only HTTP API, following the
// ecosystem's shared "loopback only, no ecosystem service binds a routable
// interface by default" convention (docs/ECOSYSTEM.md in Sarina). Every
// endpoint but one is read-only by construction, reporting on state that
// already exists. The one exception is POST /v1/review (Phase 4,
// internal/governance): a sibling process's behavior can depend on its
// response, and a review is itself recorded as an alert. See
// governance.Reviewer's doc comment for why that's a deliberate, narrow
// exception rather than a precedent for more write endpoints here.
package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/Artifex-Technologies/Heimdall/internal/alert"
	"github.com/Artifex-Technologies/Heimdall/internal/governance"
)

// Server exposes GET /healthz (liveness), GET /v1/alerts?n=N (the N most
// recent alerts, newest first; default and max 500), and POST /v1/review
// (Phase 4 governance consultation; see package doc comment).
type Server struct {
	ring     *alert.Ring
	reviewer *governance.Reviewer
	mux      *http.ServeMux
	audit    func() any
	access   *Access // nil: no account check (tests of the other guards); heimdalld always sets one
}

// SetAccess limits every endpoint but /healthz to the accounts a allows (see Access).
func (s *Server) SetAccess(a *Access) { s.access = a }

type ctxKey int

const peerKey ctxKey = 0

// PeerUID is the account behind a request that passed the access check (ok false when no check ran).
func PeerUID(r *http.Request) (uint32, bool) {
	uid, ok := r.Context().Value(peerKey).(uint32)
	return uid, ok
}

// SetQuarantine serves GET /v1/quarantine: what Heimdall holds (immunity's index, readable by its group), for Settings and Sarina.
func (s *Server) SetQuarantine(f func() any) {
	s.mux.HandleFunc("/v1/quarantine", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f())
	})
}

// SetDevices serves GET /v1/lan/devices: the device list of the owner's trusted networks (internal/lan), for Settings.
func (s *Server) SetDevices(f func() any) {
	s.mux.HandleFunc("/v1/lan/devices", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f())
	})
}

// SetIncidents serves GET /v1/incidents: related alerts grouped into incidents (internal/correlate), newest first.
func (s *Server) SetIncidents(f func() any) {
	s.mux.HandleFunc("/v1/incidents", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(f())
	})
}

// SetAudit serves GET /v1/audit: what is open right now (known holes in the packages and kernels, hardening gaps), computed on
// each request from files already on the computer. Read-only like the rest.
func (s *Server) SetAudit(f func() any) {
	s.audit = f
	s.mux.HandleFunc("/v1/audit", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.audit())
	})
}

func NewServer(ring *alert.Ring, reviewer *governance.Reviewer) *Server {
	s := &Server{ring: ring, reviewer: reviewer, mux: http.NewServeMux()}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/v1/alerts", s.handleAlerts)
	s.mux.HandleFunc("/v1/review", s.handleReview)
	return s
}

// ServeHTTP answers only requests addressed to a loopback name and not sent by a browser. A web page cannot reach the API
// directly, but through DNS rebinding (its own name pointed at 127.0.0.1) the Host header still names the page's site, and
// a cross-site request carries Origin or Sec-Fetch-Site. Heimdall's real clients (Settings, Sarina, the CLI) send neither.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !LoopbackHost(r.Host) || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.access != nil && r.URL.Path != "/healthz" {
		uid, ok := s.access.Allowed(r)
		if !ok {
			http.Error(w, "forbidden: this account isn't allowed to use Heimdall's API (api_users, api_groups)", http.StatusForbidden)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), peerKey, uid))
	}
	s.mux.ServeHTTP(w, r)
}

// LoopbackHost reports whether a Host header names this machine's loopback (127.0.0.1, ::1 or localhost, any port).
func LoopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	n := 50
	if raw := r.URL.Query().Get("n"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			n = parsed
		}
	}
	if n > 500 {
		n = 500
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ring.Recent(n))
}

// ListenAndServeLoopback refuses to bind anything but a loopback address,
// so a misconfigured api_addr in config fails loudly at startup instead of
// quietly exposing the alert feed to the network.
func ListenAndServeLoopback(addr string, handler http.Handler) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return &net.AddrError{Err: "heimdalld: api_addr must be a loopback address", Addr: addr}
	}
	return http.ListenAndServe(addr, handler)
}
