package ui

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

//go:embed web/*
var web embed.FS

const (
	// Identity headers read from a trusted proxy when Server leaves them empty.
	defaultLoginHeader  = "Tailscale-User-Login"
	defaultNameHeader   = "Tailscale-User-Name"
	defaultGroupsHeader = "X-Tailscale-Groups"
	maxIdentityLen      = 256
	maxGroupsHeader     = 2048
	maxGroups           = 32
	// recentQueries is how many queries the page shows.
	recentQueries = 100
)

// Caller is the tailnet node at the TCP remote address.
// A nil Caller and a nil error means the address is not an identified peer.
type Caller struct {
	Caps  []string
	Tags  []string
	Node  string
	Login string
	Name  string
}

// WhoIs reports the tailnet node at an address.
type WhoIs func(ctx context.Context, ip string) (*Caller, error)

// LookupFunc answers a dry-run question. It must not contact an upstream
// unless req.Forward is true.
type LookupFunc func(ctx context.Context, req LookupRequest) (Lookup, error)

// Server is the tailnet status site.
type Server struct {
	Snapshot func() Snapshot
	// Peers lists recently seen callers with their rules and raw caps.
	Peers   func() []Peer
	Lookup  LookupFunc
	History *Ring
	// Unmatched counts names that matched no rule. It may be nil.
	Unmatched *UnmatchedTracker
	WhoIs     WhoIs
	// Viewers may open the site, and Auditors may also see peers, queries,
	// access, and Lookup for any peer. An entry containing "/" is a
	// capability and anything else is a group. A direct viewer passes with a
	// listed capability on its node. A proxied user passes only with a listed
	// group; the trusted proxy node's own capabilities never count for it.
	// Users of a trusted-CIDR proxy view when Viewers lists no groups.
	// Anyone who passes Auditors may also view. Empty Viewers allows any
	// identified viewer. Empty Auditors allows none.
	Viewers           []string
	Auditors          []string
	TrustedProxyTags  []string
	TrustedProxyCIDRs []netip.Prefix
	// LoginHeader, NameHeader, and GroupsHeader name the identity headers
	// read from a trusted proxy. Empty means Tailscale-User-Login,
	// Tailscale-User-Name, and X-Tailscale-Groups. Only these names are
	// read, so the proxy must overwrite or strip client copies of them.
	LoginHeader  string
	NameHeader   string
	GroupsHeader string
	// Logf records a proxied viewer. It may be nil.
	Logf func(format string, args ...any)
}

// Handler is the read-only site. It rejects every method except GET and HEAD.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /assets/app.css", s.asset)
	mux.HandleFunc("GET /assets/app.js", s.asset)
	mux.HandleFunc("GET /api/config", s.config)
	mux.HandleFunc("GET /api/queries", s.queries)
	mux.HandleFunc("GET /api/peers", s.peers)
	mux.HandleFunc("GET /api/lookup", s.lookup)
	mux.HandleFunc("GET /api/unmatched", s.unmatched)
	mux.HandleFunc("GET /api/blocked", s.blocked)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "read only", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Serve listens with listen and serves until ctx is canceled.
// listen is tsnet.Listen for the real process and net.Listen in tests.
func (s *Server) Serve(ctx context.Context, listen func() (net.Listener, error)) error {
	ln, err := listen()
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	err = httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// LocalHandler is the site for the pod HTTP listener. Only connections from
// TrustedProxyCIDRs are served, and they are never identified with WhoIs.
func (s *Server) LocalHandler() http.Handler {
	base := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base.ServeHTTP(w, r.WithContext(markLocal(r.Context())))
	})
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, false); !ok {
		return
	}
	serveFile(w, r, "web/index.html")
}

func (s *Server) asset(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, false); !ok {
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/assets/")
	if name != "app.css" && name != "app.js" {
		http.NotFound(w, r)
		return
	}
	serveFile(w, r, "web/"+name)
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, false)
	if !ok {
		return
	}
	snap := Snapshot{}
	if s.Snapshot != nil {
		snap = s.Snapshot()
	}
	snap.Viewer = viewer
	if s.History != nil {
		snap.HistoryLimit = s.History.Size()
		snap.HistoryEnabled = s.History.Size() > 0
	}
	writeJSON(w, snap)
}

func (s *Server) queries(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, true)
	if !ok {
		return
	}
	list := s.History.Recent(recentQueries)
	if list == nil {
		list = []Query{}
	}
	writeJSON(w, map[string]any{
		"enabled": s.History != nil && s.History.Size() > 0,
		"queries": list,
		"viewer":  viewer,
	})
}

// unmatched lists the names and suffixes that matched no rule, with their
// recent callers, so it needs the audit rule like the query log.
func (s *Server) unmatched(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, true)
	if !ok {
		return
	}
	report := s.Unmatched.Report()
	writeJSON(w, map[string]any{
		"enabled":  s.Unmatched != nil,
		"names":    report.Names,
		"suffixes": report.Suffixes,
		"tracked":  report.Tracked,
		"limit":    report.Limit,
		"evicted":  report.Evicted,
		"viewer":   viewer,
	})
}

// peers lists recently seen callers. An auditor gets every peer with its
// full rules and raw capability values. Anyone else who may view gets only
// the peer at their own address, with rule keys, kinds, and sources, and
// no raw values. A proxied viewer has no address, so gets none.
func (s *Server) peers(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, false)
	if !ok {
		return
	}
	var all []Peer
	if s.Peers != nil {
		all = s.Peers()
	}
	list := []Peer{}
	scope := "self"
	if s.explainAny(r) {
		scope = "any"
		list = append(list, all...)
	} else if self := viewerAddr(r, viewer); self != "" {
		for _, p := range all {
			if !peerHasAddr(p, self) {
				continue
			}
			p.Caps = nil
			rules := make([]Rule, 0, len(p.Rules))
			for _, rule := range p.Rules {
				rules = append(rules, Rule{Domain: rule.Domain, Kind: rule.Kind, Source: rule.Source, From: rule.From, Priority: rule.Priority})
			}
			p.Rules = rules
			list = append(list, p)
		}
	}
	for i := range list {
		list[i].Summary = ruleSummary(list[i].Rules)
	}
	writeJSON(w, map[string]any{"peers": list, "scope": scope, "viewer": viewer})
}

func peerHasAddr(p Peer, addr string) bool {
	for _, ip := range p.IPs {
		if sameAddr(ip, addr) {
			return true
		}
	}
	return false
}

func (s *Server) lookup(w http.ResponseWriter, r *http.Request) {
	viewer, ok := s.allow(w, r, false)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" || len(name) > 253 {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	qtype := strings.TrimSpace(r.URL.Query().Get("type"))
	if qtype == "" {
		qtype = "A"
	}
	if len(qtype) > 16 {
		http.Error(w, "type is too long", http.StatusBadRequest)
		return
	}
	peer := strings.TrimSpace(r.URL.Query().Get("peer"))
	if len(peer) > 128 {
		http.Error(w, "peer is too long", http.StatusBadRequest)
		return
	}
	self := viewerAddr(r, viewer)
	scope := "self"
	if s.explainAny(r) {
		scope = "any"
	} else {
		if peer == "" {
			peer = self
		}
		if !sameAddr(peer, self) {
			http.Error(w, "lookup for another peer requires the audit capability or group", http.StatusForbidden)
			return
		}
	}
	if s.Lookup == nil {
		http.Error(w, "lookup is not available", http.StatusNotImplemented)
		return
	}
	forward := r.URL.Query().Get("forward") == "1" || strings.EqualFold(r.URL.Query().Get("forward"), "true")
	result, err := s.Lookup(r.Context(), LookupRequest{
		Name:    name,
		Type:    qtype,
		Peer:    peer,
		Forward: forward,
	})
	if err != nil && result.Error == "" {
		result.Error = Redact(err.Error())
	}
	result.Scope = scope
	writeJSON(w, result)
}

// explainAny reports whether the viewer may explain answers for any peer.
// It is the audit rule, so an arbitrary tailnet peer cannot read another
// caller's rules through Lookup.
func (s *Server) explainAny(r *http.Request) bool {
	_, err := s.authorizeQuiet(r, true)
	return err == nil
}

// viewerAddr is the DNS client address a direct viewer connects from.
// A proxied viewer has none, because the TCP peer is the proxy.
func viewerAddr(r *http.Request, v Viewer) string {
	if v.ViaProxy {
		return ""
	}
	addr, ok := parseIP(remoteIP(r))
	if !ok {
		return ""
	}
	return addr.String()
}

func sameAddr(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	pa, ok := parseIP(a)
	if !ok {
		return false
	}
	pb, ok := parseIP(b)
	return ok && pa == pb
}

func (s *Server) allow(w http.ResponseWriter, r *http.Request, audit bool) (Viewer, bool) {
	viewer, err := s.authorize(r, audit)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return Viewer{}, false
	}
	return viewer, true
}

func (s *Server) authorize(r *http.Request, audit bool) (Viewer, error) {
	return s.check(r, audit, false)
}

// authorizeQuiet is authorize without the proxied-viewer log line.
func (s *Server) authorizeQuiet(r *http.Request, audit bool) (Viewer, error) {
	return s.check(r, audit, true)
}

func (s *Server) check(r *http.Request, audit, quiet bool) (Viewer, error) {
	if s == nil {
		return Viewer{}, errors.New("no identity")
	}
	logProxy := s.logProxy
	if quiet {
		logProxy = func(Viewer, bool) {}
	}
	ip := remoteIP(r)
	if ip == "" {
		return Viewer{}, errors.New("no peer address")
	}
	if addr, ok := parseIP(ip); ok && prefixContains(s.TrustedProxyCIDRs, addr) {
		parsed, perr := s.forwardedViewer(r)
		parsed.ViaProxy = true
		if perr != nil {
			logProxy(parsed, false)
			return Viewer{}, perr
		}
		// A CIDR proxy is not a tailnet node, so capability checks do not apply.
		// Group lists still do. An empty group list allows the forwarded user.
		return s.finishAuth(parsed, nil, audit, true, logProxy)
	}
	if isLocal(r.Context()) {
		return Viewer{}, errors.New("local listener outside trusted cidrs")
	}
	if s.WhoIs == nil {
		return Viewer{}, errors.New("no identity")
	}
	caller, err := s.WhoIs(r.Context(), ip)
	if err != nil || caller == nil {
		return Viewer{}, errors.New("not a tailnet peer")
	}
	trusted := hasAny(caller.Tags, s.TrustedProxyTags)
	var viewer Viewer
	if trusted {
		parsed, perr := s.forwardedViewer(r)
		parsed.Node = caller.Node
		parsed.ViaProxy = true
		if perr != nil {
			logProxy(parsed, false)
			return Viewer{}, perr
		}
		viewer = parsed
	} else {
		viewer = Viewer{Login: caller.Login, Name: caller.Name, Node: caller.Node}
	}
	return s.finishAuth(viewer, caller, audit, trusted, logProxy)
}

// finishAuth applies Viewers, or Auditors when audit is set. An empty
// Auditors list denies everyone; Viewers is never used in its place.
func (s *Server) finishAuth(viewer Viewer, caller *Caller, audit, proxied bool, logProxy func(Viewer, bool)) (Viewer, error) {
	deny := func(reason string) (Viewer, error) {
		if proxied {
			logProxy(viewer, false)
		}
		return Viewer{}, errors.New(reason)
	}
	var granted string
	switch {
	case audit:
		if len(s.Auditors) == 0 {
			return deny("no audit rule for this viewer")
		}
		held, ok := matchAccess(s.Auditors, viewer, caller, proxied, false)
		if !ok {
			return deny("not in the audit list")
		}
		granted = held
	case len(s.Viewers) > 0:
		// An auditor may also open the pages any viewer can.
		held, ok := matchAccess(s.Viewers, viewer, caller, proxied, true)
		if !ok && len(s.Auditors) > 0 {
			held, ok = matchAccess(s.Auditors, viewer, caller, proxied, false)
		}
		if !ok {
			return deny("not in the access list")
		}
		granted = held
	}
	if !proxied {
		viewer.GrantedCap = granted
	}
	if proxied {
		logProxy(viewer, true)
	}
	return viewer, nil
}

// matchAccess reports whether the viewer passes list, and the capability that
// passed it. A direct viewer passes on a capability its node holds. A proxied
// user passes only on a forwarded group: the trusted proxy node's own
// capabilities never count for the users behind it. openCIDR lets users of a
// trusted-CIDR proxy pass when list names no groups.
func matchAccess(list []string, viewer Viewer, caller *Caller, proxied, openCIDR bool) (string, bool) {
	caps, groups := splitAccess(list)
	if proxied {
		if hasAny(viewer.Groups, groups) {
			return "", true
		}
		return "", openCIDR && caller == nil && len(groups) == 0
	}
	if caller == nil {
		return "", false
	}
	held := firstHeld(caller.Caps, caps)
	return held, held != ""
}

// splitAccess separates capabilities, which contain "/", from group names.
func splitAccess(list []string) (caps, groups []string) {
	for _, item := range list {
		if strings.Contains(item, "/") {
			caps = append(caps, item)
		} else {
			groups = append(groups, item)
		}
	}
	return caps, groups
}

// firstHeld returns the first entry of want that is in have.
func firstHeld(have, want []string) string {
	for _, w := range want {
		if hasCap(have, w) {
			return w
		}
	}
	return ""
}

func (s *Server) forwardedViewer(r *http.Request) (Viewer, error) {
	login, ok := headerValue(r, orDefault(s.LoginHeader, defaultLoginHeader), maxIdentityLen)
	if !ok {
		return Viewer{}, errors.New("bad user header")
	}
	if login == "" {
		return Viewer{}, errors.New("missing user header")
	}
	name, ok := headerValue(r, orDefault(s.NameHeader, defaultNameHeader), maxIdentityLen)
	if !ok {
		return Viewer{}, errors.New("bad name header")
	}
	groups, ok := groupsHeader(r, orDefault(s.GroupsHeader, defaultGroupsHeader))
	if !ok {
		return Viewer{}, errors.New("bad groups header")
	}
	return Viewer{Login: login, Name: name, Groups: groups, ViaProxy: true}, nil
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func (s *Server) logProxy(v Viewer, allow bool) {
	if s == nil || s.Logf == nil {
		return
	}
	state := "denied"
	if allow {
		state = "allowed"
	}
	s.Logf("status ui viewer login=%s name=%s groups=%s via proxy %s", v.Login, v.Name, strings.Join(v.Groups, ","), state)
}

// headerValue reads one header. Missing is an empty string and true.
// A value with a line break or over max is false.
func headerValue(r *http.Request, name string, maxLen int) (string, bool) {
	if r == nil {
		return "", false
	}
	raw := r.Header.Get(name)
	if raw == "" {
		return "", true
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", true
	}
	if strings.ContainsAny(value, "\r\n") || len(value) > maxLen {
		return "", false
	}
	return value, true
}

func groupsHeader(r *http.Request, name string) ([]string, bool) {
	raw, ok := headerValue(r, name, maxGroupsHeader)
	if !ok {
		return nil, false
	}
	if raw == "" {
		return nil, true
	}
	var out []string
	seen := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.ContainsAny(item, "\r\n") || len(item) > maxIdentityLen {
			return nil, false
		}
		if _, ok := seen[item]; ok {
			continue
		}
		if len(out) >= maxGroups {
			return nil, false
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out, true
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

func hasAny(have, want []string) bool {
	if len(want) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(have))
	for _, item := range have {
		set[strings.TrimSpace(item)] = struct{}{}
	}
	for _, item := range want {
		if _, ok := set[strings.TrimSpace(item)]; ok {
			return true
		}
	}
	return false
}

type localKey struct{}

func markLocal(ctx context.Context) context.Context {
	return context.WithValue(ctx, localKey{}, true)
}

func isLocal(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(localKey{}).(bool)
	return v
}

func parseIP(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func prefixContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func remoteIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

func secureHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "no-store")
}

func writeJSON(w http.ResponseWriter, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encode failed", http.StatusInternalServerError)
		return
	}
	raw = []byte(Redact(string(raw)))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	_, _ = w.Write(raw)
}

func serveFile(w http.ResponseWriter, r *http.Request, name string) {
	data, err := fs.ReadFile(web, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	_, _ = w.Write(data) //nolint:gosec // embedded stylesheet, script, and page; not request data
}
