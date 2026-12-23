// Package proxy is mongoauth serve: it checks a token over HTTPS, upgrades the connection to
// MongoDB's wire protocol, logs in upstream as the profile's user and copies bytes.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/token"
	"github.com/LucStr/mongoauth/internal/topology"
	"github.com/LucStr/mongoauth/internal/upstream"
)

const scope = "github.com/LucStr/mongoauth/internal/proxy"

// Timing is how often members and profiles are looked at; only tests differ from DefaultTiming.
type Timing struct {
	PollInterval, PollTimeout time.Duration
	// MaxLag is how far a secondary may be behind the newest member and still be read.
	MaxLag time.Duration
	// CheckRetry is the first wait after a failed profile check.
	CheckInterval, CheckRetry time.Duration
	// ProfileGrace is how long a new process waits for every profile before it turns ready with some.
	ProfileGrace time.Duration
}

var DefaultTiming = Timing{PollInterval: 5 * time.Second, PollTimeout: 2 * time.Second, MaxLag: time.Minute,
	CheckInterval: 10 * time.Minute, CheckRetry: time.Second, ProfileGrace: 2 * time.Minute}

type Server struct {
	cfg      *config.Config
	timing   Timing
	verifier *token.Verifier
	rules    *rbac.Store
	log      *slog.Logger
	tracer   trace.Tracer

	databases []string
	names     []rbac.Profile
	profiles  map[rbac.Profile]*profile
	upTLS     *tls.Config
	topo      *topology.Topology
	prober    *upstream.Prober
	limits    *limiter

	// ctx ends every connection and check when Stop is called.
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started time.Time

	mu        sync.Mutex
	ready     bool
	stopping  bool
	userConns map[string]int
}

// New prepares the proxy for the databases and logins in up; it connects to nothing until Start.
func New(cfg *config.Config, up *config.Upstream, timing Timing, verifier *token.Verifier, rules *rbac.Store, log *slog.Logger) (*Server, error) {
	in := cfg.Instances[0]
	seeds, err := in.Seeds()
	if err != nil {
		return nil, err
	}
	upTLS, err := in.TLSConfig()
	if err != nil {
		return nil, err
	}
	l := cfg.Limits
	s := &Server{
		cfg: cfg, timing: timing, verifier: verifier, rules: rules, log: log, tracer: otel.Tracer(scope),
		databases: up.Databases, names: rbac.Profiles(up.Databases), profiles: map[rbac.Profile]*profile{},
		upTLS: upTLS, prober: &upstream.Prober{TLS: upTLS}, userConns: map[string]int{},
		limits: &limiter{max: l.MaxConnections, maxPreAuth: l.MaxPreAuthConnections, maxPreAuthPerIP: l.MaxPreAuthConnectionsPerIP, perIP: map[string]int{}},
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	for _, name := range s.names {
		login, err := upstream.NewLogin(up.Users[name])
		s.profiles[name] = newProfile(name, login, err)
	}
	resolver := &upstream.Resolver{Seeds: seeds}
	s.topo = topology.New(topology.Options{
		Resolve: resolver.Resolve, Poll: s.prober.Poll, Retain: s.prober.Retain, Log: log,
		Interval: timing.PollInterval, Timeout: timing.PollTimeout, MaxLag: timing.MaxLag,
	})
	if err := s.registerGauges(); err != nil {
		return nil, err
	}
	return s, nil
}

// Names of the gauges and their attribute; alerts read them, so renaming one silences its alert.
const (
	RulesRejectedGauge    = "mongoauth.rbac.rejected"
	ProfileOKGauge        = "mongoauth.profile.ok"
	SecondaryHealthyGauge = "mongoauth.secondary.healthy"
	ProfileAttribute      = "mongoauth.profile"
)

// registerGauges uses observable gauges: they are exported on every collection, not only on a change.
func (s *Server) registerGauges() error {
	bit := func(b bool) int64 {
		if b {
			return 1
		}
		return 0
	}
	meter := otel.Meter(scope)
	gauge := func(name, description string, observe func(metric.Int64Observer)) error {
		_, err := meter.Int64ObservableGauge(name, metric.WithDescription(description),
			metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error { observe(o); return nil }))
		return err
	}
	return errors.Join(
		gauge(RulesRejectedGauge, "1 while the last access-rule change is rejected", func(o metric.Int64Observer) {
			o.Observe(bit(s.rules.Status().Rejected != nil))
		}),
		gauge(ProfileOKGauge, "1 while the profile's upstream login passes its check", func(o metric.Int64Observer) {
			for _, name := range s.names {
				ok, _ := s.profiles[name].state()
				o.Observe(bit(ok), metric.WithAttributes(attribute.String(ProfileAttribute, string(name))))
			}
		}),
		gauge(SecondaryHealthyGauge, "1 while a secondary is selected for reads", func(o metric.Int64Observer) {
			_, err := s.topo.Select(topology.Secondary)
			o.Observe(bit(err == nil))
		}),
	)
}

// Start begins polling the members and checking the profiles.
func (s *Server) Start() {
	s.started = time.Now()
	s.wg.Go(func() {
		defer s.prober.Close()
		s.topo.Run(s.ctx)
	})
	for _, p := range s.profiles {
		s.wg.Go(func() { s.watch(s.ctx, p) })
	}
}

// enter counts a connection for Stop; false once serve is stopping.
func (s *Server) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	s.wg.Add(1)
	return true
}

// Stop cuts every connection, stops the checks and returns once all of them ended.
func (s *Server) Stop() {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

// Ready turns nil once keys, rules and every profile's check have passed, or after profileGrace once
// any profile's has. It then stays nil: a refusal with a reason serves clients better than no pod.
func (s *Server) Ready() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready {
		return nil
	}
	if !s.verifier.Ready() {
		return errors.New("oidc keys not loaded")
	}
	if st := s.rules.Status(); !st.Loaded {
		if st.Rejected != nil {
			return fmt.Errorf("no valid access rules loaded: %w", st.Rejected)
		}
		return errors.New("access rules not loaded")
	}
	var failing []error
	for _, name := range s.names {
		if ok, err := s.profiles[name].state(); !ok {
			failing = append(failing, fmt.Errorf("profile %s: %w", name, err))
		}
	}
	if len(failing) == len(s.names) || len(failing) > 0 && time.Since(s.started) < s.timing.ProfileGrace {
		return errors.Join(failing...)
	}
	s.ready = true
	s.log.Info("ready", "profiles", len(s.names), "refused", len(failing))
	return nil
}

// Listen applies the connection limits to ln, which must not be a TLS listener.
func (s *Server) Listen(ln net.Listener) net.Listener { return limitedListener{ln, s.limits} }

// NewHTTPServer serves Handler over TLS with HTTP/1.1 only: an HTTP/2 stream cannot be hijacked.
func (s *Server) NewHTTPServer(tlsConfig *tls.Config) *http.Server {
	tlsConfig = tlsConfig.Clone()
	tlsConfig.NextProtos = []string{"http/1.1"}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	timeout := time.Duration(s.cfg.Limits.HandshakeTimeout)
	hs := &http.Server{
		Handler: s.Handler(), TLSConfig: tlsConfig, Protocols: protocols, ConnContext: connContext,
		BaseContext: func(net.Listener) context.Context { return s.ctx },
		// Hijacking clears these, so they bound only the HTTP phase.
		ReadHeaderTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
		MaxHeaderBytes: s.cfg.Limits.PreAuthMaxBytes,
		// net/http logs a line per failed TLS handshake; a port scan must not fill the log.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	hs.SetKeepAlivesEnabled(false)
	return hs
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.DiscoveryPath, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, api.Discovery{URL: "https://" + r.Host, Issuer: s.cfg.OIDC.Issuer, Audience: s.cfg.OIDC.Audience,
			DetailsType: s.cfg.OIDC.DetailsType, CLIClientID: s.cfg.CLIClientID, Databases: s.databases, AccessHelp: s.accessHelp()})
	})
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		closeAfter(w)
		_, _ = io.WriteString(w, "Ok.\n")
	})
	mux.HandleFunc("GET "+api.AccessPath, s.access)
	mux.HandleFunc("GET "+api.ConnectPath, s.connect)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, api.Error{Error: "mongoauth: no such path"})
	})
	return mux
}

// closeAfter ends the connection with this answer, without waiting for the rest of a request body.
func closeAfter(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	closeAfter(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) accessHelp() string { return strings.Join(strings.Fields(s.cfg.AccessHelp), " ") }

// failure is one refusal; after the upgrade wire.ForStatus turns its status into a MongoDB code.
type failure struct {
	status int
	msg    string
}

func refuse(status int, format string, args ...any) *failure {
	return &failure{status, "mongoauth: " + fmt.Sprintf(format, args...)}
}

func (f *failure) decision() string {
	if f.status == http.StatusServiceUnavailable {
		return "error"
	}
	return "deny"
}

func (s *Server) fail(w http.ResponseWriter, f *failure) {
	if f.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mongoauth"`)
	}
	writeJSON(w, f.status, api.Error{Error: f.msg})
}

// authenticate verifies the request's Bearer token and collects what the holder's bindings give. The
// grant is not nil once the token is verified, also next to a failure.
func (s *Server) authenticate(r *http.Request) (*grant, *failure) {
	scheme, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || raw == "" {
		return nil, refuse(http.StatusUnauthorized, "send the token as Authorization: Bearer")
	}
	claims, err := s.verifier.Verify(r.Context(), strings.TrimSpace(raw))
	if errors.Is(err, token.ErrUnavailable) {
		return nil, refuse(http.StatusServiceUnavailable, "%v", err)
	}
	if err != nil {
		return nil, refuse(http.StatusUnauthorized, "%v", err)
	}
	g := &grant{Claims: claims}
	policy := s.rules.Policy()
	if policy == nil {
		return g, refuse(http.StatusServiceUnavailable, "access rules are not loaded")
	}
	g.bound, g.bindings = policy.Rows(rbac.Who{User: claims.Username, Groups: claims.Groups, FoldUser: s.cfg.OIDC.FoldUsername()})
	return g, nil
}

// available returns a temporary refusal while p cannot be opened by anyone.
func (s *Server) available(p *profile) *failure {
	if ok, _ := p.state(); !ok {
		return refuse(http.StatusServiceUnavailable, "profile %s is not available: its upstream login has not passed its check", p.name)
	}
	if _, err := s.topo.Select(p.role); err != nil {
		return refuse(http.StatusServiceUnavailable, "%v", err)
	}
	return nil
}

// access answers only when every profile the token allows can be opened now: clients take a list
// as final, so a profile that is missing for the moment must not look like a denied one.
func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	g, f := s.authenticate(r)
	if f != nil {
		s.fail(w, f)
		return
	}
	out := api.Access{Profiles: []string{}}
	for _, p := range rbac.Allowed(s.names, g.bound, g.Details) {
		if f := s.available(s.profiles[p]); f != nil {
			s.fail(w, f)
			return
		}
		out.Profiles = append(out.Profiles, string(p))
	}
	writeJSON(w, http.StatusOK, out)
}

// admit counts one more connection for subject unless that would pass the limit.
func (s *Server) admit(subject string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userConns[subject] >= s.cfg.Limits.MaxConnectionsPerUser {
		return false
	}
	s.userConns[subject]++
	return true
}

func (s *Server) release(subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userConns[subject]--; s.userConns[subject] <= 0 {
		delete(s.userConns, subject)
	}
}

// attempt is what one connection logs and records on its span; grant stays empty without a valid token.
type attempt struct {
	grant         *grant
	profile, node string
	upstreamID    int64
}

func (s *Server) begin(parent context.Context) (ctx context.Context, finish func(decision, reason string), a *attempt) {
	start := time.Now()
	ctx, span := s.tracer.Start(parent, "mongoauth.connect", trace.WithSpanKind(trace.SpanKindServer))
	a = &attempt{grant: &grant{}}
	return ctx, func(decision, reason string) {
		span.SetAttributes(
			attribute.String("mongoauth.sub", a.grant.Subject), attribute.String("mongoauth.user", a.grant.Username),
			attribute.StringSlice("mongoauth.groups", a.grant.Groups), attribute.String("mongoauth.client_id", a.grant.ClientID),
			attribute.StringSlice("mongoauth.bindings", a.grant.bindings), attribute.String(ProfileAttribute, a.profile),
			attribute.String("mongoauth.node", a.node), attribute.Int64("mongoauth.upstream_connection_id", a.upstreamID),
			attribute.String("mongoauth.decision", decision), attribute.String("mongoauth.reason", reason),
		)
		if decision != "allow" {
			span.SetStatus(codes.Error, reason)
		}
		span.End()
		s.log.InfoContext(ctx, "connect", "sub", a.grant.Subject, "user", a.grant.Username, "groups", a.grant.Groups, "client_id", a.grant.ClientID, "bindings", a.grant.bindings,
			"profile", a.profile, "node", a.node, "upstream_connection_id", a.upstreamID,
			"decision", decision, "reason", reason, "duration_ms", time.Since(start).Milliseconds())
	}, a
}

// hasToken reports whether a comma-separated header lists want.
func hasToken(h http.Header, key, want string) bool {
	return slices.ContainsFunc(h.Values(key), func(v string) bool {
		return slices.ContainsFunc(strings.Split(v, ","), func(t string) bool { return strings.EqualFold(strings.TrimSpace(t), want) })
	})
}
