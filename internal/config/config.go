// Package config loads the YAML configuration of `mongoauth serve`.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/LucStr/mongoauth/internal/rbac"
)

// DefaultDetailsType is the authorization_details type read when oidc leaves it unset.
const DefaultDetailsType = "mongodb"

type Config struct {
	Listen Listen `json:"listen"`
	// AccessHelp is appended to every "no binding grants it" denial: where to ask for access.
	AccessHelp string `json:"accessHelp"`
	// CLIClientID is the public OIDC client people log in with; discovery publishes it for `mongoauth env add`.
	CLIClientID string `json:"cliClientId"`
	TLS         TLS    `json:"tls"`
	OIDC        OIDC   `json:"oidc"`
	RBAC        RBAC   `json:"rbac"`
	Limits      Limits `json:"limits"`
	// Instances holds exactly one entry; it is a list to keep the shape of pgauth's and chauth's config.
	Instances []Instance `json:"instances"`
}

// Listen addresses; Health serves GET /healthz and /readyz and is off when empty.
type Listen struct {
	HTTP   string  `json:"http"`
	Health *string `json:"health"`
}

type TLS struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

type RBAC struct {
	// Dir holds the MongoRole / MongoRoleBinding YAML; it is reread when it changes.
	Dir            string   `json:"dir"`
	ReloadInterval Duration `json:"reloadInterval"`
}

type OIDC struct {
	Issuer        string `json:"issuer"`
	Audience      string `json:"audience"`
	UsernameClaim string `json:"usernameClaim"`
	// UsernameCaseInsensitive compares User subjects to the username ignoring case; nil means true.
	UsernameCaseInsensitive *bool  `json:"usernameCaseInsensitive"`
	GroupsClaim             string `json:"groupsClaim"`
	// GroupsPrefix is prepended to every group from the token before bindings are matched.
	GroupsPrefix string `json:"groupsPrefix"`
	// DetailsType is the authorization_details row type read; rows of other types are skipped.
	DetailsType   string `json:"detailsType"`
	ClientIDClaim string `json:"clientIdClaim"`
	// AllowedClients are the clients whose tokens are accepted; at least one is required.
	AllowedClients []string `json:"allowedClients"`
	// RequireDetailsClients is accepted so chauth's oidc block fits; every client must send details here.
	RequireDetailsClients []string `json:"requireDetailsClients"`
}

type Limits struct {
	MaxConnectionAge      Duration `json:"maxConnectionAge"`
	MaxConnectionsPerUser int      `json:"maxConnectionsPerUser"`
	// MaxConnections caps open connections on the HTTPS port, upgraded ones included.
	MaxConnections int `json:"maxConnections"`
	// MaxPreAuthConnections caps connections that have not yet sent a verified token;
	// MaxPreAuthConnectionsPerIP does so per source address, 0 is off.
	MaxPreAuthConnections      int      `json:"maxPreAuthConnections"`
	MaxPreAuthConnectionsPerIP int      `json:"maxPreAuthConnectionsPerIP"`
	HandshakeTimeout           Duration `json:"handshakeTimeout"`
	// PreAuthMaxBytes caps the request headers, and separately the client's first MongoDB message.
	PreAuthMaxBytes int `json:"preAuthMaxBytes"`
	// UpstreamTimeout bounds dialing a member and logging in to it.
	UpstreamTimeout Duration `json:"upstreamTimeout"`
	PollInterval    Duration `json:"pollInterval"`
	PollTimeout     Duration `json:"pollTimeout"`
	// MaxLag is how far a secondary may be behind the newest member and still be read.
	MaxLag Duration `json:"maxLag"`
	// CheckInterval is how often each profile's login is checked again; CheckRetry is the first wait after a failure.
	CheckInterval Duration `json:"checkInterval"`
	CheckRetry    Duration `json:"checkRetry"`
	// ProfileGrace is how long a new process waits for every profile before it turns ready with some.
	ProfileGrace Duration `json:"profileGrace"`
}

type Instance struct {
	Name string `json:"name"`
	// URI is mongodb+srv://<host> or mongodb://<host:port>,...; TLS is always on and it holds no login.
	URI string `json:"uri"`
	// CredentialsFile is the JSON document read by ReadCredentials.
	CredentialsFile string `json:"credentialsFile"`
	// TLSMode is verify-full (default) or verify-ca, which skips only the host name check.
	TLSMode string `json:"tlsMode"`
	CAFile  string `json:"caFile"`
}

// Duration accepts Go duration strings such as "12h".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Load reads and checks a config file; it opens none of the files the config points to.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (o *OIDC) ApplyDefaults() {
	setDefault(&o.ClientIDClaim, "client_id")
	setDefault(&o.UsernameClaim, "email")
	setDefault(&o.GroupsClaim, "groups")
	setDefault(&o.DetailsType, DefaultDetailsType)
}

func (o OIDC) FoldUsername() bool {
	return o.UsernameCaseInsensitive == nil || *o.UsernameCaseInsensitive
}

func setDefault[T comparable](v *T, d T) {
	var zero T
	if *v == zero {
		*v = d
	}
}

func (c *Config) ApplyDefaults() {
	setDefault(&c.Listen.HTTP, ":8443")
	if c.Listen.Health == nil {
		health := ":8080"
		c.Listen.Health = &health
	}
	c.OIDC.ApplyDefaults()
	setDefault(&c.RBAC.ReloadInterval, Duration(10*time.Second))
	l := &c.Limits
	setDefault(&l.MaxConnectionAge, Duration(12*time.Hour))
	setDefault(&l.MaxConnectionsPerUser, 200)
	setDefault(&l.MaxConnections, 1024)
	setDefault(&l.MaxPreAuthConnections, 512)
	setDefault(&l.HandshakeTimeout, Duration(10*time.Second))
	setDefault(&l.PreAuthMaxBytes, 64<<10)
	setDefault(&l.UpstreamTimeout, Duration(15*time.Second))
	setDefault(&l.PollInterval, Duration(5*time.Second))
	setDefault(&l.PollTimeout, Duration(2*time.Second))
	setDefault(&l.MaxLag, Duration(time.Minute))
	setDefault(&l.CheckInterval, Duration(10*time.Minute))
	setDefault(&l.CheckRetry, Duration(time.Second))
	setDefault(&l.ProfileGrace, Duration(2*time.Minute))
	for i := range c.Instances {
		setDefault(&c.Instances[i].TLSMode, "verify-full")
	}
}

func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	for _, f := range []struct{ name, v string }{{"tls.certFile", c.TLS.CertFile}, {"tls.keyFile", c.TLS.KeyFile},
		{"oidc.issuer", c.OIDC.Issuer}, {"oidc.audience", c.OIDC.Audience}, {"rbac.dir", c.RBAC.Dir}} {
		if f.v == "" {
			add("%s is required", f.name)
		}
	}
	if len(c.OIDC.AllowedClients) == 0 {
		add("oidc.allowedClients must list the clients whose tokens mongoauth accepts")
	}
	if c.CLIClientID != "" && !slices.Contains(c.OIDC.AllowedClients, c.CLIClientID) {
		add("cliClientId %q must be listed in oidc.allowedClients", c.CLIClientID)
	}
	if _, _, err := net.SplitHostPort(c.Listen.HTTP); err != nil {
		add("listen.http %q must be host:port", c.Listen.HTTP)
	}
	l := c.Limits
	for _, d := range []struct {
		name string
		v    Duration
	}{{"rbac.reloadInterval", c.RBAC.ReloadInterval}, {"limits.maxConnectionAge", l.MaxConnectionAge}, {"limits.handshakeTimeout", l.HandshakeTimeout},
		{"limits.upstreamTimeout", l.UpstreamTimeout}, {"limits.pollInterval", l.PollInterval}, {"limits.pollTimeout", l.PollTimeout}, {"limits.maxLag", l.MaxLag},
		{"limits.checkInterval", l.CheckInterval}, {"limits.checkRetry", l.CheckRetry}, {"limits.profileGrace", l.ProfileGrace}} {
		if d.v <= 0 {
			add("%s must be positive", d.name)
		}
	}
	if l.MaxConnectionsPerUser < 0 || l.MaxConnections < 0 || l.MaxPreAuthConnections < 0 || l.MaxPreAuthConnectionsPerIP < 0 {
		add("limits: connection counts must not be negative")
	}
	if l.PreAuthMaxBytes < 4<<10 {
		add("limits.preAuthMaxBytes must be at least 4096")
	}
	if len(c.Instances) != 1 {
		add("instances needs exactly one entry")
		return errors.Join(errs...)
	}
	in := c.Instances[0]
	if in.Name == "" {
		add("instances[0].name is required")
	}
	if in.CredentialsFile == "" {
		add("instances[0].credentialsFile is required")
	}
	if in.TLSMode != "verify-full" && in.TLSMode != "verify-ca" {
		add("instances[0].tlsMode must be verify-full or verify-ca, got %s", in.TLSMode)
	}
	if _, err := in.Seeds(); err != nil {
		add("instances[0].uri: %w", err)
	}
	return errors.Join(errs...)
}

// Seeds are where a deployment's members are found: SRV names one record to resolve, Hosts lists them.
type Seeds struct {
	SRV   string
	Hosts []string
}

// Seeds parses URI. Its errors never repeat the URI, which may hold a password by mistake.
func (in Instance) Seeds() (Seeds, error) {
	scheme, rest, ok := strings.Cut(in.URI, "://")
	if !ok || scheme != "mongodb" && scheme != "mongodb+srv" {
		return Seeds{}, errors.New("must start with mongodb+srv:// or mongodb://")
	}
	if strings.Contains(rest, "@") {
		return Seeds{}, errors.New("must hold no user or password; those are in credentialsFile")
	}
	hosts, options, _ := strings.Cut(rest, "?")
	hosts, path, _ := strings.Cut(hosts, "/")
	if path != "" || options != "" && options != "tls=true" {
		return Seeds{}, errors.New("must hold only hosts; a database and options are not supported, and TLS is always on")
	}
	if scheme == "mongodb+srv" {
		if u, err := url.Parse("//" + hosts); err != nil || u.Port() != "" || strings.Contains(hosts, ",") || strings.Count(hosts, ".") < 2 {
			return Seeds{}, errors.New("mongodb+srv:// needs one host name of at least three labels, without a port")
		}
		return Seeds{SRV: hosts}, nil
	}
	list := strings.Split(hosts, ",")
	for _, h := range list {
		if host, port, err := net.SplitHostPort(h); err != nil || host == "" || port == "" {
			return Seeds{}, errors.New("mongodb:// needs a list of host:port")
		}
	}
	return Seeds{Hosts: list}, nil
}

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Upstream is the credentials file: the one list of served databases and one login per profile.
type Upstream struct {
	Databases []string                     `json:"databases"`
	Users     map[rbac.Profile]Credentials `json:"users"`
}

// ReadUpstream reads the credentials file. A profile without a login is no error here: its check fails,
// so it cannot keep the others from serving. Errors never repeat a value of the file.
func ReadUpstream(path string) (*Upstream, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var u Upstream
	if err := json.Unmarshal(b, &u); err != nil {
		return nil, fmt.Errorf("%s is not the expected JSON", path)
	}
	if len(u.Databases) == 0 {
		return nil, fmt.Errorf("%s: databases must list the databases to serve", path)
	}
	profiles := rbac.Profiles(u.Databases)
	for i, p := range profiles {
		if _, err := rbac.ParseProfile(string(p)); err != nil || slices.Contains(profiles[:i], p) {
			return nil, fmt.Errorf("%s: databases[%d] is not a unique database name", path, i-1)
		}
		if db, _ := p.Database(); db == "admin" || db == "local" || db == "config" {
			return nil, fmt.Errorf("%s: database %s cannot be served", path, db)
		}
	}
	return &u, nil
}

// TLSConfig is the client TLS config for a member; the caller sets ServerName to the member's host.
func (in Instance) TLSConfig() (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if in.CAFile != "" {
		pem, err := os.ReadFile(in.CAFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", in.CAFile)
		}
	}
	if in.TLSMode == "verify-ca" {
		roots := cfg.RootCAs
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("upstream sent no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
			return err
		}
	}
	return cfg, nil
}
