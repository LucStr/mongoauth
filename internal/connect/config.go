package connect

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/rbac"
)

// File is connect.yaml.
type File struct {
	ServerCA     string                `json:"serverCA,omitempty"`
	CallbackPort *int                  `json:"callbackPort,omitempty"`
	Listeners    []Listener            `json:"listeners,omitempty"`
	Environments map[string]*EnvConfig `json:"environments,omitempty"`
}

// Listener is a loopback address bound to one environment and one profile: MongoDB clients name no
// target the connector could read, so the port is the address.
type Listener struct {
	Listen  string `json:"listen"`
	Env     string `json:"env"`
	Profile string `json:"profile"`
}

// URI is what a client connects to. directConnection keeps it from looking for the members itself.
func (l Listener) URI() string {
	return "mongodb://" + l.Listen + "/?directConnection=true&maxPoolSize=10&serverSelectionTimeoutMS=5000"
}

type EnvConfig struct {
	// Server is serve's https:// base URL.
	Server   string      `json:"server"`
	ServerCA string      `json:"serverCA,omitempty"`
	Token    TokenConfig `json:"token"`
}

// TokenConfig is either a browser login or a file; there is no way to run a command (ADR 0004).
type TokenConfig struct {
	Login    string `json:"login,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"clientId,omitempty"`
	Resource string `json:"resource,omitempty"`
	// Scope defaults to LoginScope; authorization details alone pick the database access.
	Scope string `json:"scope,omitempty"`
	// AuthorizationDetails is sent on the authorize request; serve refuses a token without it.
	AuthorizationDetails json.RawMessage `json:"authorizationDetails,omitempty"`
	File                 string          `json:"file,omitempty"`
	Field                string          `json:"field,omitempty"`
	StatusFile           string          `json:"statusFile,omitempty"`
}

// LoginScope is what a browser login asks for besides its authorization details; the issuer picks
// the audience from the resource parameter.
const LoginScope = "openid offline_access email groups"

// LoadFile reads connect.yaml; a missing file is an empty config.
func LoadFile(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &f, nil
}

func (f *File) EnvNames() []string {
	names := make([]string, 0, len(f.Environments))
	for n := range f.Environments {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Validate checks that every environment names its server and one token source, and that every
// listener has a loopback address of its own, an environment and a profile.
func (f *File) Validate() error {
	if len(f.Environments) == 0 {
		return errors.New("no environments; add one under environments: in connect.yaml")
	}
	var errs []error
	for _, name := range f.EnvNames() {
		e := f.Environments[name]
		if name == "" || strings.Contains(name, "/") {
			errs = append(errs, fmt.Errorf("environment %q: name must be non-empty without '/'", name))
		}
		if e == nil {
			errs = append(errs, fmt.Errorf("environment %s is empty", name))
			continue
		}
		if u, err := url.Parse(e.Server); err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			errs = append(errs, fmt.Errorf("environment %s: server %q must be an https:// URL without a path", name, e.Server))
		}
		t := e.Token
		switch {
		case t.Login != "" && t.File != "":
			errs = append(errs, fmt.Errorf("environment %s: token has both login and file", name))
		case t.Login == "browser":
			if t.Issuer == "" || t.ClientID == "" {
				errs = append(errs, fmt.Errorf("environment %s: a browser login needs issuer and clientId", name))
			} else if err := config.CheckIssuerURL(t.Issuer); err != nil {
				errs = append(errs, fmt.Errorf("environment %s: token.issuer: %w", name, err))
			}
			var rows []json.RawMessage
			if json.Unmarshal(t.AuthorizationDetails, &rows) != nil || rows == nil {
				errs = append(errs, fmt.Errorf("environment %s: a browser login needs token.authorizationDetails, a list; serve refuses a token without it", name))
			}
		case t.Login != "":
			errs = append(errs, fmt.Errorf("environment %s: token.login must be browser, got %s", name, t.Login))
		case t.File == "":
			errs = append(errs, fmt.Errorf("environment %s: token needs login: browser or a file", name))
		}
	}
	seen := map[string]bool{}
	for i, l := range f.Listeners {
		if f.Environments[l.Env] == nil {
			errs = append(errs, fmt.Errorf("listeners[%d]: no environment %q", i, l.Env))
		}
		if err := checkListen(l.Listen); err != nil {
			errs = append(errs, fmt.Errorf("listeners[%d]: listen %q %w", i, l.Listen, err))
		}
		if seen[l.Listen] {
			errs = append(errs, fmt.Errorf("listeners[%d]: %s is used twice", i, l.Listen))
		}
		seen[l.Listen] = true
		if _, err := rbac.ParseProfile(l.Profile); err != nil {
			errs = append(errs, fmt.Errorf("listeners[%d]: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

// checkListen wants a numeric loopback address, since a hosts file decides what a name means, and a
// port that is not MongoDB's own: a client given an empty URI connects to 27017.
func checkListen(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	switch {
	case err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0:
		return errors.New("must be a loopback IP address with a port, such as 127.0.0.1:27117; the connector serves this machine only")
	case ap.Port() == 27017:
		return errors.New("must not use port 27017, where a client without an address connects")
	}
	return nil
}

// KeychainKey names an environment's refresh token in the OS keychain. What the login asks for is part
// of it: a refresh token keeps its grant, and another config's may be broader.
func KeychainKey(name string, t TokenConfig) string {
	asked := sha256.Sum256([]byte(t.Resource + "\n" + t.Scope + "\n" + string(t.AuthorizationDetails)))
	return fmt.Sprintf("env/%s %s %s %x", name, t.Issuer, t.ClientID, asked[:8])
}

// Save writes connect.yaml through a temporary file, readable by the owner only.
func (f *File) Save(path string) error {
	b, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".connect-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// FirstPort is the first local port AddEnv gives out. It is not MongoDB's 27017: a client that is
// given an empty URI connects there, and must not land on an environment.
const FirstPort = 27117

// AddOptions are the flags of `mongoauth env add`.
type AddOptions struct {
	CA    string
	Force bool
	// Listen is the environment's local address; empty keeps the one it has or picks a port.
	Listen string
}

// AddEnv writes environment name from serve's discovery: a browser login that asks for reading, and a
// listener for it. One whose token source or issuer would change is refused without Force.
func AddEnv(f *File, name, server string, d *api.Discovery, o AddOptions) error {
	if name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("environment name %q must be non-empty without '/'", name)
	}
	if d.CLIClientID == "" || d.Issuer == "" || d.Audience == "" {
		return errors.New("the server's discovery has no cli_client_id, issuer or audience: it does not take browser logins; ask whoever runs mongoauth to set cliClientId, or write connect.yaml by hand")
	}
	old := f.Environments[name]
	if old != nil && !o.Force {
		switch {
		case old.Token.File != "":
			return fmt.Errorf("environment %s reads its token from %s; use --force to switch it to a browser login", name, old.Token.File)
		case old.Token.Issuer != d.Issuer:
			return fmt.Errorf("environment %s is pinned to issuer %s but the server now names %s; use --force if that is expected", name, old.Token.Issuer, d.Issuer)
		}
	}
	next := *f
	next.Environments = maps.Clone(f.Environments)
	if next.Environments == nil {
		next.Environments = map[string]*EnvConfig{}
	}
	next.Environments[name] = &EnvConfig{Server: server, ServerCA: o.CA,
		Token: TokenConfig{Login: "browser", Issuer: d.Issuer, ClientID: d.CLIClientID, Resource: d.Audience, AuthorizationDetails: readDetails(d)}}
	next.Listeners = slices.Clone(f.Listeners)
	i := slices.IndexFunc(next.Listeners, func(l Listener) bool { return l.Env == name && l.Profile == string(rbac.Read) })
	switch {
	case i < 0:
		listen := o.Listen
		for port := FirstPort; listen == ""; port++ {
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			if !slices.ContainsFunc(next.Listeners, func(l Listener) bool { return l.Listen == addr }) {
				listen = addr
			}
		}
		next.Listeners = append(next.Listeners, Listener{Listen: listen, Env: name, Profile: string(rbac.Read)})
	case o.Listen != "":
		next.Listeners[i].Listen = o.Listen
	}
	if err := next.Validate(); err != nil {
		return err
	}
	*f = next
	return nil
}

// RemoveEnv drops environment name and the listeners bound to it.
func (f *File) RemoveEnv(name string) {
	delete(f.Environments, name)
	f.Listeners = slices.DeleteFunc(f.Listeners, func(l Listener) bool { return l.Env == name })
}

// readDetails is the authorization_details a login asks for: one row that reads every database.
func readDetails(d *api.Discovery) json.RawMessage {
	b, _ := json.Marshal([]map[string]any{{"type": d.DetailsType, "locations": []string{d.Audience}, "identifier": "*", "actions": []string{"read"}}})
	return b
}
