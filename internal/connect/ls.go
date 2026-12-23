package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/LucStr/mongoauth/internal/api"
	"github.com/LucStr/mongoauth/internal/config"
)

// apiTimeout bounds one request of a command, which unlike a client's connection may wait.
const apiTimeout = 15 * time.Second

// FetchDiscovery reads the discovery of the serve at server, trusting ca instead of the system roots when set.
func FetchDiscovery(ctx context.Context, ca, server string) (*api.Discovery, error) {
	roots, err := config.LoadCA(ca)
	if err != nil {
		return nil, err
	}
	e := &Env{TLS: serverTLS(roots)}
	d := &api.Discovery{}
	if err := e.getJSON(ctx, strings.TrimSuffix(server, "/")+api.DiscoveryPath, "", d); err != nil {
		return nil, err
	}
	return d, nil
}

// Access lists the profiles this environment's token may open. Only a person runs it, once, so it
// may open the browser to log in.
func (e *Env) Access(ctx context.Context) ([]string, error) {
	tok, err := e.Tokens.Token(ctx)
	if err != nil {
		return nil, err
	}
	var a api.Access
	if err := e.getJSON(ctx, e.Server.String()+api.AccessPath, tok, &a); err != nil {
		return nil, err
	}
	return a.Profiles, nil
}

// PrintAccess writes the profiles each environment's token may open, with the local URI of those a
// listener serves, and failures to errOut.
func (c *Connector) PrintAccess(ctx context.Context, out, errOut io.Writer, names []string, listeners []Listener) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ENV\tPROFILE\tURI")
	var empty []string
	failed := false
	for _, name := range names {
		e := c.Env(name)
		profiles, err := e.Access(ctx)
		if err != nil {
			fmt.Fprintf(errOut, "%s: %v\n", name, err)
			failed = true
			continue
		}
		for _, p := range profiles {
			uri := "-"
			if i := slices.IndexFunc(listeners, func(l Listener) bool { return l.Env == name && l.Profile == p }); i >= 0 {
				uri = listeners[i].URI()
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", name, p, uri)
		}
		if len(profiles) == 0 {
			msg := name + ": this token may open nothing."
			var d api.Discovery
			if e.getJSON(ctx, e.Server.String()+api.DiscoveryPath, "", &d) == nil && d.AccessHelp != "" {
				msg += " " + d.AccessHelp
			}
			empty = append(empty, msg)
		}
	}
	_ = w.Flush()
	for _, msg := range empty {
		fmt.Fprintln(out, msg)
	}
	if failed {
		return errors.New("some environments could not be listed")
	}
	return nil
}

func (e *Env) getJSON(ctx context.Context, url, bearer string, v any) error {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := &http.Client{CheckRedirect: noRedirect, Transport: &http.Transport{TLSClientConfig: e.TLS, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(errorBody(resp))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}
