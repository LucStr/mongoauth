package connect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// FileSource reads the token from a file on every connection, so a refreshed file is picked up
// without a restart. Problems fail only the connection that hit them.
type FileSource struct {
	Path string
	// Field names the JSON field holding the token; empty means the file is the raw JWT.
	Field string
	// StatusFile, when it exists, explains a missing or stale token better than the path can.
	StatusFile string
	now        func() time.Time
}

// freshFor is how long a token must still be valid to be handed out.
const freshFor = 10 * time.Second

func (f *FileSource) Token(context.Context) (string, error) {
	tok, err := f.read()
	if err != nil {
		return "", f.explain(err)
	}
	exp, err := expiry(tok)
	if err != nil {
		return "", f.explain(fmt.Errorf("the token file %s holds no token", f.Path))
	}
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	if !exp.IsZero() && exp.Before(now().Add(freshFor)) {
		return "", f.explain(fmt.Errorf("the token in %s expired at %s; it is not renewed here, so start again with a new one", f.Path, exp.UTC().Format("15:04 UTC on 2006-01-02")))
	}
	return tok, nil
}

// TokenWithoutLogin is Token: a file never needs a login.
func (f *FileSource) TokenWithoutLogin(ctx context.Context) (string, error) { return f.Token(ctx) }

// Login has nothing to do for a file.
func (f *FileSource) Login(context.Context) error {
	return errors.New("the token comes from the file " + f.Path + "; there is no login")
}

// read returns the file's token; its errors are for the client and never repeat the content.
func (f *FileSource) read() (string, error) {
	b, err := os.ReadFile(f.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("the token file %s does not exist", f.Path)
	case err != nil:
		return "", fmt.Errorf("the token file %s cannot be read", f.Path)
	case f.Field == "":
		return strings.TrimSpace(string(b)), nil
	}
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	tok, _ := doc[f.Field].(string)
	if tok == "" {
		return "", fmt.Errorf("the token file %s has no %s", f.Path, f.Field)
	}
	return tok, nil
}

// explain prefers the status file: whoever writes the token knows best why there is none.
func (f *FileSource) explain(reason error) error {
	if f.StatusFile != "" {
		if b, err := os.ReadFile(f.StatusFile); err == nil && strings.TrimSpace(string(b)) != "" {
			return errors.New(strings.TrimSpace(string(b)))
		}
	}
	return reason
}

// expiry reads a JWT's exp without verifying it; serve verifies.
func expiry(jwt string) (time.Time, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, err
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, err
	}
	if claims.Exp == 0 {
		return time.Time{}, nil
	}
	return time.Unix(int64(claims.Exp), 0), nil
}
