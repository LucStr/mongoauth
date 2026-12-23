package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/LucStr/mongoauth/internal/config"
	"github.com/LucStr/mongoauth/internal/proxy"
	"github.com/LucStr/mongoauth/internal/rbac"
	"github.com/LucStr/mongoauth/internal/telemetry"
	"github.com/LucStr/mongoauth/internal/token"
)

// shutdownTimeout is how long requests that were not upgraded may still take on shutdown.
const shutdownTimeout = 5 * time.Second

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "/etc/mongoauth/config.yaml", "path to the config file")
	_ = fs.Parse(args)

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	shutdownTelemetry, logs, err := telemetry.Setup(ctx)
	if err != nil {
		return err
	}
	defer shutdownTelemetry()
	return runServe(ctx, cfg, proxy.DefaultTiming, telemetry.Logger(os.Stdout, logs))
}

// runServe serves until ctx ends, then stops accepting and cuts every connection.
func runServe(ctx context.Context, cfg *config.Config, timing proxy.Timing, log *slog.Logger) error {
	certs := &certReloader{certFile: cfg.TLS.CertFile, keyFile: cfg.TLS.KeyFile}
	if _, err := certs.get(nil); err != nil {
		return err
	}
	up, err := config.ReadUpstream(cfg.Instances[0].CredentialsFile)
	if err != nil {
		return err
	}
	verifier := token.NewVerifier(cfg.OIDC)
	rules := rbac.NewStore(up.Databases, log)
	srv, err := proxy.New(cfg, up, timing, verifier, rules, log)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen.HTTP)
	if err != nil {
		return err
	}
	var background sync.WaitGroup
	defer background.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	background.Go(func() { verifier.Start(ctx, log) })
	background.Go(func() { rules.WatchDir(ctx, cfg.RBAC.Dir, time.Duration(cfg.RBAC.ReloadInterval)) })
	srv.Start()
	if addr := *cfg.Listen.Health; addr != "" {
		background.Go(func() { serveHealth(ctx, addr, srv, rules, log) })
	}
	hs := srv.NewHTTPServer(&tls.Config{GetCertificate: certs.get, MinVersion: tls.VersionTLS12})
	served := make(chan error, 1)
	go func() {
		served <- hs.ServeTLS(srv.Listen(ln), "", "")
		cancel()
	}()
	log.Info("mongoauth listening", "http", cfg.Listen.HTTP, "databases", len(up.Databases), "version", version)
	<-ctx.Done()
	log.Info("mongoauth stopping")
	graceCtx, endGrace := context.WithTimeout(context.Background(), shutdownTimeout)
	defer endGrace()
	// Shutdown knows nothing of upgraded connections; Stop cuts them and waits for their handlers.
	_ = hs.Shutdown(graceCtx)
	_ = hs.Close()
	srv.Stop()
	log.Info("mongoauth stopped")
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func serveHealth(ctx context.Context, addr string, srv *proxy.Server, rules *rbac.Store, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if err := srv.Ready(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ready")
		if st := rules.Status(); st.Rejected != nil {
			fmt.Fprintf(w, "access rules: change rejected at %s, still serving the set loaded at %s:\n%v\n",
				st.RejectedAt.Format(time.RFC3339), st.LoadedAt.Format(time.RFC3339), st.Rejected)
		}
	})
	const timeout = 5 * time.Second
	hs := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, MaxHeaderBytes: 16 << 10}
	hs.SetKeepAlivesEnabled(false)
	defer context.AfterFunc(ctx, func() { _ = hs.Close() })()
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("health server", "error", err)
	}
}

// certReloader rereads the certificate when its file changes, so a renewed certificate needs no restart.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	mod               time.Time
	cert              *tls.Certificate
}

func (c *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := os.Stat(c.certFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	if c.cert == nil || !st.ModTime().Equal(c.mod) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil
			}
			return nil, err
		}
		c.cert, c.mod = &cert, st.ModTime()
	}
	return c.cert, nil
}
