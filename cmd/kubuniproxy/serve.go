package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/OtCloudCompany/kubuniproxy/internal/abuse"
	"github.com/OtCloudCompany/kubuniproxy/internal/auth"
	"github.com/OtCloudCompany/kubuniproxy/internal/config"
	"github.com/OtCloudCompany/kubuniproxy/internal/portal"
	"github.com/OtCloudCompany/kubuniproxy/internal/proxy"
	"github.com/OtCloudCompany/kubuniproxy/internal/proxy/hostmap"
	"github.com/OtCloudCompany/kubuniproxy/internal/session"
	"github.com/OtCloudCompany/kubuniproxy/internal/store"
	"github.com/OtCloudCompany/kubuniproxy/internal/version"
)

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l}))
}

func runServe(ctx context.Context, args []string, io streams) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.err)
	path := configFlag(fs)
	listen := fs.String("listen", "", "plain HTTP address, overriding the config (for local testing)")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}

	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(io.err, err)
		return exitError
	}
	logger := newLogger(io.err, cfg.Log.Level)

	db, err := store.Open(ctx, cfg.Database.Path)
	if err != nil {
		logger.Error("open database", "err", err)
		return exitError
	}
	defer db.Close()
	if pending, err := db.Pending(ctx); err != nil || pending {
		logger.Error("database is not up to date; run: kubuniproxy migrate", "err", err)
		return exitError
	}

	httpAddr, httpsAddr := cfg.Listen.HTTP, cfg.Listen.HTTPS
	if *listen != "" {
		httpAddr, httpsAddr = *listen, ""
	}

	sessions := session.NewManager(session.Options{
		IdleTimeout:     cfg.Session.IdleTimeout,
		AbsoluteTimeout: cfg.Session.AbsoluteTimeout,
	})
	limiter := abuse.NewLoginLimiter(abuse.LoginLimiterOptions{})
	go sessions.Run(ctx, time.Minute)
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				limiter.Purge()
			}
		}
	}()

	whitelist := proxy.NewWhitelist(cfg.Resources)
	mapper, err := hostmap.New(cfg.Proxy.Host, db.Aliases(), hostmap.WithSchemeFor(whitelist.SchemeFor))
	if err != nil {
		logger.Error("hostname mapper", "err", err)
		return exitError
	}
	engine := proxy.NewEngine(proxy.Options{
		ProxyHost: cfg.Proxy.Host,
		Secure:    httpsAddr != "",
		Mapper:    mapper,
		Whitelist: whitelist,
		Sessions:  sessions,
		Egress:    proxy.NewEgress(proxy.EgressOptions{}),
		Logger:    logger,
	})

	p := portal.New(portal.Options{
		ProxyHost:   cookieDomain(cfg.Proxy.Host),
		Institution: cfg.Branding.InstitutionName,
		Secure:      httpsAddr != "",
		Backends:    []auth.Backend{&auth.Local{Store: db.Users()}},
		Sessions:    sessions,
		Limiter:     limiter,
		Resources:   cfg.Resources,
		Resolve:     engine.ProxyURL,
		Logger:      logger,
	})
	handler := newRootHandler(cfg.Proxy.Host, p, engine)

	var servers []*http.Server
	errc := make(chan error, 2)
	start := func(addr string, h http.Handler, tlsCfg *tls.Config) {
		srv := &http.Server{
			Addr:              addr,
			Handler:           h,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		}
		servers = append(servers, srv)
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			errc <- err
			return
		}
		logger.Info("listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil, "version", version.Version)
		go func() {
			if tlsCfg != nil {
				errc <- srv.ServeTLS(ln, "", "")
			} else {
				errc <- srv.Serve(ln)
			}
		}()
	}

	if httpsAddr != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			logger.Error("load TLS certificate", "err", err)
			return exitError
		}
		start(httpsAddr, handler, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if httpAddr != "" {
			start(httpAddr, redirectToHTTPS(cfg.Proxy.Host, httpsAddr), nil)
		}
	} else {
		start(httpAddr, handler, nil)
	}

	code := exitOK
	select {
	case err := <-errc:
		logger.Error("server stopped", "err", err)
		code = exitError
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("shutdown failed", "err", err)
			code = exitError
		}
	}
	return code
}

// cookieDomain returns the Domain attribute for the session cookie. A
// single-label host such as "localhost" gets a host-only cookie, because
// browsers ignore Domain=localhost.
func cookieDomain(host string) string {
	if !strings.Contains(host, ".") {
		return ""
	}
	return host
}

// newRootHandler serves the health check on every host, the portal on the
// proxy host, the proxy engine on hosts under the proxy domain, and a 404
// for anything else.
func newRootHandler(proxyHost string, portalHandler, engine http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "ok\n")
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host == proxyHost && r.URL.Path == proxy.ShimPath {
			engine.ServeHTTP(w, r) // the browser shim served to proxied pages
			return
		}
		if host == proxyHost {
			portalHandler.ServeHTTP(w, r)
			return
		}
		if strings.HasSuffix(host, "."+proxyHost) {
			engine.ServeHTTP(w, r)
			return
		}
		http.Error(w, "This address is not served by this proxy.", http.StatusNotFound)
	})
}

// redirectToHTTPS sends plain HTTP requests for the proxy host and its
// subdomains to the HTTPS listener. Other Host headers get a 404, so the
// redirect cannot point anywhere else.
func redirectToHTTPS(proxyHost, httpsAddr string) http.Handler {
	_, port, _ := net.SplitHostPort(httpsAddr)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "ok\n") // liveness checks on the plain-HTTP port
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != proxyHost && !strings.HasSuffix(host, "."+proxyHost) {
			http.NotFound(w, r)
			return
		}
		if port != "" && port != "443" {
			host = net.JoinHostPort(host, port)
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently) //nolint:gosec // host checked against the proxy domain above
	})
}
