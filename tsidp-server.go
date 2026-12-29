// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The tsidp command is an OpenID Connect Identity Provider server.
//
// See https://github.com/tailscale/tailscale/issues/10263 for background.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tailscale/tsidp/server"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"

	"tailscale.com/tsnet"
	"tailscale.com/version"
)

// Command line flags
var (
	flagPort               = flag.Int("port", envIntOr("TSIDP_PORT", 443), "port to listen on")
	flagLocalPort          = flag.Int("local-port", envIntOr("TSIDP_LOCAL_PORT", -1), "allow requests from localhost")
	flagUseLocalTailscaled = flag.Bool("use-local-tailscaled", envknob.Bool("TSIDP_USE_LOCAL_TAILSCALED"), "use local tailscaled instead of tsnet")
	flagFunnel             = flag.Bool("funnel", envknob.Bool("TSIDP_USE_FUNNEL"), "use Tailscale Funnel to make tsidp available on the public internet")
	flagHostname           = flag.String("hostname", cmp.Or(envknob.String("TS_HOSTNAME"), "idp"), "tsnet hostname to use instead of idp")
	flagDir                = flag.String("dir", envknob.String("TS_STATE_DIR"), "tsnet state directory; a default one will be created if not provided")
	flagEnableSTS          = flag.Bool("enable-sts", envknob.Bool("TSIDP_ENABLE_STS"), "enable OIDC STS token exchange support")
	flagCIMDAllowedHosts   = flag.String("cimd-allowed-hosts", envknob.String("TSIDP_CIMD_ALLOWED_HOSTS"), "comma-separated hosts (e.g. claude.ai) whose OAuth clients can sign in with a client ID metadata document instead of registering; empty means none")
	flagAdvertiseTags      = flag.String("advertise-tags", envknob.String("TS_ADVERTISE_TAGS"), "comma-separated advertise tags (e.g. tag:tsidp,tag:server); required when using OAuth client secrets")
	flagAuthKeyFile        = flag.String("authkey-file", envknob.String("TS_AUTHKEY_FILE"), "read the Tailscale auth key from this file instead of TS_AUTHKEY (e.g. for Docker/Kubernetes secrets); don't set both")
	flagLoginServer        = flag.String("login-server", envknob.String("TS_LOGIN_SERVER"), "base URL of the control server to use instead of the Tailscale default (e.g. a Headscale server); empty means the Tailscale default")

	// application logging levels
	flagLogLevel = flag.String("log", cmp.Or(envknob.String("TSIDP_LOG"), "info"), "log levels: debug, info, warn, error")

	// extended debugging information
	flagDebugAllRequests = flag.Bool("debug-all-requests", envknob.Bool("TSIDP_DEBUG_ALL_REQUESTS"), "capture and print all HTTP requests and responses")
	flagDebugTSNet       = flag.Bool("debug-tsnet", envknob.Bool("TSIDP_DEBUG_TSNET"), "enable tsnet.Server logging")

	flagVersion = flag.Bool("version", false, "print version and exit")
)

// main initializes and starts the tsidp server
func main() {
	ctx := context.Background()

	flag.Parse()
	if *flagVersion {
		fmt.Println(server.GetVersion())
		os.Exit(0)
	}
	switch *flagLogLevel {
	case "debug":
		slog.SetLogLoggerLevel(slog.LevelDebug)
	case "info":
		slog.SetLogLoggerLevel(slog.LevelInfo)
	case "warn":
		slog.SetLogLoggerLevel(slog.LevelWarn)
	case "error":
		slog.SetLogLoggerLevel(slog.LevelError)
	default:
		slog.Error("unknown log level", slog.String("level", *flagLogLevel))
		os.Exit(1)
	}

	var (
		lc          *local.Client
		st          *ipnstate.Status
		watcherChan chan error
		cleanup     func()

		lns []net.Listener
	)
	loginServer, err := parseLoginServer(*flagLoginServer)
	if err != nil {
		slog.Error("invalid -login-server", slog.Any("error", err))
		os.Exit(1)
	}

	cimdAllowedHosts, err := parseCIMDAllowedHosts(*flagCIMDAllowedHosts)
	if err != nil {
		slog.Error("invalid -cimd-allowed-hosts", slog.Any("error", err))
		os.Exit(1)
	}

	if *flagUseLocalTailscaled {
		if loginServer != "" {
			slog.Warn("login-server has no effect with -use-local-tailscaled; configure the control server on tailscaled instead", slog.String("url", loginServer))
		}
		if *flagAuthKeyFile != "" {
			slog.Warn("authkey-file has no effect with -use-local-tailscaled", slog.String("path", *flagAuthKeyFile))
		}
		fmt.Println("")
		fmt.Println("┌─[ IMPORTANT WARNING ]────────────────────────────────────────────────────┐")
		fmt.Println("│                                                                          │")
		fmt.Println("│  -use-local-tailscaled is for development only.                          │")
		fmt.Println("│                                                                          │")
		fmt.Println("│  Do not use it in production deployments.                                │")
		fmt.Println("│                                                                          │")
		fmt.Println("└──────────────────────────────────────────────────────────────────────────┘")
		fmt.Println("")
		lc = &local.Client{}
		st, err = lc.StatusWithoutPeers(ctx)
		if err != nil {
			slog.Error("getting local.Client status", slog.Any("error", err))
			os.Exit(1)
		}
		portStr := fmt.Sprint(*flagPort)
		anySuccess := false
		for _, ip := range st.TailscaleIPs {
			ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), portStr))
			if err != nil {
				slog.Warn("net.Listen failed", slog.String("ip", ip.String()), slog.Any("error", err))
				continue
			}
			anySuccess = true
			ln = tls.NewListener(ln, &tls.Config{
				GetCertificate: lc.GetCertificate,
			})
			lns = append(lns, ln)
		}
		if !anySuccess {
			slog.Error("failed to listen on any ip", slog.Any("ips", st.TailscaleIPs))
			os.Exit(1)
		}

		// tailscaled needs to be setting an HTTP header for funneled requests
		// that older versions don't provide.
		// TODO(naman): is this the correct check?
		if *flagFunnel && !version.AtLeast(st.Version, "1.71.0") {
			slog.Error("Local tailscaled not new enough to support -funnel. Update Tailscale or use tsnet mode.")
			os.Exit(1)
		}
		cleanup, watcherChan, err = server.ServeOnLocalTailscaled(ctx, lc, st, uint16(*flagPort), *flagFunnel)
		if err != nil {
			slog.Error("could not serve on local tailscaled", slog.Any("error", err))
			os.Exit(1)
		}
		defer cleanup()
	} else {
		hostinfo.SetApp("tsidp")
		ts := &tsnet.Server{
			Hostname: *flagHostname,
			Dir:      *flagDir,
		}

		if loginServer != "" {
			ts.ControlURL = loginServer
			slog.Info("using custom control server", slog.String("url", loginServer))
		}

		if *flagAuthKeyFile != "" {
			if cmp.Or(envknob.String("TS_AUTHKEY"), envknob.String("TS_AUTH_KEY")) != "" {
				slog.Error("-authkey-file and TS_AUTHKEY/TS_AUTH_KEY are mutually exclusive; unset one", slog.String("path", *flagAuthKeyFile))
				os.Exit(1)
			}
			key, err := resolveAuthKeyFile(*flagAuthKeyFile)
			if err != nil {
				slog.Error("could not read authkey file", slog.String("path", *flagAuthKeyFile), slog.Any("error", err))
				os.Exit(1)
			}
			if key == "" {
				slog.Warn("authkey file not found, continuing without it (node may already be registered)", slog.String("path", *flagAuthKeyFile))
			} else {
				ts.AuthKey = key
				slog.Info("using auth key from file", slog.String("path", *flagAuthKeyFile))
			}
		}

		if *flagAdvertiseTags != "" {
			tags := strings.Split(*flagAdvertiseTags, ",")
			for i, tag := range tags {
				tags[i] = strings.TrimSpace(tag)
			}
			ts.AdvertiseTags = tags
			slog.Info("Using advertise tags", slog.String("tags", strings.Join(tags, ",")))
		}

		if *flagDebugTSNet {
			ts.Logf = func(format string, args ...any) {
				cur := slog.SetLogLoggerLevel(slog.LevelDebug) // force debug if this option is on
				slog.Debug(fmt.Sprintf(format, args...))
				slog.SetLogLoggerLevel(cur)
			}
		}

		st, err = ts.Up(ctx)
		if err != nil {
			slog.Error("failed to start tsnet server", slog.Any("error", err))
			os.Exit(1)
		}

		lc, err = ts.LocalClient()
		if err != nil {
			slog.Error("failed to get local client", slog.Any("error", err))
			os.Exit(1)
		}

		var ln net.Listener
		if *flagFunnel {
			if err := ipn.CheckFunnelAccess(uint16(*flagPort), st.Self); err != nil {
				slog.Error("funnel access denied", slog.Any("error", err))
				os.Exit(1)
			}
			ln, err = ts.ListenFunnel("tcp", fmt.Sprintf(":%d", *flagPort))
		} else {
			ln, err = ts.ListenTLS("tcp", fmt.Sprintf(":%d", *flagPort))
		}

		if err != nil {
			slog.Error("failed to listen", slog.Any("error", err))
			os.Exit(1)
		}

		lns = append(lns, ln)
	}

	srv := server.New(
		lc,
		*flagDir,
		*flagFunnel,
		*flagUseLocalTailscaled,
		*flagEnableSTS,
	)

	srv.SetServerURL(strings.TrimSuffix(st.Self.DNSName, "."), *flagPort)
	srv.SetCIMDAllowedHosts(cimdAllowedHosts)

	// Load funnel clients from disk if they exist, regardless of whether funnel is enabled
	// This ensures OIDC clients persist across restarts
	if err := srv.LoadFunnelClients(); err != nil {
		slog.Error("could not load funnel clients", slog.Any("error", err))
		os.Exit(1)
	}

	slog.Info("tsidp server started", slog.String("server_url", srv.ServerURL()))

	if *flagLocalPort != -1 {
		loopbackURL := fmt.Sprintf("http://localhost:%d", *flagLocalPort)
		slog.Info("Also running tsidp at loopback", slog.String("loopback_url", loopbackURL))
		srv.SetLoopbackURL(loopbackURL)
		ln, err := net.Listen("tcp", fmt.Sprintf("localhost:%d", *flagLocalPort))
		if err != nil {
			slog.Error("failed to listen on loopback", slog.Any("error", err))
			os.Exit(1)
		}
		lns = append(lns, ln)
	}

	// Start token cleanup routine
	cleanupCtx, cleanupCancel := context.WithCancel(ctx)
	defer cleanupCancel()

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				srv.CleanupExpiredTokens()
				slog.Debug("Cleaned up expired tokens")
			case <-cleanupCtx.Done():
				return
			}
		}
	}()

	var srvHandler http.Handler = srv
	if *flagDebugAllRequests {
		srvHandler = debugPrintRequest(srv) // Wrap the server with debug
	}

	for _, ln := range lns {
		httpServer := http.Server{

			// TODO: THIS IS ONLY FOR DEBUGGING
			Handler: srvHandler,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				return context.WithValue(ctx, server.CtxConn{}, c)
			},
		}
		go httpServer.Serve(ln)
	}
	// need to catch os.Interrupt, otherwise deferred cleanup code doesn't run
	exitChan := make(chan os.Signal, 1)
	signal.Notify(exitChan, os.Interrupt)
	select {
	case <-exitChan:
		slog.Info("interrupt, exiting")
		return
	case <-watcherChan:
		if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
			slog.Info("watcher closed, exiting")
			return
		}
		slog.Error("watcher error", slog.Any("error", err))
		os.Exit(1)
	}
}

func debugPrintRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read and store the request body
		var requestBody []byte
		if r.Body != nil {
			requestBody, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewBuffer(requestBody)) // Restore body for downstream handlers
		}

		// Print request details
		fmt.Printf("[DEBUG REQUEST] %s %s %s\n", r.Method, r.URL.Path, r.Proto)
		fmt.Printf("[DEBUG REQUEST] Host: %s\n", r.Host)
		fmt.Printf("[DEBUG REQUEST] RemoteAddr: %s\n", r.RemoteAddr)
		fmt.Printf("[DEBUG REQUEST] User-Agent: %s\n", r.UserAgent())

		// Print query parameters
		if len(r.URL.Query()) > 0 {
			fmt.Printf("[DEBUG REQUEST] Query Parameters:\n")
			for name, values := range r.URL.Query() {
				for _, value := range values {
					fmt.Printf("[DEBUG REQUEST]   %s: %s\n", name, value)
				}
			}
		}

		// Print request headers
		fmt.Printf("[DEBUG REQUEST] Headers:\n")
		for name, values := range r.Header {
			for _, value := range values {
				fmt.Printf("[DEBUG REQUEST]   %s: %s\n", name, value)
			}
		}

		// Print request body if present
		if len(requestBody) > 0 {
			fmt.Printf("[DEBUG REQUEST] Body:\n%s\n", string(requestBody))
		} else {
			fmt.Printf("[DEBUG REQUEST] Body: (empty)\n")
		}

		fmt.Println("[DEBUG REQUEST] ---")

		// Create a custom ResponseWriter to capture status code and body
		rw := &responseWrapper{
			ResponseWriter: w,
			statusCode:     200, // Default status code
			body:           &bytes.Buffer{},
		}

		// Call the next handler
		next.ServeHTTP(rw, r)

		// Print response status code
		fmt.Printf("[DEBUG RESPONSE] Status: %d %s\n", rw.statusCode, http.StatusText(rw.statusCode))

		// Print response headers (captured from the original ResponseWriter)
		fmt.Printf("[DEBUG RESPONSE] Headers:\n")
		for name, values := range w.Header() {
			for _, value := range values {
				fmt.Printf("[DEBUG RESPONSE]   %s: %s\n", name, value)
			}
		}

		// Print response body
		responseBody := rw.body.Bytes()
		if len(responseBody) > 0 {
			fmt.Printf("[DEBUG RESPONSE] Body:\n%s\n", string(responseBody))
		} else {
			fmt.Printf("[DEBUG RESPONSE] Body: (empty)\n")
		}

		fmt.Println("[DEBUG RESPONSE] ---")
	})
}

type responseWrapper struct {
	http.ResponseWriter
	statusCode int
	body       *bytes.Buffer
}

func (rw *responseWrapper) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWrapper) Write(b []byte) (int, error) {
	// Capture the response body
	if rw.body != nil {
		rw.body.Write(b)
	}

	// Write to the original response writer
	return rw.ResponseWriter.Write(b)
}

func envIntOr(envVar string, implicitValue int) int {
	val, ok := envknob.LookupInt(envVar)
	if !ok {
		return implicitValue
	}
	return val
}

// parseCIMDAllowedHosts splits the -cimd-allowed-hosts value into lowercase
// hosts, each with an optional port.
func parseCIMDAllowedHosts(s string) ([]string, error) {
	var hosts []string
	for host := range strings.SplitSeq(s, ",") {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		// Catch entries that could never match, such as a URL or a wildcard.
		if u, err := url.Parse("https://" + host); err != nil || u.Host != host || strings.ContainsAny(host, "*;") {
			return nil, fmt.Errorf("%q is not a host name", host)
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}

// parseLoginServer validates the -login-server value and returns the
// normalized control server URL (lowercase scheme, no trailing slashes).
// An empty value returns "", which means the Tailscale default control
// server is used.
//
// Errors use fixed messages and never include any part of the input, since
// they are logged and the input may contain secrets.
func parseLoginServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, "@") {
		return "", errors.New("login server URL must not contain credentials")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("login server is not a valid URL")
	}
	if u.User != nil {
		return "", errors.New("login server URL must not contain credentials")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("login server must be an absolute http:// or https:// URL")
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return "", errors.New("login server URL has no host")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "?#") {
		return "", errors.New("login server URL must not contain a query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	return u.String(), nil
}

func readAuthKeyFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", fmt.Errorf("authkey file %q is empty", path)
	}
	return key, nil
}

// resolveAuthKeyFile is like readAuthKeyFile, but treats a missing file as
// ("", nil) instead of an error, since the node may already be registered.
func resolveAuthKeyFile(path string) (key string, err error) {
	key, err = readAuthKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return key, err
}
