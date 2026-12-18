// Command gnosentinel-server serves the live GnoSentinel Web Security Scanner API
// and static UI with strict RPC host allowlisting (SSRF-hardened).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
	"github.com/mevlanayalcin/ironclad/pkg/attestation"
	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

const (
	maxSourceRequestBytes = 1 << 20
	maxRPCRequestBytes    = 1 << 16
	maxJSONResponseBytes  = 8 << 20
	maxConcurrentRequests = 32
)

func main() {
	listen := flag.String("listen", defaultListenAddress(), "HTTP listen address")
	defaultRPC := flag.String("rpc", "https://rpc.gno.land:443", "Default Gno RPC URL")
	attestRealm := flag.String("realm", "gno.land/r/g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s/ironclad", "GnoSentinel V1 attestation realm path")
	webDir := flag.String("web", "web", "Static web directory")
	allowLoopback := flag.Bool("allow-loopback-rpc", false, "Allow explicitly approved HTTP/HTTPS loopback RPC destinations for local development")
	flag.Parse()

	policy := rpcpolicy.NewPolicy(rpcpolicy.Config{
		AllowLoopback:       *allowLoopback,
		AllowHTTP:           *allowLoopback,
		AllowedHostSuffixes: []string{"gno.land"},
	})

	handler := newHandler(*defaultRPC, *attestRealm, *webDir, policy)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           withCORS(limitConcurrent(handler, maxConcurrentRequests)),
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("gnosentinel-server listening on http://%s", *listen)
	log.Fatal(srv.ListenAndServe())
}

func defaultListenAddress() string {
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		return net.JoinHostPort("0.0.0.0", port)
	}
	return "127.0.0.1:8502"
}

func newHandler(defaultRPC, attestRealm, webDir string, policy *rpcpolicy.Policy) http.Handler {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}

	mux := http.NewServeMux()
	mux.Handle("POST /api/deployment/simulate", newDeploymentSimulationHandler(defaultRPC))
	mux.Handle("GET /api/deployment/package", newDeploymentPackageHandler())
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"version": analyzer.AnalyzerVersion,
			"rpc":     defaultRPC,
			"realm":   attestRealm,
		})
	})

	mux.HandleFunc("GET /api/rules", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, analyzer.SortedRuleMetas())
	})

	mux.HandleFunc("POST /api/scan/source", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Target   string `json:"target"`
			Filename string `json:"filename"`
			Source   string `json:"source"`
			ChainID  string `json:"chainId"`
		}
		if status := decodeJSONBody(w, r, maxSourceRequestBytes, &req); status != 0 {
			writeJSON(w, status, map[string]any{"error": requestDecodeError(status)})
			return
		}
		if req.Filename == "" {
			req.Filename = "realm.gno"
		}
		if req.Target == "" {
			req.Target = "gno.land/r/sandbox/contract"
		}
		req.Target = strings.TrimSpace(req.Target)
		if !validText(req.Target, 512) || !validFilename(req.Filename) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid target or filename"})
			return
		}
		if strings.TrimSpace(req.Source) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "source is required"})
			return
		}
		if req.ChainID == "" {
			req.ChainID = "gnoland-1"
		}
		req.ChainID = strings.TrimSpace(req.ChainID)
		if !validChainID(req.ChainID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid chainId"})
			return
		}
		rep := analyzer.AnalyzeSources(req.Target, map[string]string{req.Filename: req.Source})
		digest := analyzer.AttestationDigest(req.ChainID, rep.Target, rep.SourceHash, rep.ReportDigest, rep.AnalyzerVersion, rep.Counts)
		writeJSON(w, http.StatusOK, map[string]any{
			"report":            rep,
			"attestationDigest": digest,
		})
	})

	mux.HandleFunc("POST /api/scan/remote", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RPC     string `json:"rpc"`
			PkgPath string `json:"pkgPath"`
			ChainID string `json:"chainId"`
		}
		if status := decodeJSONBody(w, r, maxRPCRequestBytes, &req); status != 0 {
			writeJSON(w, status, map[string]any{"error": requestDecodeError(status)})
			return
		}
		if req.RPC == "" {
			req.RPC = defaultRPC
		}
		if req.ChainID == "" {
			req.ChainID = "gnoland-1"
		}
		req.RPC = strings.TrimSpace(req.RPC)
		req.PkgPath = strings.TrimSpace(req.PkgPath)
		req.ChainID = strings.TrimSpace(req.ChainID)
		if !validText(req.RPC, 2048) || !validPackagePath(req.PkgPath) || !validChainID(req.ChainID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid rpc, pkgPath, or chainId"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		files, err := analyzer.FetchRemotePackageWithPolicy(ctx, req.RPC, req.PkgPath, policy)
		if err != nil {
			if errors.Is(err, analyzer.ErrRemotePackageNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": analyzer.ErrRemotePackageNotFound.Error()})
				return
			}
			if errors.Is(err, analyzer.ErrRPCQueryFailed) {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
				return
			}
			if errors.Is(err, analyzer.ErrRemotePackageFileLimit) {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": "remote package exceeds maximum file count"})
				return
			}
			if errors.Is(err, analyzer.ErrRemotePackageSourceLimit) {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": "remote package exceeds aggregate source size limit"})
				return
			}
			status := http.StatusBadGateway
			if errors.Is(err, rpcpolicy.ErrInvalidRPCURL) ||
				errors.Is(err, rpcpolicy.ErrUnsupportedRPCDestination) ||
				errors.Is(err, rpcpolicy.ErrRPCDestinationNotPermitted) {
				status = http.StatusForbidden
			} else if errors.Is(err, rpcpolicy.ErrRPCRequestTimeout) {
				status = http.StatusGatewayTimeout
			}
			writeJSON(w, status, map[string]any{"error": rpcpolicy.ErrorCategory(err)})
			return
		}
		rep := analyzer.AnalyzeSources(req.PkgPath, files)
		digest := analyzer.AttestationDigest(req.ChainID, rep.Target, rep.SourceHash, rep.ReportDigest, rep.AnalyzerVersion, rep.Counts)
		var attRaw json.RawMessage
		if attestRealm != "" {
			if raw, err := analyzer.FetchRemoteAttestationWithPolicy(ctx, req.RPC, attestRealm, req.PkgPath, policy); err == nil && json.Valid([]byte(raw)) {
				attRaw = json.RawMessage(raw)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"report":             rep,
			"attestationDigest":  digest,
			"onChainAttestation": attRaw,
		})
	})

	mux.HandleFunc("POST /api/verify/attestation", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RPC     string `json:"rpc"`
			Realm   string `json:"realm"`
			PkgPath string `json:"pkgPath"`
			ChainID string `json:"chainId"`
		}
		if status := decodeJSONBody(w, r, maxRPCRequestBytes, &req); status != 0 {
			writeJSON(w, status, map[string]any{"error": requestDecodeError(status)})
			return
		}
		if req.RPC == "" {
			req.RPC = defaultRPC
		}
		if req.Realm == "" {
			req.Realm = attestRealm
		}
		if req.PkgPath == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "pkgPath is required"})
			return
		}
		if req.Realm == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "realm is required"})
			return
		}
		if req.ChainID == "" {
			req.ChainID = "gnoland-1"
		}
		req.RPC = strings.TrimSpace(req.RPC)
		req.Realm = strings.TrimSpace(req.Realm)
		req.PkgPath = strings.TrimSpace(req.PkgPath)
		req.ChainID = strings.TrimSpace(req.ChainID)
		if !validText(req.RPC, 2048) || !validPackagePath(req.PkgPath) ||
			!validPackagePath(req.Realm) || !validChainID(req.ChainID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid rpc, realm, pkgPath, or chainId"})
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		result, err := attestation.VerifyRemote(ctx, req.RPC, req.Realm, req.PkgPath, req.ChainID, policy)
		if err != nil {
			status := rpcPolicyStatus(err)
			writeJSON(w, status, map[string]any{"error": rpcpolicy.ErrorCategory(err)})
			return
		}
		writeJSON(w, http.StatusOK, result)
	})

	if _, err := os.Stat(webDir); err == nil {
		mux.Handle("/", http.FileServer(http.Dir(webDir)))
	}

	return mux
}

func rpcPolicyStatus(err error) int {
	if errors.Is(err, rpcpolicy.ErrInvalidRPCURL) ||
		errors.Is(err, rpcpolicy.ErrUnsupportedRPCDestination) ||
		errors.Is(err, rpcpolicy.ErrRPCDestinationNotPermitted) {
		return http.StatusForbidden
	}
	if errors.Is(err, rpcpolicy.ErrRPCRequestTimeout) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, `{"error":"response encoding failed"}`)
		return
	}
	if len(body) > maxJSONResponseBytes {
		writeJSONError(w, http.StatusInternalServerError, `{"error":"response exceeds configured limit"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(body, '\n'))
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if !isAllowedOrigin(r, origin) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "origin is not allowed"})
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			if requested := strings.ToUpper(r.Header.Get("Access-Control-Request-Method")); requested != "" &&
				requested != http.MethodGet && requested != http.MethodPost {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "request method is not allowed"})
				return
			}
			if !allowedCORSHeaders(r.Header.Get("Access-Control-Request-Headers")) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "request headers are not allowed"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func limitConcurrent(next http.Handler, limit int) http.Handler {
	semaphore := make(chan struct{}, limit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case semaphore <- struct{}{}:
			defer func() { <-semaphore }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "server is busy; retry shortly"})
		}
	})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, destination any) int {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	return 0
}

func requestDecodeError(status int) string {
	if status == http.StatusRequestEntityTooLarge {
		return "request body exceeds configured limit"
	}
	return "invalid request json"
}

func validText(value string, maxLength int) bool {
	if value == "" || len(value) > maxLength || strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}

func validFilename(value string) bool {
	return validText(value, 128) && strings.HasSuffix(value, ".gno") &&
		!strings.ContainsAny(value, `/\`)
}

func validPackagePath(value string) bool {
	if !validText(value, 512) || strings.ContainsAny(value, `\?#`) ||
		(!strings.HasPrefix(value, "gno.land/r/") && !strings.HasPrefix(value, "gno.land/p/")) {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '/' || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validChainID(value string) bool {
	if !validText(value, 64) {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.') {
			return false
		}
	}
	return true
}

func isAllowedOrigin(r *http.Request, origin string) bool {
	if origin == "https://mevlanayalcin.github.io" {
		return true
	}
	for _, configured := range strings.Split(os.Getenv("GNOSENTINEL_ALLOWED_ORIGINS"), ",") {
		configured = strings.TrimSpace(configured)
		if configured != "" && validConfiguredOrigin(configured) && origin == configured {
			return true
		}
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return isSameRequestOrigin(r, parsed)
	}
	port := parsed.Port()
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value <= 0 || value > 65535 {
			return false
		}
	}
	return true
}

func isSameRequestOrigin(r *http.Request, origin *url.URL) bool {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else {
		forwardedProto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
		switch forwardedProto {
		case "http", "https":
			scheme = forwardedProto
		default:
			if strings.EqualFold(r.URL.Scheme, "https") {
				scheme = "https"
			}
		}
	}

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	requestURL, err := url.Parse("//" + host)
	if err != nil || requestURL.Hostname() == "" || requestURL.User != nil || requestURL.Path != "" {
		return false
	}
	return normalizedOrigin(origin) == normalizedOrigin(&url.URL{Scheme: scheme, Host: requestURL.Host})
}

func normalizedOrigin(origin *url.URL) string {
	scheme := strings.ToLower(origin.Scheme)
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	port := origin.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host
}

func validConfiguredOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || parsed.Hostname() == "" ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && parsed.Scheme != "http") {
		return false
	}
	if parsed.Scheme == "http" {
		host := strings.ToLower(parsed.Hostname())
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return true
}

func allowedCORSHeaders(requested string) bool {
	for _, header := range strings.Split(requested, ",") {
		header = strings.TrimSpace(strings.ToLower(header))
		if header != "" && header != "content-type" && header != "accept" {
			return false
		}
	}
	return true
}

func writeJSONError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body+"\n")
}
