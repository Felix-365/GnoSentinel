// Command ironclad-server serves the live Ironclad Web Security Scanner API
// and static UI with strict RPC host allowlisting (SSRF-hardened).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
	"github.com/mevlanayalcin/ironclad/pkg/attestation"
	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8502", "HTTP listen address")
	defaultRPC := flag.String("rpc", "https://rpc.onyx.testnets.gno.land:443", "Default Gno RPC URL")
	attestRealm := flag.String("realm", "", "Deployed Ironclad attestation realm path")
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
		Handler:           withCORS(handler),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("ironclad-server listening on http://%s", *listen)
	log.Fatal(srv.ListenAndServe())
}

func newHandler(defaultRPC, attestRealm, webDir string, policy *rpcpolicy.Policy) http.Handler {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}

	mux := http.NewServeMux()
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
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request json"})
			return
		}
		if req.Filename == "" {
			req.Filename = "realm.gno"
		}
		if req.Target == "" {
			req.Target = "gno.land/r/sandbox/contract"
		}
		if strings.TrimSpace(req.Source) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "source is required"})
			return
		}
		if req.ChainID == "" {
			req.ChainID = "onyx-1"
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
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request json"})
			return
		}
		if req.RPC == "" {
			req.RPC = defaultRPC
		}
		if req.ChainID == "" {
			req.ChainID = "onyx-1"
		}
		files, err := analyzer.FetchRemotePackageWithPolicy(r.Context(), req.RPC, req.PkgPath, policy)
		if err != nil {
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
			if raw, err := analyzer.FetchRemoteAttestationWithPolicy(r.Context(), req.RPC, attestRealm, req.PkgPath, policy); err == nil && json.Valid([]byte(raw)) {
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
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request json"})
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
			req.ChainID = "onyx-1"
		}

		result, err := attestation.VerifyRemote(r.Context(), req.RPC, req.Realm, req.PkgPath, req.ChainID, policy)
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
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
