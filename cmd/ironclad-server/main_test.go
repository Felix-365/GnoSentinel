package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
	"github.com/mevlanayalcin/ironclad/pkg/attestation"
	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

func TestSourceScanHandlerUsesSubmittedSourceExactly(t *testing.T) {
	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		"",
		"",
		rpcpolicy.DefaultPolicy(),
	)

	unguarded := `package test

var balances = map[string]int64{}

func SetBalance(address string, amount int64) {
	balances[address] = amount
}`
	guarded := `package test

var balances = map[string]int64{}

func SetBalance(address string, amount int64) {
	if !cur.IsCurrent() {
		panic("unauthorized")
	}
	balances[address] = amount
}`

	scan := func(source string) map[string]any {
		body, _ := json.Marshal(map[string]any{
			"target":   "gno.land/r/test/batch3",
			"filename": "contract.gno",
			"source":   source,
			"chainId":  "onyx-1",
		})
		req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var response map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}

	first := scan(unguarded)
	second := scan(guarded)
	firstReport := first["report"].(map[string]any)
	secondReport := second["report"].(map[string]any)
	if firstReport["sourceHash"] == secondReport["sourceHash"] {
		t.Fatalf("different source inputs returned the same source hash")
	}
	if firstReport["reportDigest"] == secondReport["reportDigest"] {
		t.Fatalf("different source results returned the same report digest")
	}

	rawFindings, present := secondReport["findings"]
	if present && rawFindings != nil {
		for _, raw := range rawFindings.([]any) {
			finding := raw.(map[string]any)
			if finding["ruleId"] == "GNO-SEC08" {
				t.Fatalf("guarded source produced GNO-SEC08: %+v", finding)
			}
		}
	}

	third := scan(unguarded)
	thirdReport := third["report"].(map[string]any)
	if firstReport["sourceHash"] != thirdReport["sourceHash"] ||
		firstReport["reportDigest"] != thirdReport["reportDigest"] {
		t.Fatalf("identical source inputs were not deterministic")
	}
}

func TestSourceScanHandlerRejectsEmptySource(t *testing.T) {
	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		"",
		"",
		rpcpolicy.DefaultPolicy(),
	)
	body := []byte(`{"target":"gno.land/r/test/batch3","filename":"contract.gno","source":"   ","chainId":"onyx-1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRemoteScanHandlerAllowsApprovedLoopback(t *testing.T) {
	const target = "gno.land/r/demo/safe"
	const source = "package safe\n\nfunc Hello() string { return \"ok\" }\n"

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qPath := strings.Trim(r.URL.Query().Get("path"), `"`)
		rawHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		argBytes, _ := hex.DecodeString(rawHex)
		arg := string(argBytes)

		var payload string
		switch {
		case qPath == "vm/qfile" && arg == target:
			payload = "safe.gno\n"
		case qPath == "vm/qfile" && arg == target+"/safe.gno":
			payload = source
		default:
			http.Error(w, "unexpected query", http.StatusNotFound)
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Data": base64.StdEncoding.EncodeToString([]byte(payload)),
					},
				},
			},
		})
	}))
	defer rpc.Close()

	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		"",
		"",
		rpcpolicy.LocalDevelopmentPolicy(),
	)

	body := []byte(`{"rpc":"` + rpc.URL + `","pkgPath":"` + target + `","chainId":"onyx-1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/remote", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Report struct {
			Grade string `json:"grade"`
		} `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Report.Grade != "A+" {
		t.Fatalf("grade=%q, want A+", response.Report.Grade)
	}
}

func TestRemoteScanHandlerReturnsNotFoundForUnavailablePackage(t *testing.T) {
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Error": map[string]string{"@type": "/vm.InvalidPackageError"},
						"Data":  nil,
					},
				},
			},
		})
	}))
	defer rpc.Close()

	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		"",
		"",
		rpcpolicy.LocalDevelopmentPolicy(),
	)
	body, _ := json.Marshal(map[string]string{
		"rpc":     rpc.URL,
		"pkgPath": "gno.land/r/demo/missing",
		"chainId": "onyx-1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/scan/remote", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "remote package not found") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestRemoteScanHandlerRejectsLoopbackBeforeConnection(t *testing.T) {
	var requests int
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, "unexpected", http.StatusInternalServerError)
	}))
	defer rpc.Close()

	policy := rpcpolicy.NewPolicy(rpcpolicy.Config{
		AllowedHostSuffixes: []string{"gno.land"},
	})
	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		"",
		"",
		policy,
	)

	body := []byte(`{"rpc":"` + rpc.URL + `","pkgPath":"gno.land/r/demo/safe","chainId":"onyx-1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/remote", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if requests != 0 {
		t.Fatalf("unsafe RPC server received %d requests, want 0", requests)
	}
	if !strings.Contains(rec.Body.String(), "unsupported RPC destination") {
		t.Fatalf("unexpected response: %s", rec.Body.String())
	}
}

func TestVerificationHandlerUsesSharedVerifier(t *testing.T) {
	const target = "gno.land/r/demo/safe"
	sourceFromRPC := "package safe\n\nfunc Hello() string { return \"ok\" }\n"
	const realm = "gno.land/r/test/gnosentinel"

	report := analyzer.AnalyzeSources(target, map[string]string{"safe.gno": sourceFromRPC})
	digest := analyzer.AttestationDigest("onyx-1", target, report.SourceHash, report.ReportDigest, report.AnalyzerVersion, report.Counts)
	record, _ := json.Marshal(map[string]any{
		"id":              1,
		"auditor":         "g1auditor",
		"targetPkgPath":   target,
		"sourceHash":      report.SourceHash,
		"reportDigest":    report.ReportDigest,
		"digest":          digest,
		"analyzerVersion": report.AnalyzerVersion,
		"critical":        report.Counts.Critical,
		"high":            report.Counts.High,
		"medium":          report.Counts.Medium,
		"low":             report.Counts.Low,
		"info":            report.Counts.Info,
		"score":           report.Score,
		"grade":           report.Grade,
		"rulesTriggered":  strings.Join(report.RulesTriggered, ","),
		"summary":         "clean pass",
		"reportUrl":       "",
		"height":          1,
		"status":          "valid",
		"revokeReason":    "",
		"challengeCount":  0,
		"openChallenges":  0,
	})

	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		qPath := strings.Trim(r.URL.Query().Get("path"), `"`)
		rawHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		argBytes, _ := hex.DecodeString(rawHex)
		arg := string(argBytes)

		var payload string
		switch {
		case qPath == "vm/qfile" && arg == target:
			payload = "safe.gno\n"
		case qPath == "vm/qfile" && arg == target+"/safe.gno":
			payload = sourceFromRPC
		case qPath == "vm/qrender" && strings.HasSuffix(arg, ":json/pkg/"+target):
			payload = string(record)
		default:
			http.Error(w, "unexpected query", http.StatusNotFound)
			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Data": base64.StdEncoding.EncodeToString([]byte(payload)),
					},
				},
			},
		})
	}))
	defer rpc.Close()

	handler := newHandler(
		"https://rpc.onyx.testnets.gno.land:443",
		realm,
		"",
		rpcpolicy.LocalDevelopmentPolicy(),
	)
	body := []byte(`{"rpc":"` + rpc.URL + `","pkgPath":"` + target + `","chainId":"onyx-1"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/verify/attestation", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var result attestation.VerificationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Overall != attestation.OverallVerified || !result.VerifiedMatch {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}

	sourceFromRPC = "package safe\n\nfunc Hello() string { return \"changed\" }\n"
	req = httptest.NewRequest(http.MethodPost, "/api/verify/attestation", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mismatch status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Overall != attestation.OverallMismatch ||
		result.Reproducibility.Status != attestation.StatusMismatch ||
		result.Reproducibility.Message != "recomputed source/report/digest does not match the registry record" {
		t.Fatalf("mismatch response omitted verifier details: %+v", result)
	}
	if result.RecomputedSource == "" || result.RecomputedReport == "" || result.RecomputedDigest == "" {
		t.Fatalf("mismatch response omitted recomputed values: %+v", result)
	}
}

func TestDefaultListenAddressUsesRailwayPortOnAllInterfaces(t *testing.T) {
	t.Setenv("PORT", "41783")

	if got, want := defaultListenAddress(), "0.0.0.0:41783"; got != want {
		t.Fatalf("defaultListenAddress() = %q, want %q", got, want)
	}
}

func TestDefaultListenAddressPreservesLocalDevelopmentDefault(t *testing.T) {
	t.Setenv("PORT", "")

	if got, want := defaultListenAddress(), "127.0.0.1:8502"; got != want {
		t.Fatalf("defaultListenAddress() = %q, want %q", got, want)
	}
}

func TestHealthHandlerReturnsConfiguredNetworkAndRealm(t *testing.T) {
	const rpc = "https://rpc.onyx.testnets.gno.land:443"
	const realm = "gno.land/r/g1zt8w45ecxhlsdse7hd5gwr6xzcaxy9zsej6hl2/ironclad"
	handler := newHandler(rpc, realm, "", nil)
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		OK    bool   `json:"ok"`
		RPC   string `json:"rpc"`
		Realm string `json:"realm"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || response.RPC != rpc || response.Realm != realm {
		t.Fatalf("unexpected health response: %+v", response)
	}
}

func TestCORSAllowsLocalAndConfiguredFrontendOrigins(t *testing.T) {
	t.Setenv("GNOSENTINEL_ALLOWED_ORIGINS", "https://demo.example")
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, origin := range []string{
		"http://localhost:3000",
		"https://127.0.0.1:8502",
		"https://mevlanayalcin.github.io",
		"https://demo.example",
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("origin %q status=%d body=%s", origin, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("origin %q received allow-origin %q", origin, got)
		}
		if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Fatalf("origin %q unexpectedly received credential access", origin)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
			t.Fatalf("origin %q response missing Vary: Origin", origin)
		}
	}
}

func TestCORSAllowsExactRequestOriginWithoutAllowlist(t *testing.T) {
	t.Setenv("GNOSENTINEL_ALLOWED_ORIGINS", "")
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "http://service.example/api/scan/remote", nil)
	req.Header.Set("Origin", "https://service.example")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("same-origin status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://service.example" {
		t.Fatalf("same-origin allow-origin=%q", got)
	}
}

func TestCORSRejectsMismatchedRequestOrigin(t *testing.T) {
	t.Setenv("GNOSENTINEL_ALLOWED_ORIGINS", "")
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, origin := range []string{
		"https://service.example",
		"http://service.example:8443",
		"https://attacker.example",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://service.example/api/health", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("origin %q status=%d, want forbidden", origin, rec.Code)
		}
	}
}

func TestCORSRejectsUntrustedOriginAndMethod(t *testing.T) {
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "https://attacker.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted origin status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodOptions, "/api/scan/source", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Access-Control-Request-Method", http.MethodDelete)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed preflight method status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLimitConcurrentRejectsExcessRequests(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	handler := limitConcurrent(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}), 1)

	firstRecorder := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(firstRecorder, httptest.NewRequest(http.MethodGet, "/", nil))
		close(firstDone)
	}()
	<-started

	secondRecorder := httptest.NewRecorder()
	handler.ServeHTTP(secondRecorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if secondRecorder.Code != http.StatusServiceUnavailable || secondRecorder.Header().Get("Retry-After") != "1" {
		t.Fatalf("excess request status=%d headers=%v", secondRecorder.Code, secondRecorder.Header())
	}

	close(release)
	<-firstDone
	if firstRecorder.Code != http.StatusOK {
		t.Fatalf("first request status=%d", firstRecorder.Code)
	}
}

func TestSourceScanHandlerRejectsMalformedAndOversizedRequests(t *testing.T) {
	handler := newHandler("", "", "", rpcpolicy.DefaultPolicy())
	for _, body := range [][]byte{
		[]byte(`{"source":"package test","unexpected":true}`),
		[]byte(`{"source":"package test"}{"source":"package test"}`),
		[]byte(`{"source":"` + strings.Repeat("a", maxSourceRequestBytes) + `"}`),
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		want := http.StatusBadRequest
		if len(body) > maxSourceRequestBytes {
			want = http.StatusRequestEntityTooLarge
		}
		if rec.Code != want {
			t.Fatalf("body length=%d status=%d, want %d: %s", len(body), rec.Code, want, rec.Body.String())
		}
	}
}

func TestRemoteScanRejectsInvalidPackagePathBeforeNetwork(t *testing.T) {
	requests := 0
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer rpc.Close()
	handler := newHandler("", "", "", rpcpolicy.LocalDevelopmentPolicy())
	body := []byte(`{"rpc":"` + rpc.URL + `","pkgPath":"gno.land/r/../../private"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/remote", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if requests != 0 {
		t.Fatalf("invalid path caused %d RPC requests", requests)
	}
}

func TestWriteJSONCapsResponseSize(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusOK, strings.Repeat("x", maxJSONResponseBytes+1))
	if rec.Code != http.StatusInternalServerError ||
		!strings.Contains(rec.Body.String(), "response exceeds configured limit") {
		t.Fatalf("oversized response status=%d body prefix=%q", rec.Code, rec.Body.String()[:min(80, rec.Body.Len())])
	}
}

func TestSourceScanHandlerBoundsLongFindingSnippets(t *testing.T) {
	const maxSnippetBytes = 512
	source := "package test\nvar balances = map[string]int64{}\n" +
		strings.Repeat(`func SetBalance() { balances["a"] = 1 }; `, 10) +
		"/*" + strings.Repeat("x", 900_000) + "*/"
	body, err := json.Marshal(map[string]string{
		"target":   "gno.land/r/test/long-line",
		"filename": "contract.gno",
		"source":   source,
		"chainId":  "onyx-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	handler := newHandler("", "", "", rpcpolicy.DefaultPolicy())
	req := httptest.NewRequest(http.MethodPost, "/api/scan/source", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() >= 1<<20 {
		t.Fatalf("response size=%d, want less than 1 MiB", rec.Body.Len())
	}

	var response struct {
		Report analyzer.Report `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Report.SourceHash != analyzer.HashSources(map[string]string{"contract.gno": source}) {
		t.Fatal("response source hash does not match submitted source")
	}
	if len(response.Report.Findings) != 10 {
		t.Fatalf("findings=%d, want 10", len(response.Report.Findings))
	}
	for _, finding := range response.Report.Findings {
		if len(finding.Snippet) > maxSnippetBytes {
			t.Fatalf("snippet length=%d exceeds limit", len(finding.Snippet))
		}
	}
}

func TestRemoteScanRejectsPackageFileLimitWithoutPartialReport(t *testing.T) {
	const target = "gno.land/r/test/remote"
	var requests int
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		rawHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		argBytes, err := hex.DecodeString(rawHex)
		if err != nil {
			http.Error(w, "invalid query data", http.StatusBadRequest)
			return
		}
		if string(argBytes) != target {
			http.Error(w, "source retrieval should not start", http.StatusInternalServerError)
			return
		}
		listing := strings.Repeat("file.gno\n", analyzer.MaxRemotePackageFiles+1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Data": base64.StdEncoding.EncodeToString([]byte(listing)),
					},
				},
			},
		})
	}))
	defer rpc.Close()

	handler := newHandler("", "", "", rpcpolicy.LocalDevelopmentPolicy())
	body := []byte(`{"rpc":"` + rpc.URL + `","pkgPath":"` + target + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/scan/remote", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["error"] != "remote package exceeds maximum file count" {
		t.Fatalf("error=%v", response["error"])
	}
	if _, ok := response["report"]; ok {
		t.Fatalf("over-limit response included a partial report: %s", rec.Body.String())
	}
	if requests != 1 {
		t.Fatalf("RPC requests=%d, want only the package listing request", requests)
	}
}
