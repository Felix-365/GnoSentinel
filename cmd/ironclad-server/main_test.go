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
	const source = "package safe\n\nfunc Hello() string { return \"ok\" }\n"
	const realm = "gno.land/r/test/ironclad"

	report := analyzer.AnalyzeSources(target, map[string]string{"safe.gno": source})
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
			payload = source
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
}
