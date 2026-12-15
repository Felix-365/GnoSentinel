//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
	"github.com/mevlanayalcin/ironclad/pkg/attestation"
)

func analyzeJS(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return `{"error":"expected (target, chainId, filesJSON)"}`
	}
	target := args[0].String()
	chainID := args[1].String()
	filesJSON := args[2].String()
	var files map[string]string
	if err := json.Unmarshal([]byte(filesJSON), &files); err != nil {
		return `{"error":"invalid files json"}`
	}
	rep := analyzer.AnalyzeSources(target, files)
	digest := analyzer.AttestationDigest(chainID, rep.Target, rep.SourceHash, rep.ReportDigest, rep.AnalyzerVersion, rep.Counts)
	out, _ := json.Marshal(map[string]any{
		"report":            rep,
		"attestationDigest": digest,
	})
	return string(out)
}

func verifyJS(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return `{"error":"expected verification JSON"}`
	}
	var input struct {
		ChainID         string            `json:"chainId"`
		PkgPath         string            `json:"pkgPath"`
		RecordJSON      json.RawMessage   `json:"record"`
		RecordAvailable bool              `json:"recordAvailable"`
		SourceFiles     map[string]string `json:"sourceFiles"`
		SourceAvailable bool              `json:"sourceAvailable"`
		SourceError     string            `json:"sourceError"`
	}
	if err := json.Unmarshal([]byte(args[0].String()), &input); err != nil {
		return `{"error":"invalid verification json"}`
	}
	result := attestation.VerifyV1(attestation.VerifyInput{
		ChainID:         input.ChainID,
		PkgPath:         input.PkgPath,
		RecordJSON:      input.RecordJSON,
		RecordAvailable: input.RecordAvailable,
		SourceFiles:     input.SourceFiles,
		SourceAvailable: input.SourceAvailable,
		SourceError:     input.SourceError,
	})
	out, _ := json.Marshal(result)
	return string(out)
}

func main() {
	analyze := js.FuncOf(analyzeJS)
	verify := js.FuncOf(verifyJS)
	js.Global().Set("gnosentinelAnalyzeWASM", analyze)
	js.Global().Set("gnosentinelVerifyWASM", verify)
	js.Global().Set("ironcladAnalyzeWASM", analyze)
	js.Global().Set("ironcladVerifyWASM", verify)
	select {}
}
