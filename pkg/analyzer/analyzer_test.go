package analyzer

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFindingSnippetsAreBoundedForLongLines(t *testing.T) {
	source := "package test\nvar balances = map[string]int64{}\n" +
		strings.Repeat(`func SetBalance() { balances["a"] = 1 }; `, 10) +
		"/*" + strings.Repeat("x", 900_000) + "*/"
	files := map[string]string{"contract.gno": source}

	report := AnalyzeSources("gno.land/r/test/long-line", files)
	if len(report.Findings) != 10 {
		t.Fatalf("findings=%d, want 10: %+v", len(report.Findings), report.Findings)
	}
	for _, finding := range report.Findings {
		if finding.RuleID != "GNO-SEC08" {
			t.Fatalf("unexpected finding %q", finding.RuleID)
		}
		if len(finding.Snippet) > maxFindingSnippetBytes || !utf8.ValidString(finding.Snippet) {
			t.Fatalf("snippet length=%d validUTF8=%t", len(finding.Snippet), utf8.ValidString(finding.Snippet))
		}
		if !strings.HasSuffix(finding.Snippet, "...") {
			t.Fatalf("long snippet was not visibly truncated: %q", finding.Snippet)
		}
	}
	unicodeSnippet := limitFindingSnippet(strings.Repeat("界", maxFindingSnippetBytes))
	if len(unicodeSnippet) > maxFindingSnippetBytes || !utf8.ValidString(unicodeSnippet) {
		t.Fatalf("unicode snippet length=%d validUTF8=%t", len(unicodeSnippet), utf8.ValidString(unicodeSnippet))
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) >= 1<<20 {
		t.Fatalf("report size=%d, want less than 1 MiB", len(encoded))
	}

	repeated := AnalyzeSources("gno.land/r/test/long-line", files)
	if report.SourceHash != repeated.SourceHash || report.ReportDigest != repeated.ReportDigest {
		t.Fatalf("analysis was not deterministic: first=%+v repeated=%+v", report, repeated)
	}
}

func TestCrossLanguageAttestationDigestMatchesGno(t *testing.T) {
	got := AttestationDigest(
		"onyx-1",
		"gno.land/r/demo/vault",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"ironclad-1.0.0",
		Counts{Medium: 1, Low: 2},
	)
	const wantFromGno = "e082817fb6ae2a2875880ef8b105657b6ca6d910763971e00db093e4940ce563"
	if got != wantFromGno {
		t.Fatalf("digest mismatch: Go=%s Gno=%s", got, wantFromGno)
	}
}

func TestAllVulnerableRulesDetected(t *testing.T) {
	vulnSrc := `package vuln

import (
	"chain/banker"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/grc20/v0"
)

type BadHooks interface {
	OnAction(cur realm, amt int64)
	isCanonical()
}

var (
	ExportedTree = avl.NewTree()
	savedRealm   realm
	savedBanker  = banker.NewBanker(banker.BankerTypeRealmSend, nil)
	counter      int
)

func IssueTokens(cur realm, caller address, teller grc20.Teller, cb func(realm)) *avl.Tree {
	_ = unsafe.PreviousRealm()
	if !cur.Previous().IsUser() {
		panic("not user")
	}
	_ = unsafe.OriginSend()
	teller.Transfer(caller, 10)
	cb(cur)
	_ = banker.NewReadonlyBanker().GetCoins(caller).AmountOf("ugnot")
	ExportedTree.Iterate("", "", func(k string, v any) bool {
		return false
	})
	return ExportedTree
}

func Render(path string) string {
	counter++
	ExportedTree.Set("last", path)
	return "# Vault: " + path
}
`
	rep := AnalyzeSources("gno.land/r/test/vuln", map[string]string{"vuln.gno": vulnSrc})
	triggered := make(map[string]bool)
	for _, f := range rep.Findings {
		triggered[f.RuleID] = true
	}
	expectedRules := []string{
		"GNO-TC1A", "GNO-TC1B", "GNO-TC2", "GNO-TC3", "GNO-TC4",
		"GNO-SEC01", "GNO-SEC02", "GNO-SEC03", "GNO-SEC04", "GNO-SEC05",
		"GNO-SEC06", "GNO-SEC07", "GNO-SEC09",
		"AVL001", "GLOBAL001", "RENDER001",
	}
	for _, r := range expectedRules {
		if !triggered[r] {
			t.Errorf("expected rule %s to fire on vulnerable fixture; triggered=%v", r, rep.RulesTriggered)
		}
	}
	if rep.Grade != "F" {
		t.Fatalf("expected F grade on vulnerable fixture, got %s (score=%d)", rep.Grade, rep.Score)
	}

	sarifBytes, err := ToSARIF(rep)
	if err != nil ||
		!strings.Contains(string(sarifBytes), `"name": "GnoSentinel"`) ||
		!strings.Contains(string(sarifBytes), "https://github.com/gnolang/gno/pull/5068") ||
		!strings.Contains(string(sarifBytes), `"confidence": "HIGH"`) ||
		!strings.Contains(string(sarifBytes), `"evidence": "STRUCTURAL"`) {
		t.Fatalf("SARIF export invalid: %v", err)
	}
}

func TestCalibratedPatternsNoFalsePositives(t *testing.T) {
	// Tests A2 (_ realm, AssertOriginCall, forward-only), A4 (New*, *rotree.ReadOnlyTree), A5 (func(*MyState)), A6 (parse error)
	cleanSrc := `package clean

import (
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/rotree/v0"
	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
)

type MyState struct{ n int }
var store = avl.NewTree()
var st = &MyState{}

func NewHelper() *MyState { return &MyState{} }
func ReadTree() *rotree.ReadOnlyTree { return rotree.Wrap(store, nil) }
func ApplyHook(fn func(*MyState)) { fn(st) }
func ForwardOnly(_ realm) { _ = 1 }

func Deposit(cur realm) {
	runtime.AssertOriginCall()
	_ = cur.Previous().Address()
	amt := unsafe.OriginSend().AmountOf("ugnot")
	_ = banker.NewReadonlyBanker().GetCoin(cur.Address(), "ugnot")
	store.Set("x", amt)
}

func Render(path string) string {
	return "# Clean: " + sanitize.InlineText(path)
}
`
	rep := AnalyzeSources("gno.land/r/test/clean", map[string]string{"clean.gno": cleanSrc})
	if len(rep.Findings) != 0 || rep.Score != 100 || rep.Grade != "A+" {
		t.Fatalf("expected A+ (100) with 0 findings, got %s (%d): %+v", rep.Grade, rep.Score, rep.Findings)
	}

	// A6: Unparsable file MUST NOT grade A+
	badRep := AnalyzeSources("gno.land/r/test/broken", map[string]string{"broken.gno": "package broken\nfunc (((("})
	if badRep.Grade == "A+" || badRep.Counts.High == 0 {
		t.Fatalf("unparsable file should emit PARSE-ERR HIGH finding, got %+v", badRep)
	}
}
