package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func findingRuleSet(rep Report) map[string]bool {
	rules := make(map[string]bool)
	for _, finding := range rep.Findings {
		rules[finding.RuleID] = true
	}
	return rules
}

func TestNewStateMutationAndTransferRules(t *testing.T) {
	vulnerable := `package vuln

import (
	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/grc20/v0"
)

var store = avl.NewTree()

func UnsafeMutate(cur realm, value int) {
	store.Set("value", value)
}

func UnsafeTransfer(cur realm, teller grc20.Teller, to address) {
	teller.Transfer(to, 100)
}
`
	rep := AnalyzeSources("gno.land/r/test/vuln", map[string]string{"vuln.gno": vulnerable})
	rules := findingRuleSet(rep)
	if !rules["GNO-SEC08"] {
		t.Fatalf("GNO-SEC08 did not fire: %+v", rep.Findings)
	}
	if !rules["GNO-SEC09"] {
		t.Fatalf("GNO-SEC09 did not fire: %+v", rep.Findings)
	}

	secure := `package secure

import (
	"gno.land/p/nt/avl/v0"
	"gno.land/p/nt/grc20/v0"
)

var store = avl.NewTree()

func mustCurrent(cur realm) {
	if !cur.IsCurrent() {
		panic("origin not current")
	}
}

func SafeMutate(cur realm, value int) {
	mustCurrent(cur)
	store.Set("value", value)
}

func SafeTransfer(cur realm, teller grc20.Teller, to address) {
	if !cur.Previous().IsUserCall() {
		panic("not user call")
	}
	teller.Transfer(to, 100)
}
`
	secureRep := AnalyzeSources("gno.land/r/test/secure", map[string]string{"secure.gno": secure})
	secureRules := findingRuleSet(secureRep)
	if secureRules["GNO-SEC08"] || secureRules["GNO-SEC09"] {
		t.Fatalf("guarded code fired new rules: %+v", secureRep.Findings)
	}
}

func TestOriginGuardsMustPrecedeSensitiveOperations(t *testing.T) {
	vulnerable := `package vuln

func BadIdentity(cur realm) {
	if false {
		cur.IsCurrent()
	}
	_ = cur.Previous().Address()
}

func BadPayment(cur realm) {
	if false {
		_ = cur.Previous().IsUserCall()
	}
	_ = unsafe.OriginSend()
}
`
	rep := AnalyzeSources("gno.land/r/test/vuln", map[string]string{"vuln.gno": vulnerable})
	rules := findingRuleSet(rep)
	if !rules["GNO-SEC01"] || !rules["GNO-SEC02"] {
		t.Fatalf("unrelated IsCurrent/IsUserCall calls were accepted as guards: %+v", rep.Findings)
	}

	secure := `package secure

func GoodIdentity(cur realm) {
	if !cur.IsCurrent() {
		panic("origin not current")
	}
	_ = cur.Previous().Address()
}

func GoodPayment(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("not user call")
	}
	_ = unsafe.OriginSend()
}
`
	secureRep := AnalyzeSources("gno.land/r/test/secure", map[string]string{"secure.gno": secure})
	secureRules := findingRuleSet(secureRep)
	if secureRules["GNO-SEC01"] || secureRules["GNO-SEC02"] {
		t.Fatalf("valid guards were rejected: %+v", secureRep.Findings)
	}
}

func TestFindingMetadataAndLegacyReportDigest(t *testing.T) {
	meta := RuleCatalog["GNO-SEC08"]
	if meta.Confidence != "HIGH" || meta.Evidence != "STRUCTURAL" ||
		meta.VulnerableExample == "" || meta.SecureExample == "" || meta.Impact == "" {
		t.Fatalf("incomplete GNO-SEC08 metadata: %+v", meta)
	}

	finding := Finding{
		RuleID:      "GNO-SEC08",
		ThreatClass: "Class-2",
		Severity:    SeverityHigh,
		Title:       meta.Title,
		Message:     "test",
		File:        "test.gno",
		Line:        1,
		Column:      1,
		Remediation: meta.Remediation,
		Reference:   meta.Reference,
		Confidence:  meta.Confidence,
		Evidence:    meta.Evidence,
	}
	got := HashFindings([]Finding{finding})

	type legacyFinding struct {
		RuleID      string   `json:"ruleId"`
		ThreatClass string   `json:"threatClass"`
		Severity    Severity `json:"severity"`
		Title       string   `json:"title"`
		Message     string   `json:"message"`
		File        string   `json:"file"`
		Line        int      `json:"line"`
		Column      int      `json:"column"`
		Snippet     string   `json:"snippet,omitempty"`
		Remediation string   `json:"remediation"`
		Reference   string   `json:"reference"`
	}
	raw, _ := json.Marshal([]legacyFinding{{
		RuleID:      finding.RuleID,
		ThreatClass: finding.ThreatClass,
		Severity:    finding.Severity,
		Title:       finding.Title,
		Message:     finding.Message,
		File:        finding.File,
		Line:        finding.Line,
		Column:      finding.Column,
		Remediation: finding.Remediation,
		Reference:   finding.Reference,
	}})
	sum := sha256.Sum256(raw)
	want := hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("report digest changed with new metadata fields: got=%s want=%s", got, want)
	}
}

func TestAnalyzerDeterminism(t *testing.T) {
	source := `package deterministic

var store = map[string]int{}

func UnsafeMutate(cur realm, value int) {
	store["value"] = value
}`
	files := map[string]string{"deterministic.gno": source}
	first := AnalyzeSources("gno.land/r/test/deterministic", files)
	second := AnalyzeSources("gno.land/r/test/deterministic", files)
	if first.ReportDigest != second.ReportDigest ||
		first.SourceHash != second.SourceHash ||
		strings.Join(first.RulesTriggered, ",") != strings.Join(second.RulesTriggered, ",") {
		t.Fatalf("analysis is not deterministic: first=%+v second=%+v", first, second)
	}
}

func TestBatch3RequiredRegressionCases(t *testing.T) {
	t.Run("unguarded state mutation", func(t *testing.T) {
		source := `package test

var balances = map[string]int64{}

func SetBalance(address string, amount int64) {
	balances[address] = amount
}`
		rep := AnalyzeSources("gno.land/r/test/batch3", map[string]string{"test.gno": source})
		rules := findingRuleSet(rep)
		if !rules["GNO-SEC08"] {
			t.Fatalf("expected GNO-SEC08, got %+v", rep.Findings)
		}
		for _, finding := range rep.Findings {
			if finding.RuleID == "GNO-SEC08" && finding.Severity != SeverityHigh {
				t.Fatalf("GNO-SEC08 severity=%s, want HIGH", finding.Severity)
			}
		}
	})

	t.Run("unguarded payment operation", func(t *testing.T) {
		source := `package test

func Withdraw(amount int64) {
	bank.SendCoins(amount)
}`
		rep := AnalyzeSources("gno.land/r/test/batch3", map[string]string{"test.gno": source})
		rules := findingRuleSet(rep)
		if !rules["GNO-SEC09"] {
			t.Fatalf("expected GNO-SEC09, got %+v", rep.Findings)
		}
		for _, finding := range rep.Findings {
			if finding.RuleID == "GNO-SEC09" && finding.Severity != SeverityCritical {
				t.Fatalf("GNO-SEC09 severity=%s, want CRITICAL", finding.Severity)
			}
		}
	})

	t.Run("guarded state mutation", func(t *testing.T) {
		source := `package test

var balances = map[string]int64{}

func SetBalance(address string, amount int64) {
	if !cur.IsCurrent() {
		panic("unauthorized")
	}

	balances[address] = amount
}`
		rep := AnalyzeSources("gno.land/r/test/batch3", map[string]string{"test.gno": source})
		rules := findingRuleSet(rep)
		if rules["GNO-SEC08"] {
			t.Fatalf("guarded state mutation falsely fired GNO-SEC08: %+v", rep.Findings)
		}
	})
}

func TestBatch3DifferentSourcesProduceDifferentHashes(t *testing.T) {
	first := AnalyzeSources("gno.land/r/test/batch3", map[string]string{
		"contract.gno": `package test
var balances = map[string]int64{}
func SetBalance(address string, amount int64) { balances[address] = amount }`,
	})
	second := AnalyzeSources("gno.land/r/test/batch3", map[string]string{
		"contract.gno": `package test
var balances = map[string]int64{}
func SetBalance(address string, amount int64) {
	if !cur.IsCurrent() { panic("unauthorized") }
	balances[address] = amount
}`,
	})
	if first.SourceHash == second.SourceHash {
		t.Fatalf("different source inputs reused source hash %s", first.SourceHash)
	}
	if first.ReportDigest == second.ReportDigest {
		t.Fatalf("unguarded and guarded results reused report digest %s", first.ReportDigest)
	}
	third := AnalyzeSources("gno.land/r/test/batch3", map[string]string{
		"contract.gno": `package test
var balances = map[string]int64{}
func SetBalance(address string, amount int64) { balances[address] = amount }`,
	})
	if first.SourceHash != third.SourceHash || first.ReportDigest != third.ReportDigest {
		t.Fatalf("identical source inputs were not deterministic")
	}
}
