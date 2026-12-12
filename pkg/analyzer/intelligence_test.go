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
}
`
	files := map[string]string{"deterministic.gno": source}
	first := AnalyzeSources("gno.land/r/test/deterministic", files)
	second := AnalyzeSources("gno.land/r/test/deterministic", files)
	if first.ReportDigest != second.ReportDigest ||
		first.SourceHash != second.SourceHash ||
		strings.Join(first.RulesTriggered, ",") != strings.Join(second.RulesTriggered, ",") {
		t.Fatalf("analysis is not deterministic: first=%+v second=%+v", first, second)
	}
}
