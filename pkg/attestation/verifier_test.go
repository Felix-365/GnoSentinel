package attestation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
)

const (
	testChainID = "onyx-1"
	testPkgPath = "gno.land/r/demo/safe"
	testSource  = "package safe\n\nfunc Hello() string { return \"ok\" }\n"
)

func validV1Record(t *testing.T) (json.RawMessage, analyzer.Report) {
	t.Helper()
	report := analyzer.AnalyzeSources(testPkgPath, map[string]string{"safe.gno": testSource})
	digest := analyzer.AttestationDigest(
		testChainID,
		report.Target,
		report.SourceHash,
		report.ReportDigest,
		report.AnalyzerVersion,
		report.Counts,
	)
	record := map[string]any{
		"id":              1,
		"auditor":         "g1auditor",
		"targetPkgPath":   testPkgPath,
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
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return raw, report
}

func TestVerifyV1ValidAttestation(t *testing.T) {
	record, _ := validV1Record(t)
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      record,
		RecordAvailable: true,
		SourceFiles:     map[string]string{"safe.gno": testSource},
		SourceAvailable: true,
	})

	if result.Overall != OverallVerified || !result.VerifiedMatch {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
	if result.StructuralValidity.Status != StatusValid ||
		result.DigestIntegrity.Status != StatusValid ||
		result.RegistryIntegrity.Status != StatusValid ||
		result.SourceAvailability.Status != StatusValid ||
		result.Reproducibility.Status != StatusValid ||
		result.ReportMetadata.Status != StatusValid {
		t.Fatalf("unexpected checks: %+v", result)
	}
	if result.SummaryConsistency.Status != StatusNotChecked {
		t.Fatalf("summary status=%q, want not_checked", result.SummaryConsistency.Status)
	}
}

func TestVerifyV1MissingRequiredField(t *testing.T) {
	record, _ := validV1Record(t)
	var decoded map[string]any
	if err := json.Unmarshal(record, &decoded); err != nil {
		t.Fatal(err)
	}
	delete(decoded, "sourceHash")
	raw, _ := json.Marshal(decoded)

	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      raw,
		RecordAvailable: true,
	})
	if result.Overall != OverallInvalid || result.StructuralValidity.Status != StatusInvalid {
		t.Fatalf("overall=%q structural=%+v", result.Overall, result.StructuralValidity)
	}
}

func TestVerifyV1InvalidDigestFormat(t *testing.T) {
	record, _ := validV1Record(t)
	var decoded map[string]any
	if err := json.Unmarshal(record, &decoded); err != nil {
		t.Fatal(err)
	}

	decoded["digest"] = "not-a-digest"
	raw, _ := json.Marshal(decoded)

	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      raw,
		RecordAvailable: true,
	})
	if result.Overall != OverallInvalid || result.StructuralValidity.Status != StatusInvalid {
		t.Fatalf("overall=%q structural=%+v", result.Overall, result.StructuralValidity)
	}
}

func TestVerifyV1DigestMismatch(t *testing.T) {
	record, _ := validV1Record(t)
	var decoded map[string]any
	if err := json.Unmarshal(record, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded["digest"] = strings.Repeat("0", 64)
	raw, _ := json.Marshal(decoded)

	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      raw,
		RecordAvailable: true,
	})
	if result.Overall != OverallMismatch ||
		result.StructuralValidity.Status != StatusValid ||
		result.DigestIntegrity.Status != StatusMismatch {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
}

func TestVerifyV1ModifiedReportContentMismatch(t *testing.T) {
	record, _ := validV1Record(t)
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      record,
		RecordAvailable: true,
		SourceFiles:     map[string]string{"safe.gno": "package safe\n\nfunc Hello() string { return \"changed\" }\n"},
		SourceAvailable: true,
	})
	if result.Overall != OverallMismatch ||
		result.DigestIntegrity.Status != StatusValid ||
		result.Reproducibility.Status != StatusMismatch {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
}

func TestVerifyV1RegistryMismatch(t *testing.T) {
	record, _ := validV1Record(t)
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         "gno.land/r/demo/other",
		RecordJSON:      record,
		RecordAvailable: true,
	})
	if result.Overall != OverallMismatch || result.RegistryIntegrity.Status != StatusMismatch {
		t.Fatalf("overall=%q registry=%+v", result.Overall, result.RegistryIntegrity)
	}
}

func TestVerifyV1UnavailableSourceIsPartial(t *testing.T) {
	record, _ := validV1Record(t)
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      record,
		RecordAvailable: true,
		SourceAvailable: false,
		SourceError:     "source unavailable",
	})
	if result.Overall != OverallPartial ||
		result.DigestIntegrity.Status != StatusValid ||
		result.SourceAvailability.Status != StatusUnavailable ||
		result.Reproducibility.Status != StatusNotChecked {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
}

func TestVerifyV1UnsupportedAnalyzerVersion(t *testing.T) {
	record, _ := validV1Record(t)
	var decoded map[string]any
	if err := json.Unmarshal(record, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded["analyzerVersion"] = "ironclad-future"
	raw, _ := json.Marshal(decoded)

	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      raw,
		RecordAvailable: true,
		SourceFiles:     map[string]string{"safe.gno": testSource},
		SourceAvailable: true,
	})
	if result.Overall != OverallMismatch ||
		result.Reproducibility.Status != StatusNotChecked ||
		result.ReportMetadata.Status != StatusMismatch {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
}

func TestVerifyV1MalformedRegistryResponse(t *testing.T) {
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordJSON:      json.RawMessage(`{"sourceHash":`),
		RecordAvailable: true,
	})
	if result.Overall != OverallInvalid || result.StructuralValidity.Status != StatusInvalid {
		t.Fatalf("overall=%q structural=%+v", result.Overall, result.StructuralValidity)
	}
}

func TestVerifyV1UnavailableRegistryRecord(t *testing.T) {
	result := VerifyV1(VerifyInput{
		ChainID:         testChainID,
		PkgPath:         testPkgPath,
		RecordAvailable: false,
	})
	if result.Overall != OverallUnavailable ||
		result.StructuralValidity.Status != StatusUnavailable ||
		result.DigestIntegrity.Status != StatusNotChecked {
		t.Fatalf("overall=%q result=%+v", result.Overall, result)
	}
}
