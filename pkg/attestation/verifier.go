package attestation

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
)

const (
	FormatVersion = "ironclad-v1"

	StatusValid       = "valid"
	StatusInvalid     = "invalid"
	StatusMismatch    = "mismatch"
	StatusUnavailable = "unavailable"
	StatusNotChecked  = "not_checked"

	OverallVerified    = "verified"
	OverallPartial     = "partial"
	OverallMismatch    = "mismatch"
	OverallInvalid     = "invalid"
	OverallUnavailable = "unavailable"
)

type Check struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

type VerificationResult struct {
	Overall            string          `json:"overall"`
	VerifiedMatch      bool            `json:"verifiedMatch"`
	FormatVersion      string          `json:"formatVersion"`
	PkgPath            string          `json:"pkgPath"`
	ChainID            string          `json:"chainId"`
	RecomputedSource   string          `json:"recomputedSource,omitempty"`
	RecomputedReport   string          `json:"recomputedReport,omitempty"`
	RecomputedDigest   string          `json:"recomputedDigest,omitempty"`
	Grade              string          `json:"grade,omitempty"`
	Score              int             `json:"score,omitempty"`
	StructuralValidity Check           `json:"structuralValidity"`
	DigestIntegrity    Check           `json:"digestIntegrity"`
	RegistryIntegrity  Check           `json:"registryIntegrity"`
	SourceAvailability Check           `json:"sourceAvailability"`
	Reproducibility    Check           `json:"reproducibility"`
	ReportMetadata     Check           `json:"reportMetadata"`
	SummaryConsistency Check           `json:"summaryConsistency"`
	OnChain            json.RawMessage `json:"onChain,omitempty"`
}

type VerifyInput struct {
	ChainID         string
	PkgPath         string
	RecordJSON      json.RawMessage
	RecordAvailable bool
	SourceFiles     map[string]string
	SourceAvailable bool
	SourceError     string
}

type v1Record struct {
	ID              *uint64 `json:"id"`
	Auditor         *string `json:"auditor"`
	TargetPkgPath   *string `json:"targetPkgPath"`
	SourceHash      *string `json:"sourceHash"`
	ReportDigest    *string `json:"reportDigest"`
	Digest          *string `json:"digest"`
	AnalyzerVersion *string `json:"analyzerVersion"`
	Critical        *int    `json:"critical"`
	High            *int    `json:"high"`
	Medium          *int    `json:"medium"`
	Low             *int    `json:"low"`
	Info            *int    `json:"info"`
	Score           *int    `json:"score"`
	Grade           *string `json:"grade"`
	RulesTriggered  *string `json:"rulesTriggered"`
	Summary         *string `json:"summary"`
	ReportURL       *string `json:"reportUrl"`
	Height          *int64  `json:"height"`
	Status          *string `json:"status"`
	RevokeReason    *string `json:"revokeReason"`
	ChallengeCount  *int    `json:"challengeCount"`
	OpenChallenges  *int    `json:"openChallenges"`
}

func VerifyV1(input VerifyInput) VerificationResult {
	result := VerificationResult{
		Overall:            OverallUnavailable,
		FormatVersion:      FormatVersion,
		PkgPath:            input.PkgPath,
		ChainID:            input.ChainID,
		StructuralValidity: Check{Status: StatusUnavailable, Message: "registry record is unavailable"},
		DigestIntegrity:    Check{Status: StatusNotChecked, Message: "digest integrity was not checked"},
		RegistryIntegrity:  Check{Status: StatusNotChecked, Message: "registry integrity was not checked"},
		SourceAvailability: Check{Status: StatusUnavailable, Message: "source is unavailable"},
		Reproducibility:    Check{Status: StatusNotChecked, Message: "reproducibility was not checked"},
		ReportMetadata:     Check{Status: StatusNotChecked, Message: "report metadata was not checked"},
		SummaryConsistency: Check{Status: StatusNotChecked, Message: "V1 summary text is not deterministically verifiable"},
		OnChain:            input.RecordJSON,
	}

	if !input.RecordAvailable {
		return result
	}

	var record v1Record
	if err := json.Unmarshal(input.RecordJSON, &record); err != nil {
		result.Overall = OverallInvalid
		result.StructuralValidity = Check{Status: StatusInvalid, Message: "registry record is malformed JSON: " + err.Error()}
		return result
	}
	if err := validateRecord(record); err != nil {
		result.Overall = OverallInvalid
		result.StructuralValidity = Check{Status: StatusInvalid, Message: err.Error()}
		return result
	}

	result.StructuralValidity = Check{Status: StatusValid, Message: "V1 record structure and required fields are valid"}
	result.DigestIntegrity = verifyDigest(record, input.ChainID)
	result.RegistryIntegrity = verifyRegistry(record, input.PkgPath)

	if input.SourceAvailable {
		if len(input.SourceFiles) == 0 {
			result.SourceAvailability = Check{Status: StatusUnavailable, Message: "source was reported available but contained no files"}
		} else {
			result.SourceAvailability = Check{Status: StatusValid, Message: "source files were available for reproduction"}
		}
	} else {
		message := "source is unavailable"
		if strings.TrimSpace(input.SourceError) != "" {
			message += ": " + input.SourceError
		}
		result.SourceAvailability = Check{Status: StatusUnavailable, Message: message}
	}

	if result.SourceAvailability.Status == StatusValid {
		verifyReproduction(&result, record, input.PkgPath, input.SourceFiles)
	} else {
		result.Reproducibility = Check{Status: StatusNotChecked, Message: "reproducibility was not checked because source is unavailable"}
		result.ReportMetadata = Check{Status: StatusNotChecked, Message: "report metadata was not checked because source is unavailable"}
	}

	result.Overall = overallStatus(result)
	result.VerifiedMatch = result.Overall == OverallVerified
	return result
}

func validateRecord(record v1Record) error {
	missing := []string{}
	if record.ID == nil {
		missing = append(missing, "id")
	}
	if record.Auditor == nil {
		missing = append(missing, "auditor")
	}
	if record.TargetPkgPath == nil {
		missing = append(missing, "targetPkgPath")
	}
	if record.SourceHash == nil {
		missing = append(missing, "sourceHash")
	}
	if record.ReportDigest == nil {
		missing = append(missing, "reportDigest")
	}
	if record.Digest == nil {
		missing = append(missing, "digest")
	}
	if record.AnalyzerVersion == nil {
		missing = append(missing, "analyzerVersion")
	}
	if record.Critical == nil {
		missing = append(missing, "critical")
	}
	if record.High == nil {
		missing = append(missing, "high")
	}
	if record.Medium == nil {
		missing = append(missing, "medium")
	}
	if record.Low == nil {
		missing = append(missing, "low")
	}
	if record.Info == nil {
		missing = append(missing, "info")
	}
	if record.Score == nil {
		missing = append(missing, "score")
	}
	if record.Grade == nil {
		missing = append(missing, "grade")
	}
	if record.RulesTriggered == nil {
		missing = append(missing, "rulesTriggered")
	}
	if record.Summary == nil {
		missing = append(missing, "summary")
	}
	if record.ReportURL == nil {
		missing = append(missing, "reportUrl")
	}
	if record.Height == nil {
		missing = append(missing, "height")
	}
	if record.Status == nil {
		missing = append(missing, "status")
	}
	if record.RevokeReason == nil {
		missing = append(missing, "revokeReason")
	}
	if record.ChallengeCount == nil {
		missing = append(missing, "challengeCount")
	}
	if record.OpenChallenges == nil {
		missing = append(missing, "openChallenges")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required V1 field(s): %s", strings.Join(missing, ", "))
	}
	if *record.ID == 0 {
		return fmt.Errorf("invalid V1 field id: must be greater than zero")
	}
	if strings.TrimSpace(*record.Auditor) == "" {
		return fmt.Errorf("invalid V1 field auditor: must not be empty")
	}
	if !validPkgPath(*record.TargetPkgPath) {
		return fmt.Errorf("invalid V1 field targetPkgPath")
	}
	if !validHexDigest(*record.SourceHash) {
		return fmt.Errorf("invalid V1 field sourceHash: expected 64-character lowercase SHA-256 hex")
	}
	if !validHexDigest(*record.ReportDigest) {
		return fmt.Errorf("invalid V1 field reportDigest: expected 64-character lowercase SHA-256 hex")
	}
	if !validHexDigest(*record.Digest) {
		return fmt.Errorf("invalid V1 field digest: expected 64-character lowercase SHA-256 hex")
	}
	if !validAnalyzerVersion(*record.AnalyzerVersion) {
		return fmt.Errorf("invalid V1 field analyzerVersion")
	}
	if *record.Critical < 0 || *record.High < 0 || *record.Medium < 0 || *record.Low < 0 || *record.Info < 0 {
		return fmt.Errorf("invalid V1 finding count: counts must not be negative")
	}
	if *record.Score < 0 || *record.Score > 100 {
		return fmt.Errorf("invalid V1 field score: expected 0..100")
	}
	if *record.ChallengeCount < 0 || *record.OpenChallenges < 0 {
		return fmt.Errorf("invalid V1 challenge count: counts must not be negative")
	}
	if *record.Status != "valid" && *record.Status != "revoked" {
		return fmt.Errorf("invalid V1 field status")
	}
	return nil
}

func verifyDigest(record v1Record, chainID string) Check {
	if strings.TrimSpace(chainID) == "" {
		return Check{Status: StatusInvalid, Message: "chain ID is required for digest recomputation"}
	}
	recomputed := analyzer.AttestationDigest(
		chainID,
		*record.TargetPkgPath,
		*record.SourceHash,
		*record.ReportDigest,
		*record.AnalyzerVersion,
		countsFromRecord(record),
	)
	if recomputed != *record.Digest {
		return Check{Status: StatusMismatch, Message: "on-chain digest does not match the recomputed V1 digest"}
	}
	return Check{Status: StatusValid, Message: "on-chain digest matches the recomputed V1 digest"}
}

func verifyRegistry(record v1Record, pkgPath string) Check {
	if *record.TargetPkgPath != strings.Trim(pkgPath, "/") {
		return Check{Status: StatusMismatch, Message: "registry targetPkgPath does not match the requested package"}
	}
	if *record.Status != "valid" {
		return Check{Status: StatusInvalid, Message: "registry record is not active (status=" + *record.Status + ")"}
	}
	return Check{Status: StatusValid, Message: "registry record is active and targets the requested package"}
}

func verifyReproduction(result *VerificationResult, record v1Record, pkgPath string, files map[string]string) {
	report := analyzer.AnalyzeSources(pkgPath, files)
	result.RecomputedSource = report.SourceHash
	result.RecomputedReport = report.ReportDigest
	result.RecomputedDigest = analyzer.AttestationDigest(
		result.ChainID,
		report.Target,
		report.SourceHash,
		report.ReportDigest,
		report.AnalyzerVersion,
		report.Counts,
	)
	result.Grade = report.Grade
	result.Score = report.Score

	if *record.AnalyzerVersion != analyzer.AnalyzerVersion {
		result.Reproducibility = Check{
			Status:  StatusNotChecked,
			Message: "reproducibility was not checked because the record analyzer version is incompatible with this analyzer",
		}
		result.ReportMetadata = Check{
			Status:  StatusMismatch,
			Message: "record analyzerVersion does not match the current analyzer version",
		}
		return
	}

	if *record.SourceHash != report.SourceHash ||
		*record.ReportDigest != report.ReportDigest ||
		*record.Digest != result.RecomputedDigest {
		result.Reproducibility = Check{Status: StatusMismatch, Message: "recomputed source/report/digest does not match the registry record"}
	} else {
		result.Reproducibility = Check{Status: StatusValid, Message: "source and report reproduced the registry record with the compatible analyzer"}
	}

	if metadataMatches(record, report) {
		result.ReportMetadata = Check{Status: StatusValid, Message: "counts, score, grade, and rulesTriggered match the reproduced report"}
	} else {
		result.ReportMetadata = Check{Status: StatusMismatch, Message: "record metadata does not match the reproduced report"}
	}
}

func metadataMatches(record v1Record, report analyzer.Report) bool {
	return *record.Critical == report.Counts.Critical &&
		*record.High == report.Counts.High &&
		*record.Medium == report.Counts.Medium &&
		*record.Low == report.Counts.Low &&
		*record.Info == report.Counts.Info &&
		*record.Score == report.Score &&
		*record.Grade == report.Grade &&
		*record.RulesTriggered == strings.Join(report.RulesTriggered, ",")
}

func countsFromRecord(record v1Record) analyzer.Counts {
	return analyzer.Counts{
		Critical: *record.Critical,
		High:     *record.High,
		Medium:   *record.Medium,
		Low:      *record.Low,
		Info:     *record.Info,
	}
}

func overallStatus(result VerificationResult) string {
	if result.StructuralValidity.Status == StatusInvalid {
		return OverallInvalid
	}
	if result.DigestIntegrity.Status == StatusInvalid {
		return OverallInvalid
	}
	if result.DigestIntegrity.Status == StatusMismatch ||
		result.RegistryIntegrity.Status == StatusMismatch ||
		result.RegistryIntegrity.Status == StatusInvalid ||
		result.Reproducibility.Status == StatusMismatch ||
		result.ReportMetadata.Status == StatusMismatch {
		return OverallMismatch
	}
	if result.StructuralValidity.Status != StatusValid ||
		result.DigestIntegrity.Status != StatusValid ||
		result.RegistryIntegrity.Status != StatusValid {
		return OverallUnavailable
	}
	if result.SourceAvailability.Status == StatusUnavailable {
		return OverallPartial
	}
	if result.Reproducibility.Status == StatusValid &&
		result.ReportMetadata.Status == StatusValid {
		return OverallVerified
	}
	return OverallPartial
}

func validHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return false
		}
	}
	return true
}

func validAnalyzerVersion(value string) bool {
	if len(value) < 1 || len(value) > 48 {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validPkgPath(value string) bool {
	if len(value) < 12 || len(value) > 160 {
		return false
	}
	if !strings.HasPrefix(value, "gno.land/r/") && !strings.HasPrefix(value, "gno.land/p/") {
		return false
	}
	if strings.Contains(value, "..") || strings.Contains(value, "//") || strings.HasSuffix(value, "/") {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') ||
			(char >= '0' && char <= '9') ||
			char == '/' || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}
