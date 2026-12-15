package attestation

import (
	"context"
	"encoding/json"

	"github.com/mevlanayalcin/ironclad/pkg/analyzer"
	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

// VerifyRemote fetches a V1 registry record and, when available, the target
// source, then delegates all verification decisions to VerifyV1.
func VerifyRemote(
	ctx context.Context,
	rpcURL string,
	registryRealm string,
	pkgPath string,
	chainID string,
	policy *rpcpolicy.Policy,
) (VerificationResult, error) {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}

	recordJSON, err := analyzer.FetchRemoteAttestationWithPolicy(ctx, rpcURL, registryRealm, pkgPath, policy)
	if err != nil {
		return VerifyV1(VerifyInput{
			ChainID:         chainID,
			PkgPath:         pkgPath,
			RecordAvailable: false,
		}), err
	}

	input := VerifyInput{
		ChainID:         chainID,
		PkgPath:         pkgPath,
		RecordJSON:      json.RawMessage(recordJSON),
		RecordAvailable: true,
	}
	if json.Valid([]byte(recordJSON)) {
		var envelope map[string]any
		if json.Unmarshal([]byte(recordJSON), &envelope) == nil {
			if _, found := envelope["error"]; found {
				input.RecordAvailable = false
			}
		}
	}

	files, sourceErr := analyzer.FetchRemotePackageWithPolicy(ctx, rpcURL, pkgPath, policy)
	if sourceErr != nil {
		input.SourceAvailable = false
		input.SourceError = rpcpolicy.ErrorCategory(sourceErr)
	} else {
		input.SourceAvailable = true
		input.SourceFiles = files
	}

	return VerifyV1(input), nil
}
