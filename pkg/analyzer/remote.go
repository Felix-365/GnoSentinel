package analyzer

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

type abciResp struct {
	Result struct {
		Response struct {
			ResponseBase struct {
				Error any    `json:"Error"`
				Data  string `json:"Data"`
				Log   string `json:"Log"`
			} `json:"ResponseBase"`
		} `json:"response"`
	} `json:"result"`
}

func abciQuery(ctx context.Context, rpcClient *rpcpolicy.Client, path, data string) (string, error) {
	u := fmt.Sprintf(
		"%s/abci_query?path=%s&data=0x%s",
		strings.TrimRight(rpcClient.BaseURL(), "/"),
		url.QueryEscape(`"`+path+`"`),
		hex.EncodeToString([]byte(data)),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := rpcClient.Do(req)
	if err != nil {
		return "", err
	}
	raw, err := rpcClient.ReadResponse(resp)
	if err != nil {
		return "", err
	}
	var env abciResp
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	rb := env.Result.Response.ResponseBase
	if rb.Error != nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	if rb.Data == "" {
		return "", nil
	}
	dec, err := base64.StdEncoding.DecodeString(rb.Data)
	if err != nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	return string(dec), nil
}

// FetchRemotePackage retrieves all non-test .gno files for a live deployed
// package/realm from any Gno RPC endpoint via ABCI vm/qfile.
func FetchRemotePackage(ctx context.Context, rpcURL, pkgPath string) (map[string]string, error) {
	return FetchRemotePackageWithPolicy(ctx, rpcURL, pkgPath, rpcpolicy.DefaultPolicy())
}

func FetchRemotePackageWithPolicy(ctx context.Context, rpcURL, pkgPath string, policy *rpcpolicy.Policy) (map[string]string, error) {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}
	rpcClient, err := policy.NewClient(ctx, rpcURL)
	if err != nil {
		return nil, fmt.Errorf("configure RPC client: %w", err)
	}

	pkgPath = strings.Trim(pkgPath, "/")
	listing, err := abciQuery(ctx, rpcClient, "vm/qfile", pkgPath)
	if err != nil {
		return nil, fmt.Errorf("list package %s: %w", pkgPath, err)
	}
	files := make(map[string]string)
	for _, line := range strings.Split(listing, "\n") {
		name := strings.TrimSpace(line)
		if name == "" || !strings.HasSuffix(name, ".gno") || strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno") {
			continue
		}
		src, err := abciQuery(ctx, rpcClient, "vm/qfile", pkgPath+"/"+name)
		if err != nil {
			return nil, fmt.Errorf("fetch %s/%s: %w", pkgPath, name, err)
		}
		files[name] = src
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .gno files found at %s", pkgPath)
	}
	return files, nil
}

// FetchRemoteAttestation queries a deployed Ironclad realm for an existing
// on-chain attestation covering pkgPath.
func FetchRemoteAttestation(ctx context.Context, rpcURL, ironcladRealm, pkgPath string) (string, error) {
	return FetchRemoteAttestationWithPolicy(ctx, rpcURL, ironcladRealm, pkgPath, rpcpolicy.DefaultPolicy())
}

func FetchRemoteAttestationWithPolicy(ctx context.Context, rpcURL, ironcladRealm, pkgPath string, policy *rpcpolicy.Policy) (string, error) {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}
	rpcClient, err := policy.NewClient(ctx, rpcURL)
	if err != nil {
		return "", fmt.Errorf("configure RPC client: %w", err)
	}
	return abciQuery(ctx, rpcClient, "vm/qrender", strings.Trim(ironcladRealm, "/")+":json/pkg/"+strings.Trim(pkgPath, "/"))
}
