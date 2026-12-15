package analyzer

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

const (
	// MaxRemotePackageFiles bounds the number of source files fetched for one package.
	MaxRemotePackageFiles = 256
	// MaxRemotePackageSourceBytes bounds the combined source retained for one package.
	MaxRemotePackageSourceBytes = 8 << 20
)

var (
	ErrRemotePackageFileLimit   = errors.New("remote package exceeds maximum file count")
	ErrRemotePackageSourceLimit = errors.New("remote package exceeds aggregate source size limit")
	ErrRemotePackageNotFound    = errors.New("remote package not found")
	ErrRPCQueryFailed           = errors.New("RPC returned an application error")
)

type abciResp struct {
	Error  json.RawMessage `json:"error"`
	Result *struct {
		Response *struct {
			ResponseBase *struct {
				Error json.RawMessage `json:"Error"`
				Data  json.RawMessage `json:"Data"`
				Log   string          `json:"Log"`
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
	if hasJSONValue(env.Error) {
		return "", fmt.Errorf("%w: %s", ErrRPCQueryFailed, rpcErrorDescription(env.Error))
	}
	if env.Result == nil || env.Result.Response == nil || env.Result.Response.ResponseBase == nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	rb := env.Result.Response.ResponseBase
	if hasJSONValue(rb.Error) {
		if isMissingPackageError(rb.Error) {
			return "", ErrRemotePackageNotFound
		}
		return "", fmt.Errorf("%w: %s", ErrRPCQueryFailed, rpcErrorDescription(rb.Error))
	}
	if !hasJSONValue(rb.Data) {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	var encoded string
	if err := json.Unmarshal(rb.Data, &encoded); err != nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	if encoded == "" {
		return "", nil
	}
	dec, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", rpcpolicy.ErrRPCResponseInvalid
	}
	return string(dec), nil
}

func hasJSONValue(value json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(value))
	return trimmed != "" && trimmed != "null"
}

func isMissingPackageError(value json.RawMessage) bool {
	var detail struct {
		Type string `json:"@type"`
	}
	if err := json.Unmarshal(value, &detail); err == nil && strings.HasSuffix(detail.Type, "InvalidPackageError") {
		return true
	}
	var message string
	return json.Unmarshal(value, &message) == nil && strings.Contains(message, "InvalidPackageError")
}

func rpcErrorDescription(value json.RawMessage) string {
	var detail struct {
		Type    string `json:"@type"`
		Message string `json:"message"`
		Msg     string `json:"msg"`
	}
	if err := json.Unmarshal(value, &detail); err == nil {
		switch {
		case detail.Type != "":
			return boundedRPCErrorDescription(detail.Type)
		case detail.Message != "":
			return boundedRPCErrorDescription(detail.Message)
		case detail.Msg != "":
			return boundedRPCErrorDescription(detail.Msg)
		}
	}
	var message string
	if json.Unmarshal(value, &message) == nil && strings.TrimSpace(message) != "" {
		return boundedRPCErrorDescription(message)
	}
	return "unspecified application error"
}

func boundedRPCErrorDescription(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	runes := []rune(value)
	if len(runes) > 160 {
		value = string(runes[:160])
	}
	return value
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
		if errors.Is(err, ErrRemotePackageNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrRemotePackageNotFound, pkgPath)
		}
		return nil, fmt.Errorf("list package %s: %w", pkgPath, err)
	}

	names, err := remoteSourceFileNames(listing)
	if err != nil {
		return nil, err
	}

	files := make(map[string]string, len(names))
	totalSourceBytes := 0
	for _, name := range names {
		src, err := abciQuery(ctx, rpcClient, "vm/qfile", pkgPath+"/"+name)
		if err != nil {
			if errors.Is(err, ErrRemotePackageNotFound) {
				return nil, fmt.Errorf("%w: %s/%s", ErrRemotePackageNotFound, pkgPath, name)
			}
			return nil, fmt.Errorf("fetch %s/%s: %w", pkgPath, name, err)
		}
		if len(src) > MaxRemotePackageSourceBytes-totalSourceBytes {
			return nil, ErrRemotePackageSourceLimit
		}
		files[name] = src
		totalSourceBytes += len(src)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .gno files found at %s", pkgPath)
	}
	return files, nil
}

func remoteSourceFileNames(listing string) ([]string, error) {
	names := make([]string, 0)
	for start := 0; start < len(listing); {
		end := strings.IndexByte(listing[start:], '\n')
		lineEnd := len(listing)
		if end >= 0 {
			lineEnd = start + end
		}
		name := strings.TrimSpace(listing[start:lineEnd])
		if name != "" &&
			strings.HasSuffix(name, ".gno") &&
			!strings.HasSuffix(name, "_test.gno") &&
			!strings.HasSuffix(name, "_filetest.gno") {
			if len(names) == MaxRemotePackageFiles {
				return nil, ErrRemotePackageFileLimit
			}
			names = append(names, name)
		}
		if end < 0 {
			break
		}
		start = lineEnd + 1
	}
	return names, nil
}

// FetchRemoteAttestation queries a deployed V1 registry realm for an existing
// on-chain attestation covering pkgPath.
func FetchRemoteAttestation(ctx context.Context, rpcURL, registryRealm, pkgPath string) (string, error) {
	return FetchRemoteAttestationWithPolicy(ctx, rpcURL, registryRealm, pkgPath, rpcpolicy.DefaultPolicy())
}

func FetchRemoteAttestationWithPolicy(ctx context.Context, rpcURL, registryRealm, pkgPath string, policy *rpcpolicy.Policy) (string, error) {
	if policy == nil {
		policy = rpcpolicy.DefaultPolicy()
	}
	rpcClient, err := policy.NewClient(ctx, rpcURL)
	if err != nil {
		return "", fmt.Errorf("configure RPC client: %w", err)
	}
	return abciQuery(ctx, rpcClient, "vm/qrender", strings.Trim(registryRealm, "/")+":json/pkg/"+strings.Trim(pkgPath, "/"))
}
