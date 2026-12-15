package analyzer

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mevlanayalcin/ironclad/pkg/rpcpolicy"
)

const remoteTestPackagePath = "gno.land/r/test/remote"

func newRemotePackageTestRPC(t *testing.T, listing string, sources map[string]string) (*httptest.Server, *int) {
	t.Helper()
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if got := strings.Trim(r.URL.Query().Get("path"), `"`); got != "vm/qfile" {
			http.Error(w, "unexpected query path", http.StatusBadRequest)
			return
		}
		encoded := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
		argBytes, err := hex.DecodeString(encoded)
		if err != nil {
			http.Error(w, "invalid query data", http.StatusBadRequest)
			return
		}
		arg := string(argBytes)
		payload := listing
		if arg != remoteTestPackagePath {
			name := strings.TrimPrefix(arg, remoteTestPackagePath+"/")
			var ok bool
			payload, ok = sources[name]
			if !ok {
				http.Error(w, "unknown source file", http.StatusNotFound)
				return
			}
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Data": base64.StdEncoding.EncodeToString([]byte(payload)),
					},
				},
			},
		}); err != nil {
			t.Errorf("encode mock RPC response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func TestFetchRemotePackageRejectsExcessFileCountBeforeFetchingSources(t *testing.T) {
	var listing strings.Builder
	for i := 0; i < MaxRemotePackageFiles+1; i++ {
		fmt.Fprintf(&listing, "file%d.gno\n", i)
	}
	server, requests := newRemotePackageTestRPC(t, listing.String(), nil)

	files, err := FetchRemotePackageWithPolicy(
		context.Background(),
		server.URL,
		remoteTestPackagePath,
		rpcpolicy.LocalDevelopmentPolicy(),
	)
	if !errors.Is(err, ErrRemotePackageFileLimit) {
		t.Fatalf("error=%v, want %v", err, ErrRemotePackageFileLimit)
	}
	if files != nil {
		t.Fatalf("returned partial files after limit error: %d files", len(files))
	}
	if *requests != 1 {
		t.Fatalf("RPC requests=%d, want only the package listing request", *requests)
	}
}

func TestFetchRemotePackageRejectsAggregateSourceLimit(t *testing.T) {
	const fileBytes = 3 << 20
	listing := "a.gno\nb.gno\nc.gno\n"
	source := strings.Repeat("x", fileBytes)
	sources := map[string]string{
		"a.gno": source,
		"b.gno": source,
		"c.gno": source,
	}
	server, requests := newRemotePackageTestRPC(t, listing, sources)

	files, err := FetchRemotePackageWithPolicy(
		context.Background(),
		server.URL,
		remoteTestPackagePath,
		rpcpolicy.LocalDevelopmentPolicy(),
	)
	if !errors.Is(err, ErrRemotePackageSourceLimit) {
		t.Fatalf("error=%v, want %v", err, ErrRemotePackageSourceLimit)
	}
	if files != nil {
		t.Fatalf("returned partial files after limit error: %d files", len(files))
	}
	if *requests != 4 {
		t.Fatalf("RPC requests=%d, want listing and three individually valid source responses", *requests)
	}
}

func TestFetchRemotePackageWithinLimits(t *testing.T) {
	listing := "safe.gno\nhelper.gno\nsafe_test.gno\n"
	sources := map[string]string{
		"safe.gno":   "package safe\n",
		"helper.gno": "package safe\nfunc Helper() {}\n",
	}
	server, requests := newRemotePackageTestRPC(t, listing, sources)

	files, err := FetchRemotePackageWithPolicy(
		context.Background(),
		server.URL,
		remoteTestPackagePath,
		rpcpolicy.LocalDevelopmentPolicy(),
	)
	if err != nil {
		t.Fatalf("fetch package within limits: %v", err)
	}
	if len(files) != 2 || files["safe.gno"] != sources["safe.gno"] || files["helper.gno"] != sources["helper.gno"] {
		t.Fatalf("unexpected files: %#v", files)
	}
	if *requests != 3 {
		t.Fatalf("RPC requests=%d, want listing and two source responses", *requests)
	}
	report := AnalyzeSources(remoteTestPackagePath, files)
	if report.FilesScanned != 2 || report.Grade != "A+" {
		t.Fatalf("scan of in-limit package returned files=%d grade=%s", report.FilesScanned, report.Grade)
	}
}

func TestFetchRemotePackageClassifiesRPCResponses(t *testing.T) {
	tests := []struct {
		name        string
		response    string
		wantErr     error
		wantMessage string
	}{
		{
			name:        "missing package",
			response:    `{"result":{"response":{"ResponseBase":{"Error":{"@type":"/vm.InvalidPackageError"},"Data":null,"Log":"package is not available"}}}}`,
			wantErr:     ErrRemotePackageNotFound,
			wantMessage: "remote package not found",
		},
		{
			name:        "RPC application error",
			response:    `{"result":{"response":{"ResponseBase":{"Error":{"@type":"/vm.PermissionDeniedError"},"Data":null}}}}`,
			wantErr:     ErrRPCQueryFailed,
			wantMessage: "/vm.PermissionDeniedError",
		},
		{
			name:     "unexpected response shape",
			response: `{"result":{"response":{}}}`,
			wantErr:  rpcpolicy.ErrRPCResponseInvalid,
		},
		{
			name:     "invalid base64 data",
			response: `{"result":{"response":{"ResponseBase":{"Error":null,"Data":"%%%"} }}}`,
			wantErr:  rpcpolicy.ErrRPCResponseInvalid,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(test.response))
			}))
			defer server.Close()

			_, err := FetchRemotePackageWithPolicy(
				context.Background(),
				server.URL,
				remoteTestPackagePath,
				rpcpolicy.LocalDevelopmentPolicy(),
			)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error=%v, want %v", err, test.wantErr)
			}
			if test.wantMessage != "" && !strings.Contains(err.Error(), test.wantMessage) {
				t.Fatalf("error=%q does not contain %q", err, test.wantMessage)
			}
		})
	}
}
