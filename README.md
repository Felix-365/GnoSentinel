# GnoSentinel

GnoSentinel is a Gno.land security analysis platform built around a deterministic Go AST analyzer. It scans local `.gno` source, supports browser analysis through Go WebAssembly, exports JSON and SARIF 2.1.0, and can reproduce and inspect V1 on-chain attestations.

Some legacy identifiers remain deliberately stable for compatibility with the deployed registry and existing integrations. The compatibility section below lists them and explains why they are not branding targets.

## What is implemented

- **Static analyzer:** 17 Gno security and lint detectors plus `PARSE-ERR`; findings include severity, source location, confidence, evidence, and remediation guidance.
- **Interfaces:** Go CLI (`scan`, `verify`, `rules`, `mcp`), HTTP API, and Go WASM browser analyzer use the same analyzer package.
- **Remote reads:** CLI and server fetch public source using the SSRF-hardened `pkg/rpcpolicy` boundary. The browser only connects directly to the configured Onyx-1 RPC hostname.
- **Reports:** terminal, JSON, Markdown, and SARIF 2.1.0 output. Source hashes are computed from sorted filenames and exact source contents; report digests preserve the V1 findings representation.
- **Integrations:** stdio MCP tools, a composite GitHub Action, optional Adena transactions, and a Gno.land V1 registry/verifier.
- **Browser UI:** scanner, command center, educational source-level exploit examples, registry, wallet, and rules views. The exploit lab is not a runtime exploit simulator.

### Analyzer rules

| Rule ID | Scope |
|---|---|
| `GNO-TC1A` | Interface methods accepting a realm capability |
| `GNO-TC1B` | Passing a live realm capability to caller-provided callbacks |
| `GNO-TC2` | Caller-supplied identity/designation parameters |
| `GNO-TC3` | Unchecked open interfaces and bypassable sealing markers |
| `GNO-TC4` | Untrusted callbacks invoked under realm authority |
| `GNO-SEC01` | Crossing-function origin checks |
| `GNO-SEC02` | Payment checks and unsafe origin sends |
| `GNO-SEC03` | Exported mutable pointer returns |
| `GNO-SEC04` | Persisted realm or banker capabilities |
| `GNO-SEC05` | Unsafe identity APIs used with a realm capability |
| `GNO-SEC06` | Unsanitized dynamic text in `Render(path)` |
| `GNO-SEC07` | Unbounded `GetCoins` use for a single-denomination lookup |
| `GNO-SEC08` | Exported package-state mutation without an origin guard |
| `GNO-SEC09` | Exported payment/transfer operation without an origin guard |
| `AVL001` | Unbounded AVL iteration |
| `GLOBAL001` | Exported mutable globals in realms |
| `RENDER001` | State mutation inside `Render(path)` |
| `PARSE-ERR` | Parse failures in `.gno` files (not counted among the 17 detectors) |

These are static-analysis rules, not a formal proof of safety or exploitability. Heuristic findings and missed cases require human review.

## Local startup

Requirements: Go 1.24 or newer. Node.js is needed only for the frontend tests.

Build the branded binaries from the repository root, then start the server:

```powershell
make build
./bin/gnosentinel-server -listen 127.0.0.1:8502 -web web -rpc https://rpc.onyx.testnets.gno.land:443 -realm gno.land/r/g1zt8w45ecxhlsdse7hd5gwr6xzcaxy9zsej6hl2/ironclad
```

Open `http://127.0.0.1:8502`. Serving the frontend from the Go server keeps API requests same-origin. Localhost origins are also allowed for development; if a separate dev server calls this API, proxy its `/api` requests to this server and configure any additional exact origin with `GNOSENTINEL_ALLOWED_ORIGINS` (comma-separated, no wildcard). Adena is optional for scanning and verification; it is required only for wallet transactions and must be connected to `onyx-1`.

The default server binds to loopback. Do not expose it publicly without separately configuring and reviewing network access. The HTTP server bounds request bodies, JSON responses, concurrent requests, and request time; the RPC policy adds DNS pinning, redirect rejection, per-request timeouts, and response limits. The browser's direct RPC path is restricted to `rpc.onyx.testnets.gno.land` over HTTPS. If the HTTP API is unavailable, source scans can fall back to WASM; API validation and server errors are shown rather than retried through WASM.

## CLI and developer integrations

```sh
./bin/gnosentinel rules
./bin/gnosentinel scan -pkg gno.land/r/example/realm ./path/to/realm
./bin/gnosentinel scan -format json ./path/to/realm
./bin/gnosentinel scan -format sarif ./path/to/realm
./bin/gnosentinel scan -remote https://rpc.onyx.testnets.gno.land:443 gno.land/r/example/realm
./bin/gnosentinel verify gno.land/r/example/realm
./bin/gnosentinel mcp
```

The MCP server uses stdin/stdout and exposes source scanning, remote scanning, V1 verification, and rule listing. Its published tool names keep the `ironclad_` prefix so existing MCP clients continue to work. `action.yml` builds the CLI in a GitHub Actions runner and can emit SARIF. No external AI service is currently integrated; remediation text comes from analyzer rule metadata.

## Attestations and verification limits

The existing V1 registry is retained unchanged. Its digest binds the chain ID, package path, source hash, report digest, analyzer version, and finding counts. V1 does not contain a cryptographic signature over a complete report, and a matching digest does not prove that the analysis is correct or that a finding is exploitable. The recorded auditor is the transaction caller.

The shared verifier distinguishes malformed records, digest mismatches, inactive or wrong-target records, unavailable source, and reproducible matches. A full `verified` result means the available V1 record fields and source reproduction match this analyzer version; it is not a security certification.

The deployed V1 realm's accepted-rule list predates `GNO-SEC08` and `GNO-SEC09`. The browser prevents publishing an attestation containing those unsupported IDs and reports why; resolving this needs a compatible registry update/version, which is not part of this batch.

Two existing V1 records—#5 (`gno.land/r/sys/users`) and #10 (`gno.land/r/gnoland/boards2/v0`)—currently reproduce as `MISMATCH`. Their stored source hashes match the current sources, but the current analyzer reports additional findings; excluding those additional findings reproduces the stored report digests. This is evidence of analyzer/rule-set drift under the unchanged `ironclad-1.0.0` version, rather than source drift. The registry records were not modified.

The `/api/scan/source` endpoint treats `target` as bounded report metadata and does not use it to fetch files. Remote scan and verification endpoints validate Gno package-path syntax.

There is no server-side database. Recent scan summaries are stored in browser local storage; registry records are on-chain.

## Demo walkthrough

1. Start the local server with the command above and open the UI.
2. Connect Adena if demonstrating wallet status; confirm the selected chain is `onyx-1`. Scanning does not require a wallet.
3. In **Security Scanner**, submit a Gno source package and run analysis. Inspect findings and remediation text.
4. Change the source or target and rerun. The old result is invalidated; exports and publishing stay disabled until a current scan completes.
5. Export the displayed scan as JSON and SARIF.
6. Open **Attestation Registry**, load existing records, and verify one. Treat unavailable/partial outcomes as unverified.
7. Visit **System & Rules** and the source-level **Exploit Lab** to demonstrate the detector catalog and examples.

Do not publish an attestation or send a public transaction during automated validation. Wallet publishing is an explicit user action.

## Validation

```sh
go test ./...
go vet ./...
mkdir -p bin
go build -o bin/gnosentinel ./cmd/ironclad
go build -o bin/gnosentinel-server ./cmd/ironclad-server
node --check web/app.js
node --check web/adena.js
node --test web/app.test.js web/adena.test.js
```

To build the browser analyzer and keep the hosted copy synchronized (PowerShell):

```powershell
$env:GOOS = "js"
$env:GOARCH = "wasm"
go build -buildvcs=false -trimpath -ldflags="-s -w" -o web/ironclad.wasm ./cmd/ironclad-wasm
Remove-Item Env:GOOS
Remove-Item Env:GOARCH
Copy-Item web\ironclad.wasm docs\ironclad.wasm
```

The Gno realm tests and live `gnodev` E2E script require the corresponding Gno toolchain and local chain; they are separate from `go test ./...`.

## Project layout

- `pkg/analyzer`: AST rules, deterministic report hashing, SARIF and remote source retrieval.
- `pkg/attestation`: shared V1 verifier.
- `pkg/rpcpolicy`: DNS validation/pinning, redirect rejection, timeouts, and response limits for server/CLI/MCP RPC.
- `cmd/ironclad`: legacy Go source entry point for the `gnosentinel` CLI and MCP stdio server. `make build` also emits the historical `bin/ironclad` alias.
- `cmd/ironclad-server`: legacy Go source entry point for the `gnosentinel-server` HTTP API and static UI server; `make build` also emits the historical server binary alias.
- `cmd/ironclad-wasm`: compatibility build path for the browser analyzer and verifier.
- `gno/`: registry package and realm source, retained for V1 compatibility.
- `web/`, `docs/`: local and hosted frontend assets; corresponding runtime assets should remain synchronized.

## Legacy identifier compatibility

The following identifiers are not product branding and must not be changed without a separately versioned migration:

- The Go module/import path `github.com/mevlanayalcin/ironclad` and source build paths under `cmd/ironclad*` are retained for existing Go imports and build scripts. The built executables are branded `gnosentinel` and `gnosentinel-server`; Makefile builds preserve the old executable aliases.
- The deployed registry and scoring package paths end in `/ironclad`. Gno package names, source files, generated registry links, realm queries, and test fixtures use those paths. The deployed realm and package source are not changed by this branding update.
- `ironclad-1.0.0`, `ironclad-v1`, `ironclad-attestation-v1`, and `ironclad-v1` report/protocol identifiers are bound to V1 records, digest inputs, or verification compatibility and remain unchanged.
- The `ironclad/parser` rule reference remains a stable analyzer identifier.
- Existing MCP tool names (`ironclad_scan_source`, `ironclad_scan_remote`, `ironclad_verify_attestation`, and `ironclad_list_rules`) and the `ironcladRealm` JSON field remain available to existing clients.
- The browser keeps loading `ironclad.wasm` and supports the historical `ironcladAnalyzeWASM` / `ironcladVerifyWASM` globals. New builds also expose GnoSentinel-branded globals, which the UI prefers.
- The `ironclad:ignore` analyzer suppression directive is retained so existing source annotations keep their meaning.
- Deployment scripts prefer `GNOSENTINEL_ADDR` but retain `IRONCLAD_ADDR` as a fallback for existing automation.
- Existing on-chain auditor handles and the legacy hosted Pages URL are historical external identifiers; changing them would require separate registry or hosting decisions.
