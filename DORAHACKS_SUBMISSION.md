# GnoSentinel — Hackathon Submission Summary

## Project

**GnoSentinel** is a Gno.land security analysis platform with a deterministic Go AST analyzer, a browser WASM frontend, CLI and MCP interfaces, SARIF export, and a V1 on-chain attestation verifier.

- **Repository:** https://github.com/Felix-365/GnoSentinel
- **Existing hosted UI URL (legacy Pages address):** https://mevlanayalcin.github.io/ironclad/
- **Configured network:** Gno.land mainnet (`gnoland-1`)
- **Registry realm path:** `gno.land/r/g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s/ironclad` (deployment pending)

These are configured project references; this file does not assert current network availability or independently refreshed registry counts.

## Problem and approach

Gno realms execute with capabilities and mutable state that can be misused by unsafe crossing functions, callbacks, interfaces, or authority checks. GnoSentinel parses `.gno` files with Go's parser/AST and applies 17 security and lint detectors plus a parse-error finding. The same Go analyzer is used by the CLI, HTTP service, and WASM build.

Outputs include findings with locations and remediation guidance, deterministic source/report hashes, JSON, Markdown, and SARIF 2.1.0. The browser also provides source-level examples in an educational exploit lab; it does not execute exploits against a chain or runtime.

## Integrations

- **Adena:** optional account/network connection; scanning and verification work without a wallet. Transactions require user approval in Adena on `gnoland-1`.
- **Registry:** the existing V1 Gno realm stores auditor-submitted report metadata. The shared verifier checks record shape, digest, registry status/target, and reproduction against available source.
- **CLI and MCP:** local/remote scans, rule listing, V1 verification, and stdio MCP tools.
- **GitHub Action:** local analyzer invocation and SARIF report output.
- **RPC:** remote source retrieval uses the Phase 1 server/CLI policy; the browser's direct RPC option is restricted to `rpc.gno.land` on mainnet.

## Demo walkthrough

1. Start the server using the command in [README.md](./README.md) and open the local UI.
2. Optionally connect Adena and confirm the `gnoland-1` network.
3. Scan a Gno source package; inspect findings, hashes, and remediation guidance.
4. Change source or target and rerun to demonstrate stale-result invalidation.
5. Export the current result as JSON and SARIF.
6. Load and verify an existing registry record. Show partial/unavailable outcomes as unverified.
7. Browse the rule catalog and educational source examples.

Do not publish an attestation or send a public transaction as part of automated validation.

## Limitations

- Static AST analysis is not formal verification and cannot establish exploitability; cross-package type and runtime behavior need human review.
- V1 digest integrity binds the fields represented by that format; it is not a signature over the full report or a guarantee of audit correctness.
- The deployed V1 registry's rule allowlist predates `GNO-SEC08` and `GNO-SEC09`. The UI blocks publishing reports containing those IDs; supporting them on-chain requires a compatible registry version. The deployed registry and schema were not changed for this batch.
- Existing V1 records #5 (`gno.land/r/sys/users`) and #10 (`gno.land/r/gnoland/boards2/v0`) currently return `MISMATCH` on reproduction. Their stored source hashes match current sources, while the current analyzer reports additional findings; excluding those findings reproduces the stored report digests. This indicates analyzer/rule-set drift under the unchanged `ironclad-1.0.0` version, not source drift. The records were not modified.
- `/api/scan/source` treats its target as bounded report metadata; it does not use that value to retrieve files. Remote scanning and verification validate package paths.
- Automated AI remediation is not implemented. Remediation guidance is deterministic rule metadata.
