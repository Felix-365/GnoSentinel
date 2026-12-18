(function () {
  "use strict";

  const CHAIN_ID = "gnoland-1";
  const DEFAULT_RPC = "https://rpc.gno.land:443";
  const REGISTRY_REALM = "gno.land/r/g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s/ironclad";
  const BROWSER_RPC_HOST = "rpc.gno.land";
  const V1_REGISTRY_RULES = new Set([
    "GNO-TC1A", "GNO-TC1B", "GNO-TC2", "GNO-TC3", "GNO-TC4",
    "GNO-SEC01", "GNO-SEC02", "GNO-SEC03", "GNO-SEC04", "GNO-SEC05", "GNO-SEC06", "GNO-SEC07",
    "AVL001", "GLOBAL001", "RENDER001", "PARSE-ERR"
  ]);
  const DEFAULT_TARGET = "gno.land/r/sandbox/contract";
  const $ = (id) => document.getElementById(id);

  let wasmReady = false;
  let adenaIntegration = null;
  let lastScanData = null;
  let registryAttestations = [];
  let registryVerificationCells = new Map();
  let rulesCatalog = [];
  let currentFindingFilter = "ALL";
  let activeScenario = 0;
  let recentScans = loadRecentScans();
  let scanGeneration = 0;
  let lastScanSnapshot = null;

  const SCENARIOS = [
    {
      title: "Realm capability leak",
      vulnerable: `package vault

type UnsafeHook interface {
	OnTransfer(cur realm, amount int64)
}

var savedRealm realm

func StoreCap(cur realm) {
	savedRealm = cur
}`,
      safe: `package vault

type SafeHook interface {
	OnTransfer(caller address, amount int64)
}

var store = map[string]int64{}

func RecordAction(cur realm, amount int64) {
	if !cur.IsCurrent() {
		panic("origin is not current")
	}
	caller := cur.Previous().Address()
	store[caller.String()] = amount
}`
    },
    {
      title: "Ungarded origin",
      vulnerable: `package treasury

import "chain/runtime/unsafe"

func Withdraw(cur realm, caller address, amount int64) {
	caller = unsafe.PreviousRealm().Address()
	_ = unsafe.OriginSend()
}`,
      safe: `package treasury

import "chain/banker"

func Withdraw(cur realm, amount int64) {
	if !cur.IsCurrent() {
		panic("origin is not current")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	caller := cur.Previous().Address()
	_ = banker.NewReadonlyBanker().GetCoin(caller, "ugnot")
}`
    },
    {
      title: "Unchecked mutating export",
      vulnerable: `package registry

var values = map[string]int{}

func SetValue(cur realm, key string, value int) {
	values[key] = value
}`,
      safe: `package registry

var values = map[string]int{}

func SetValue(cur realm, key string, value int) {
	if !cur.IsCurrent() {
		panic("origin is not current")
	}
	values[key] = value
}`
    },
    {
      title: "Ungarded transfer",
      vulnerable: `package swap

import "gno.land/p/nt/grc20/v0"

func Transfer(cur realm, teller grc20.Teller, to address) {
	teller.Transfer(to, 100)
}`,
      safe: `package swap

import "gno.land/p/nt/grc20/v0"

func Transfer(cur realm, teller grc20.Teller, to address) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	teller.Transfer(to, 100)
}`
    },
    {
      title: "Render mutation",
      vulnerable: `package board

var posts = map[string]string{}

func Render(path string) string {
	posts["last"] = path
	return "# Board: " + path
}`,
      safe: `package board

import "gno.land/p/nt/markdown/sanitize/v0"

var posts = map[string]string{}

func Render(path string) string {
	return "# Board: " + sanitize.InlineText(path)
}`
    }
  ];

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;"
    }[char]));
  }

  function toHexUtf8(text) {
    return Array.from(new TextEncoder().encode(text))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  function validateBrowserRPCUrl(rawURL) {
    let url;
    try {
      url = new URL(rawURL);
    } catch (_) {
      throw new Error("RPC URL must be the official Gno.land mainnet HTTPS endpoint.");
    }
    if (url.protocol !== "https:" ||
        url.hostname.toLowerCase() !== BROWSER_RPC_HOST ||
        (url.port && url.port !== "443") ||
        url.username || url.password || url.pathname !== "/" ||
        url.search || url.hash) {
      throw new Error("RPC URL must be the official Gno.land mainnet HTTPS endpoint.");
    }
    return `https://${BROWSER_RPC_HOST}:443`;
  }

  function validatePackagePath(value) {
    const pkg = String(value || "").trim().replace(/^\/+|\/+$/g, "");
    if (pkg.length > 512 || !/^gno\.land\/(?:r|p)\/[A-Za-z0-9._/-]+$/.test(pkg) ||
        pkg.split("/").some((part) => !part || part === "." || part === "..")) {
      throw new Error("Enter a valid Gno realm or pure package path.");
    }
    return pkg;
  }

  async function abciQuery(rpcUrl, path, data) {
    const rpc = validateBrowserRPCUrl(rpcUrl);
    const url = `${rpc}/abci_query?path=${encodeURIComponent(`"${path}"`)}&data=0x${toHexUtf8(data)}`;
    const response = await fetch(url, { cache: "no-store", redirect: "error" });
    if (!response.ok) throw new Error(`RPC HTTP ${response.status}`);
    const envelope = await response.json();
    const base = envelope?.result?.response?.ResponseBase;
    if (base?.Error) throw new Error("RPC returned an application error");
    if (!base?.Data) return "";
    const binary = atob(base.Data);
    return new TextDecoder().decode(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
  }

  async function fetchRemoteFiles(rpcUrl, pkgPath) {
    const pkg = validatePackagePath(pkgPath);
    const listing = await abciQuery(rpcUrl, "vm/qfile", pkg);
    const files = {};
    for (const line of listing.split("\n")) {
      const name = line.trim();
      if (!name || !name.endsWith(".gno") || name.endsWith("_test.gno") || name.endsWith("_filetest.gno")) continue;
      files[name] = await abciQuery(rpcUrl, "vm/qfile", `${pkg}/${name}`);
    }
    if (!Object.keys(files).length) throw new Error(`No non-test Gno source files found at ${pkg}`);
    return files;
  }

  async function initWASM() {
    if (typeof Go === "undefined") return false;
    try {
      const go = new Go();
      const response = await fetch("ironclad.wasm");
      if (!response.ok) throw new Error(`WASM HTTP ${response.status}`);
      const module = await WebAssembly.instantiateStreaming(response, go.importObject);
      go.run(module.instance);
      wasmReady =
        typeof (window.gnosentinelAnalyzeWASM || window.ironcladAnalyzeWASM) === "function" &&
        typeof (window.gnosentinelVerifyWASM || window.ironcladVerifyWASM) === "function";
      updateEngineStatus(wasmReady);
      return wasmReady;
    } catch (error) {
      wasmReady = false;
      updateEngineStatus(false, error.message);
      return false;
    }
  }

  function runWASMAnalyze(target, files) {
    if (!wasmReady) throw new Error("The Go WASM analyzer is not ready.");
    const analyze = window.gnosentinelAnalyzeWASM || window.ironcladAnalyzeWASM;
    const raw = analyze(target, CHAIN_ID, JSON.stringify(files));
    const result = JSON.parse(raw);
    if (result.error) throw new Error(result.error);
    return result;
  }

  function runWASMVerify(input) {
    if (!wasmReady) throw new Error("The Go WASM verifier is not ready.");
    const verify = window.gnosentinelVerifyWASM || window.ironcladVerifyWASM;
    const raw = verify(JSON.stringify(input));
    const result = JSON.parse(raw);
    if (result.error) throw new Error(result.error);
    return result;
  }

  function loadRecentScans() {
    try {
      const value = JSON.parse(localStorage.getItem("gnosentinel_recent_scans") || "[]");
      return Array.isArray(value) ? value.slice(0, 8) : [];
    } catch (_) {
      return [];
    }
  }

  function saveRecentScan(report, mode) {
    const item = {
      target: report.target,
      grade: report.grade,
      score: report.score,
      critical: report.counts.critical,
      high: report.counts.high,
      medium: report.counts.medium,
      low: report.counts.low,
      mode,
      at: new Date().toISOString()
    };
    recentScans = [item, ...recentScans.filter((entry) => entry.target !== item.target)].slice(0, 8);
    localStorage.setItem("gnosentinel_recent_scans", JSON.stringify(recentScans));
    renderRecentScans();
  }

  function switchView(name) {
    document.querySelectorAll(".nav-item").forEach((button) => {
      button.classList.toggle("active", button.dataset.view === name);
    });
    document.querySelectorAll(".view").forEach((view) => {
      view.classList.toggle("active", view.id === `view-${name}`);
    });
    const titles = {
      command: "Command Center",
      scanner: "Security Scanner",
      lab: "Exploit Lab",
      registry: "Attestation Registry",
      wallet: "Wallet & Identity",
      rules: "System & Rules"
    };
    $("breadcrumbTitle").textContent = titles[name] || name;
    document.querySelectorAll("[data-go-scanner], [data-go-registry]").forEach(() => {});
    closeSidebar();
  }

  function openSidebar() {
    $("sidebar").classList.add("open");
    $("sidebarBackdrop").classList.add("open");
  }

  function closeSidebar() {
    $("sidebar").classList.remove("open");
    $("sidebarBackdrop").classList.remove("open");
  }

  function updateEngineStatus(ready, detail) {
    const text = ready ? "Engine ready" : "Engine unavailable";
    $("engineStatus").innerHTML = `<span class="status-dot ${ready ? "sage" : "coral"}"></span><span>${esc(text)}</span>`;
    $("commandEngine").textContent = ready ? "Operational" : "Unavailable";
    $("commandEngineDetail").textContent = detail || (ready ? "Go WASM analyzer" : "Check WASM asset");
  }

  function ensureAdenaIntegration() {
    if (!adenaIntegration) {
      adenaIntegration = AdenaIntegration.create({
        provider: window.adena || null,
        appName: "GnoSentinel",
        chainId: CHAIN_ID,
        rpcUrl: DEFAULT_RPC,
        pkgPath: REGISTRY_REALM,
        onStateChange: renderWalletState
      });
    } else {
      adenaIntegration.setProvider(window.adena || null);
    }
    return adenaIntegration;
  }

  function renderWalletState(state) {
    const account = state.account;
    const network = state.network;
    const isConnected = state.status === "connected";
    const wrongNetwork = state.status === "wrong-network";

    $("connectAdenaBtn").textContent = isConnected
      ? `${account.address.slice(0, 8)}…${account.address.slice(-5)}`
      : wrongNetwork ? "Wrong network" : "Connect Adena";
    $("walletConnectBtn").textContent = isConnected ? "Reconnect Adena" : "Connect Adena";
    $("walletStatusTitle").textContent = isConnected
      ? "Adena connected"
      : wrongNetwork ? "Network mismatch" : state.status === "connecting" ? "Connecting" : "Not connected";
    $("walletStatusDetail").textContent = isConnected
      ? "The wallet account is available for attestation actions."
      : state.error || "Connect Adena to use on-chain attestation actions.";
    $("commandWallet").textContent = isConnected ? "Connected" : wrongNetwork ? "Wrong network" : "Disconnected";
    $("commandWalletDetail").textContent = isConnected
      ? account.address
      : wrongNetwork ? `Expected ${CHAIN_ID}` : "No account connected";
    $("walletAddress").textContent = account?.address || "Not available";
    $("walletChain").textContent = network?.chainId || account?.chainId || "Not available";
    $("walletRpc").textContent = network?.rpcUrl || "Not available";
    $("walletCoins").textContent = account?.coins || "Not available";
    $("walletNetworkBadge").textContent = network?.chainId || "Unknown network";
    $("walletNetworkBadge").className = `badge ${network?.chainId === CHAIN_ID ? "verified" : "neutral"}`;
    $("walletSwitchBtn").hidden = !wrongNetwork;

    if (!state.providerAvailable) {
      $("walletStatusDetail").textContent = "Adena extension was not detected in this browser.";
    }
  }

  async function connectAdena() {
    const integration = ensureAdenaIntegration();
    try {
      await integration.connect();
    } catch (_) {}
  }

  async function callAdenaContract(funcName, args, memo) {
    const integration = ensureAdenaIntegration();
    return integration.callContract(funcName, args, memo);
  }

  function renderRecentScans() {
    const body = $("recentScansBody");
    if (!recentScans.length) {
      body.innerHTML = `<tr><td colspan="4" class="empty-state">No local scans yet</td></tr>`;
      return;
    }
    body.innerHTML = recentScans.slice(0, 6).map((scan) => `
      <tr>
        <td class="mono">${esc(scan.target)}</td>
        <td>${esc(scan.grade)} <span class="mono">${esc(scan.score)}</span></td>
        <td class="mono">${scan.critical}/${scan.high}/${scan.medium}/${scan.low}</td>
        <td><span class="badge verified">Complete</span></td>
      </tr>
    `).join("");
  }

  async function loadRules() {
    try {
      const response = await fetch("/api/rules");
      if (response.ok) {
        rulesCatalog = await response.json();
      }
    } catch (_) {}
    if (!rulesCatalog.length) {
      const catalog = window.gnosentinelRules || window.ironcladRules || null;
      if (catalog) rulesCatalog = catalog;
    }
    renderRules();
  }

  async function loadHealth() {
    try {
      const response = await fetch("/api/health");
      if (response.ok) {
        const health = await response.json();
        $("systemStatusList").innerHTML =
          `<div><dt>Analyzer</dt><dd>${esc(health.version || "unknown")}</dd></div>` +
          `<div><dt>HTTP API</dt><dd>Available</dd></div>` +
          `<div><dt>WASM</dt><dd id="systemWasmStatus">Checking</dd></div>` +
          `<div><dt>Registry RPC</dt><dd>${esc(health.rpc || "unknown")}</dd></div>`;
        $("commandNetworkDetail").textContent = "HTTP API available";
      } else {
        throw new Error("HTTP API unavailable");
      }
    } catch (error) {
      $("systemStatusList").innerHTML =
        `<div><dt>Analyzer</dt><dd>WASM only</dd></div>` +
        `<div><dt>HTTP API</dt><dd>Unavailable</dd></div>` +
        `<div><dt>WASM</dt><dd id="systemWasmStatus">Checking</dd></div>` +
        `<div><dt>Registry RPC</dt><dd>${esc(DEFAULT_RPC)}</dd></div>`;
      $("commandNetworkDetail").textContent = "Direct RPC mode";
    }
  }

  function renderRules() {
    $("ruleCountBadge").textContent = rulesCatalog.length ? `${rulesCatalog.length} rules` : "Rules unavailable";
    if (!rulesCatalog.length) {
      $("rulesList").innerHTML = `<div class="empty-state large">Rule metadata is unavailable.</div>`;
      return;
    }
    $("rulesList").innerHTML = rulesCatalog.map((rule) => `
      <article class="rule-row">
        <strong>${esc(rule.id)}</strong>
        <span class="threat">${esc(rule.threatClass)}</span>
        <span class="severity">${esc(rule.severity)}</span>
        <span class="title">${esc(rule.title)}${rule.confidence ? ` · ${esc(rule.confidence)} · ${esc(rule.evidence)}` : ""}</span>
      </article>
    `).join("");
  }

  function setGrade(element, grade) {
    element.textContent = grade || "—";
    element.className = "grade-display";
    if (grade === "A+" || grade === "A") element.classList.add("good");
    else if (grade === "B" || grade === "C") element.classList.add("warn");
    else if (grade === "D" || grade === "F") element.classList.add("bad");
  }

  function renderFindings(findings) {
    const container = $("findingsList");
    const filtered = (findings || []).filter((finding) =>
      currentFindingFilter === "ALL" || finding.severity === currentFindingFilter
    );
    if (!filtered.length) {
      container.innerHTML = `<div class="empty-state large">${findings?.length ? "No findings match this severity filter." : "No security findings detected."}</div>`;
      return;
    }
    container.innerHTML = filtered.map((finding) => `
      <article class="finding-card ${esc(finding.severity)}">
        <div class="finding-head">
          <span class="finding-id">${esc(finding.severity)} · ${esc(finding.ruleId)}</span>
          <span class="finding-meta">${esc(finding.confidence || "MEDIUM")} · ${esc(finding.evidence || "HEURISTIC")}</span>
        </div>
        <div class="finding-meta">${esc(finding.threatClass)} · ${esc(finding.file)}:${finding.line}:${finding.column || 1}</div>
        <div class="finding-message">${esc(finding.message)}</div>
        ${finding.snippet ? `<div class="finding-snippet">${esc(finding.snippet)}</div>` : ""}
        <div class="finding-remediation">Remediation: ${esc(finding.remediation)}</div>
      </article>
    `).join("");
  }

  function setScanActionsEnabled(enabled) {
    $("exportSarifBtn").disabled = !enabled;
    $("exportJsonBtn").disabled = !enabled;
    $("publishAdenaBtn").disabled = !enabled;
  }

  function clearScanResultDisplay(title, detail) {
    setGrade($("gradeDisplay"), "—");
    $("verdictTitle").textContent = title;
    $("verdictMeta").textContent = detail;
    $("digestLine").textContent = "";
    $("findingsList").innerHTML = `<div class="empty-state large">${esc(detail)}</div>`;
    setCommandMetrics(null);
  }

  function invalidateScanResult() {
    scanGeneration++;
    lastScanData = null;
    lastScanSnapshot = null;
    setScanActionsEnabled(false);
    clearScanResultDisplay("Inputs changed", "Run analysis again to update this result.");
  }

  function beginScan(title, detail) {
    scanGeneration++;
    lastScanData = null;
    lastScanSnapshot = null;
    setScanActionsEnabled(false);
    setCommandMetrics(null);
    setScannerLoading(title, detail);
    return scanGeneration;
  }

  function failScan(generation, title, error) {
    if (generation !== scanGeneration) return;
    lastScanData = null;
    lastScanSnapshot = null;
    setScanActionsEnabled(false);
    setCommandMetrics(null);
    setScannerLoading(title, error?.message || String(error));
  }

  function selectedScanMode() {
    return document.querySelector(".segmented-button.active")?.dataset.scanMode || "source";
  }

  function scanInputsMatch(snapshot) {
    if (!snapshot || selectedScanMode() !== snapshot.mode) return false;
    if (snapshot.mode === "source") {
      const target = $("sourceTarget").value.trim() || DEFAULT_TARGET;
      return $("sourceEditor").value === snapshot.source && target === snapshot.target;
    }
    const rpc = $("rpcInput").value.trim() || DEFAULT_RPC;
    const pkg = $("pkgInput").value.trim();
    return rpc === snapshot.rpcInput && pkg === snapshot.pkgInput;
  }

  function currentScanData() {
    if (!lastScanData || !lastScanSnapshot) return null;
    if (!scanInputsMatch(lastScanSnapshot)) {
      invalidateScanResult();
      return null;
    }
    return lastScanData;
  }

  function validateScanResponse(data) {
    const report = data?.report;
    if (!report || typeof report.target !== "string" ||
        !/^[a-f0-9]{64}$/i.test(report.sourceHash || "") ||
        !/^[a-f0-9]{64}$/i.test(report.reportDigest || "") ||
        typeof report.grade !== "string" || !Number.isFinite(report.score) ||
        !report.counts || !Array.isArray(report.findings) && report.findings != null) {
      throw new Error("Analyzer returned an invalid scan response.");
    }
    return data;
  }

  function renderScannerResult(data, snapshot, generation) {
    if (generation !== scanGeneration || !scanInputsMatch(snapshot)) return;
    validateScanResponse(data);
    lastScanData = data;
    lastScanSnapshot = snapshot;
    const report = data.report;
    setGrade($("gradeDisplay"), report.grade);
    $("verdictTitle").textContent = `${report.target} — Grade ${report.grade} (${report.score}/100)`;
    $("verdictMeta").textContent = `${report.filesScanned} files · Critical ${report.counts.critical} · High ${report.counts.high} · Medium ${report.counts.medium} · Low ${report.counts.low}`;
    $("digestLine").textContent = `SOURCE ${report.sourceHash}  REPORT ${report.reportDigest}`;
    renderFindings(report.findings);
    setScanActionsEnabled(true);
    setCommandMetrics(report.counts);
    saveRecentScan(report, data.mode || "source");
  }

  function setCommandMetrics(counts) {
    $("metricCritical").textContent = counts?.critical ?? "—";
    $("metricHigh").textContent = counts?.high ?? "—";
    $("metricMedium").textContent = counts?.medium ?? "—";
    $("metricLow").textContent = counts?.low ?? "—";
  }

  function setScannerLoading(title, detail) {
    setGrade($("gradeDisplay"), "...");
    $("verdictTitle").textContent = title;
    $("verdictMeta").textContent = detail;
    $("digestLine").textContent = "";
    $("findingsList").innerHTML = `<div class="empty-state large">${esc(detail)}</div>`;
  }

  async function requestScanAPI(endpoint, payload) {
    let response;
    try {
      response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify(payload)
      });
    } catch (error) {
      if (error?.name === "TypeError") return null;
      throw error;
    }
    let data;
    try {
      data = await response.json();
    } catch (_) {
      if (response.status === 404 || response.status === 405) return null;
      throw new Error("Analysis API returned invalid JSON.");
    }
    if (response.status === 404 && data?.error) {
      throw new Error(data.error);
    }
    if (response.status === 404) return null;
    if (response.status === 405) return null;
    if (!response.ok) {
      throw new Error(data?.error || `Analysis API returned HTTP ${response.status}`);
    }
    return validateScanResponse(data);
  }

  async function scanSource() {
    const source = $("sourceEditor").value;
    const target = $("sourceTarget").value.trim() || DEFAULT_TARGET;
    const snapshot = { mode: "source", source, target };
    const generation = beginScan("Analyzing source", "Running the deterministic analyzer");
    if (!source.trim()) {
      setScannerLoading("Source is required", "Paste Gno source before running analysis.");
      return;
    }
    try {
      let data = null;
      if (location.protocol === "http:" || location.protocol === "https:") {
        data = await requestScanAPI("/api/scan/source", {
            target,
            filename: "contract.gno",
            source,
            chainId: CHAIN_ID
        });
      }
      if (!data) {
        data = runWASMAnalyze(target, { "contract.gno": source });
        data.wasmFallback = true;
      }
      data.mode = "source";
      renderScannerResult(data, snapshot, generation);
    } catch (error) {
      failScan(generation, "Analysis failed", error);
    }
  }

  async function scanRemote() {
    const rpcInput = $("rpcInput").value.trim() || DEFAULT_RPC;
    const pkgInput = $("pkgInput").value.trim();
    const snapshot = { mode: "remote", rpcInput, pkgInput };
    const generation = beginScan("Fetching live source", "Validating the Gno.land mainnet RPC and package path.");
    try {
      const rpc = validateBrowserRPCUrl(rpcInput);
      const pkg = validatePackagePath(pkgInput);
      let data = null;
      if (location.protocol === "http:" || location.protocol === "https:") {
        data = await requestScanAPI("/api/scan/remote", {
          rpc,
          pkgPath: pkg,
          chainId: CHAIN_ID
        });
      }
      if (!data) {
        const files = await fetchRemoteFiles(rpc, pkg);
        data = runWASMAnalyze(pkg, files);
        data.sourceFiles = files;
        try {
          const raw = await abciQuery(rpc, "vm/qrender", `${REGISTRY_REALM}:json/pkg/${pkg}`);
          data.onChainAttestation = JSON.parse(raw);
        } catch (_) {
          data.onChainAttestation = null;
        }
        data.wasmFallback = true;
      }
      data.mode = "remote";
      renderScannerResult(data, snapshot, generation);
    } catch (error) {
      failScan(generation, "Remote scan failed", error);
    }
  }

  function runScanner() {
    const active = selectedScanMode();
    if (active === "remote") return scanRemote();
    return scanSource();
  }

  function downloadFile(name, text, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportSARIF() {
    const scanData = currentScanData();
    if (!scanData) return;
    const report = scanData.report;
    const sarif = {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [{
        tool: { driver: { name: "GnoSentinel", version: report.analyzerVersion } },
        results: (report.findings || []).map((finding) => ({
          ruleId: finding.ruleId,
          level: finding.severity === "CRITICAL" || finding.severity === "HIGH" ? "error" : finding.severity === "MEDIUM" ? "warning" : "note",
          message: { text: `${finding.message} Remediation: ${finding.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: finding.file }, region: { startLine: finding.line, startColumn: finding.column || 1 } } }],
          properties: { confidence: finding.confidence, evidence: finding.evidence, threatClass: finding.threatClass }
        }))
      }]
    };
    const slug = report.target.replace(/[^a-zA-Z0-9_-]+/g, "_");
    downloadFile(`${slug}.sarif.json`, JSON.stringify(sarif, null, 2), "application/sarif+json");
  }

  async function publishAttestation() {
    const scanData = currentScanData();
    if (!scanData) return;
    const report = scanData.report;
    const unsupportedRules = (report.rulesTriggered || []).filter((rule) => !V1_REGISTRY_RULES.has(rule));
    if (unsupportedRules.length) {
      $("walletActivity").innerHTML =
        `<div class="finding-card MEDIUM"><div class="finding-id">PublishAttestation unavailable</div><div class="finding-message">The deployed V1 registry does not accept these analyzer rules: ${esc(unsupportedRules.join(", "))}. No transaction was sent.</div></div>`;
      return;
    }

    const scanInputs = [
      $("sourceEditor"), $("sourceTarget"), $("rpcInput"), $("pkgInput"),
      $("runScannerBtn"), $("clearScannerBtn"), $("scanRemoteTopBtn"),
      ...document.querySelectorAll(".segmented-button")
    ];
    const originalDisabled = scanInputs.map((element) => element.disabled);
    scanInputs.forEach((element) => { element.disabled = true; });
    setScanActionsEnabled(false);
    let published = false;
    try {
      if (currentScanData() !== scanData) {
        throw new Error("Scan inputs changed; rerun analysis before publishing.");
      }
      const response = await callAdenaContract(
        "PublishAttestation",
        [
          report.target,
          report.sourceHash,
          report.reportDigest,
          report.analyzerVersion,
          String(report.counts.critical),
          String(report.counts.high),
          String(report.counts.medium),
          String(report.counts.low),
          String(report.counts.info),
          (report.rulesTriggered || []).join(","),
          `GnoSentinel WASM audit: Grade ${report.grade} (${report.score}/100)`,
          "https://github.com/Felix-365/GnoSentinel"
        ],
        `GnoSentinel PublishAttestation ${report.target}`
      );
      published = true;
      $("walletActivity").innerHTML =
        `<div class="finding-card HIGH"><div class="finding-id">PublishAttestation</div><div class="finding-message">Transaction accepted: ${esc(response.data?.hash || "hash unavailable")}</div></div>`;
    } catch (error) {
      $("walletActivity").innerHTML =
        `<div class="finding-card MEDIUM"><div class="finding-id">PublishAttestation</div><div class="finding-message">${esc(error.message || "Adena transaction was not completed.")}</div></div>`;
    } finally {
      scanInputs.forEach((element, index) => { element.disabled = originalDisabled[index]; });
      setScanActionsEnabled(Boolean(currentScanData()));
    }
    if (published) await loadRegistry();
  }

  function initLab() {
    $("scenarioList").innerHTML = SCENARIOS.map((scenario, index) =>
      `<button class="scenario-button ${index === 0 ? "active" : ""}" data-scenario="${index}">${esc(scenario.title)}</button>`
    ).join("");
    document.querySelectorAll(".scenario-button").forEach((button) => {
      button.addEventListener("click", () => selectScenario(Number(button.dataset.scenario)));
    });
    selectScenario(0);
  }

  function selectScenario(index) {
    activeScenario = index;
    document.querySelectorAll(".scenario-button").forEach((button) =>
      button.classList.toggle("active", Number(button.dataset.scenario) === index)
    );
    $("scenarioTitle").textContent = SCENARIOS[index].title;
    $("labEditor").value = SCENARIOS[index].vulnerable;
    analyzeLab();
  }

  function analyzeLab() {
    if (!wasmReady) {
      $("labVerdict").textContent = "WASM analyzer unavailable";
      return;
    }
    try {
      const source = $("labEditor").value;
      const data = runWASMAnalyze("gno.land/r/sandbox/demo", { "scenario.gno": source });
      const report = data.report;
      setGrade($("labGrade"), report.grade);
      $("labVerdict").textContent = `Grade ${report.grade} (${report.score}/100) · ${report.findings.length} finding(s)`;
      renderLabCode(source, report.findings);
      $("labFindings").innerHTML = report.findings.length
        ? report.findings.map((finding) =>
          `<article class="finding-card ${esc(finding.severity)}"><div class="finding-id">${esc(finding.ruleId)} · ${esc(finding.severity)}</div><div class="finding-meta">${esc(finding.confidence || "MEDIUM")} · ${esc(finding.evidence || "HEURISTIC")}</div><div class="finding-message">${esc(finding.message)}</div></article>`
        ).join("")
        : `<div class="empty-state large">No findings detected in this source variant.</div>`;
    } catch (error) {
      $("labVerdict").textContent = error.message;
    }
  }

  function renderLabCode(source, findings) {
    const lineHits = {};
    for (const finding of findings) {
      const existing = lineHits[finding.line];
      if (!existing || finding.severity === "CRITICAL" ||
        (finding.severity === "HIGH" && existing !== "CRITICAL")) {
        lineHits[finding.line] = finding.severity;
      }
    }
    $("labCodeView").innerHTML = source.split("\n").map((line, index) => {
      const severity = lineHits[index + 1];
      return `<div class="code-line ${severity ? `hit-${severity}` : ""}"><span class="line-number">${index + 1}</span><span>${esc(line)}</span></div>`;
    }).join("");
  }

  function registryText(value) {
    return typeof value === "string" || typeof value === "number" || typeof value === "boolean"
      ? String(value)
      : "";
  }

  function registryTextCell(value, className = "") {
    const cell = document.createElement("td");
    if (className) cell.className = className;
    cell.textContent = registryText(value);
    return cell;
  }

  function registryBadge(value, className) {
    const badge = document.createElement("span");
    badge.className = `badge ${className}`;
    badge.textContent = registryText(value);
    return badge;
  }

  function setRegistryMessage(body, colspan, message) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = colspan;
    cell.className = "empty-state";
    cell.textContent = message;
    row.appendChild(cell);
    body.replaceChildren(row);
  }

  function isValidRegistryID(value) {
    return Number.isSafeInteger(value) && value >= 0;
  }

  function verificationDiagnostics(result, record) {
    const checks = [
      ["Record structure", result.structuralValidity],
      ["Digest", result.digestIntegrity],
      ["Registry", result.registryIntegrity],
      ["Source", result.sourceAvailability],
      ["Reproduction", result.reproducibility],
      ["Report metadata", result.reportMetadata]
    ];
    const details = checks
      .filter(([, check]) => check && ["mismatch", "invalid", "unavailable"].includes(check.status))
      .map(([label, check]) => {
        const message = registryText(check.message);
        return message ? `${label}: ${message}` : "";
      })
      .filter(Boolean);

    const addDifference = (label, expected, actual) => {
      const expectedText = registryText(expected);
      const actualText = registryText(actual);
      if (expectedText && actualText && expectedText !== actualText) {
        details.push(`${label}: expected ${expectedText}; recomputed ${actualText}`);
      }
    };

    if (result.reproducibility?.status === "mismatch") {
      addDifference("Source hash", record.sourceHash, result.recomputedSource);
      addDifference("Report digest", record.reportDigest, result.recomputedReport);
      addDifference("Attestation digest", record.digest, result.recomputedDigest);
    }
    if (result.registryIntegrity?.status === "mismatch") {
      addDifference("Package target", record.targetPkgPath, result.pkgPath);
    }
    if (result.reportMetadata?.status === "mismatch") {
      addDifference("Grade", record.grade, result.grade);
      addDifference("Score", record.score, result.score);
    }
    return details;
  }

  function renderVerificationResult(cell, result, record) {
    const status = registryText(result.overall);
    const statusClass = new Set(["verified", "partial", "mismatch", "invalid", "unavailable"]).has(status)
      ? status
      : "unavailable";
    const badge = registryBadge(status.toUpperCase(), statusClass);
    const details = verificationDiagnostics(result, record);
    if (status !== "verified" && !details.length) {
      details.push("No failed-check details were returned by the verifier.");
    }
    const nodes = [badge];
    for (const message of details) {
      const detail = document.createElement("small");
      detail.className = "verification-detail";
      detail.textContent = message;
      nodes.push(detail);
    }
    cell.replaceChildren(...nodes);
  }

  function renderVerificationFailure(cell, message) {
    const badge = registryBadge("UNAVAILABLE", "unavailable");
    const detail = document.createElement("small");
    detail.className = "verification-detail";
    detail.textContent = registryText(message);
    cell.replaceChildren(badge, detail);
  }

  async function loadRegistry() {
    const rpc = $("rpcInput")?.value.trim() || DEFAULT_RPC;
    setRegistryMessage($("registryTableBody"), 8, "Loading live attestations");
    try {
      const [summaryRaw, recordsRaw] = await Promise.all([
        abciQuery(rpc, "vm/qrender", `${REGISTRY_REALM}:json/summary`),
        abciQuery(rpc, "vm/qrender", `${REGISTRY_REALM}:json/attestations`)
      ]);
      const summary = JSON.parse(summaryRaw);
      const records = JSON.parse(recordsRaw);
      if (!summary || typeof summary !== "object" || Array.isArray(summary) ||
          !Array.isArray(records) ||
          !records.every((record) => record && typeof record === "object" && !Array.isArray(record))) {
        throw new Error("Registry returned malformed data");
      }
      registryAttestations = records;
      $("registryAttestationCount").textContent = registryText(summary.attestations ?? "0");
      $("registryPackageCount").textContent = registryText(summary.packages ?? "0");
      $("registryAuditorCount").textContent = registryText(summary.auditors ?? "0");
      $("registryChallengeCount").textContent = registryText(summary.challenges ?? "0");
      $("registryHeight").textContent = summary.height ? `Block ${registryText(summary.height)}` : "Block height unavailable";
      $("commandRegistry").textContent = `${registryText(summary.attestations ?? 0)} records`;
      $("commandRegistryDetail").textContent = `${registryText(summary.packages ?? 0)} packages`;
      $("sidebarNetworkStatus").textContent = "Registry reachable";
      $("sidebarNetworkDot").className = "status-dot sage";
      $("commandNetwork").textContent = CHAIN_ID;
      renderRegistry();
      renderRecentAttestations();
    } catch (error) {
      registryAttestations = [];
      setRegistryMessage($("registryTableBody"), 8, `Registry unavailable: ${registryText(error.message)}`);
      $("registryAttestationCount").textContent = "—";
      $("registryPackageCount").textContent = "—";
      $("registryAuditorCount").textContent = "—";
      $("registryChallengeCount").textContent = "—";
      $("registryHeight").textContent = "Network status unavailable";
      $("commandRegistry").textContent = "Unavailable";
      $("commandRegistryDetail").textContent = "RPC query failed";
      setRegistryMessage($("recentAttestationsBody"), 3, "Registry unavailable");
      $("sidebarNetworkStatus").textContent = "RPC unavailable";
      $("sidebarNetworkDot").className = "status-dot coral";
      $("commandNetworkDetail").textContent = "Registry RPC failed";
    }
  }

  function renderRecentAttestations() {
    const body = $("recentAttestationsBody");
    if (!registryAttestations.length) {
      setRegistryMessage(body, 3, "No attestations loaded");
      return;
    }
    body.replaceChildren();
    for (const record of registryAttestations.slice(0, 6)) {
      const row = document.createElement("tr");
      row.appendChild(registryTextCell(record.targetPkgPath, "mono"));
      const gradeCell = document.createElement("td");
      gradeCell.textContent = `${registryText(record.grade)} `;
      const score = document.createElement("span");
      score.className = "mono";
      score.textContent = registryText(record.score);
      gradeCell.appendChild(score);
      row.appendChild(gradeCell);
      const statusCell = document.createElement("td");
      statusCell.appendChild(registryBadge(record.status, record.status === "valid" ? "verified" : "unavailable"));
      row.appendChild(statusCell);
      body.appendChild(row);
    }
  }

  function renderRegistry() {
    const body = $("registryTableBody");
    registryVerificationCells = new Map();
    if (!registryAttestations.length) {
      setRegistryMessage(body, 8, "No on-chain attestations found");
      return;
    }
    body.replaceChildren();
    for (const record of registryAttestations) {
      const row = document.createElement("tr");
      row.appendChild(registryTextCell(`#${registryText(record.id)}`, "mono"));
      row.appendChild(registryTextCell(record.targetPkgPath, "mono"));
      row.appendChild(registryTextCell(record.analyzerVersion, "mono"));
      const gradeCell = document.createElement("td");
      gradeCell.textContent = `${registryText(record.grade)} `;
      const score = document.createElement("span");
      score.className = "mono";
      score.textContent = registryText(record.score);
      gradeCell.appendChild(score);
      row.appendChild(gradeCell);
      row.appendChild(registryTextCell(
        [record.critical, record.high, record.medium, record.low].map(registryText).join("/"),
        "mono"
      ));
      const statusCell = document.createElement("td");
      statusCell.appendChild(registryBadge(record.status, record.status === "valid" ? "verified" : "unavailable"));
      row.appendChild(statusCell);

      const verificationCell = document.createElement("td");
      verificationCell.appendChild(registryBadge("Not checked", "neutral"));
      row.appendChild(verificationCell);
      registryVerificationCells.set(record, verificationCell);

      const actionCell = document.createElement("td");
      const button = document.createElement("button");
      button.type = "button";
      button.className = "text-button";
      button.textContent = "Verify";
      button.disabled = !isValidRegistryID(record.id);
      button.addEventListener("click", () => verifyAttestation(record, verificationCell));
      actionCell.appendChild(button);
      row.appendChild(actionCell);
      body.appendChild(row);
    }
  }

  async function verifyAttestation(record, cell) {
    if (!record || !cell || !isValidRegistryID(record.id)) return;
    cell.replaceChildren(registryBadge("Fetching source", "neutral"));
    const rpc = $("rpcInput")?.value.trim() || DEFAULT_RPC;
    let files = {};
    let sourceError = "";
    try {
      files = await fetchRemoteFiles(rpc, record.targetPkgPath);
    } catch (error) {
      sourceError = error.message;
    }
    try {
      const result = runWASMVerify({
        chainId: CHAIN_ID,
        pkgPath: record.targetPkgPath,
        record,
        recordAvailable: true,
        sourceFiles: files,
        sourceAvailable: !sourceError,
        sourceError
      });
      renderVerificationResult(cell, result, record);
    } catch (error) {
      renderVerificationFailure(cell, error.message);
    }
  }

  async function verifyAllAttestations() {
    for (const record of registryAttestations) {
      await verifyAttestation(record, registryVerificationCells.get(record));
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((button) =>
      button.addEventListener("click", () => switchView(button.dataset.view))
    );
    document.querySelectorAll("[data-go-scanner]").forEach((button) =>
      button.addEventListener("click", () => switchView("scanner"))
    );
    document.querySelectorAll("[data-go-registry]").forEach((button) =>
      button.addEventListener("click", () => switchView("registry"))
    );
    $("menuButton").addEventListener("click", openSidebar);
    $("sidebarClose").addEventListener("click", closeSidebar);
    $("sidebarBackdrop").addEventListener("click", closeSidebar);
    $("connectAdenaBtn").addEventListener("click", connectAdena);
    $("walletConnectBtn").addEventListener("click", connectAdena);
    $("walletSwitchBtn").addEventListener("click", async () => {
      try {
        await ensureAdenaIntegration().switchNetwork();
      } catch (_) {}
    });

    document.querySelectorAll(".segmented-button").forEach((button) => {
      button.addEventListener("click", () => {
        document.querySelectorAll(".segmented-button").forEach((item) => item.classList.remove("active"));
        button.classList.add("active");
        invalidateScanResult();
        const remote = button.dataset.scanMode === "remote";
        $("sourceScanControls").hidden = remote;
        $("remoteScanControls").hidden = !remote;
      });
    });
    $("runScannerBtn").addEventListener("click", runScanner);
    $("sourceEditor").addEventListener("input", invalidateScanResult);
    $("sourceTarget").addEventListener("input", invalidateScanResult);
    $("rpcInput").addEventListener("input", invalidateScanResult);
    $("pkgInput").addEventListener("input", invalidateScanResult);
    $("scanRemoteTopBtn").addEventListener("click", () => {
      switchView("scanner");
      document.querySelector('.segmented-button[data-scan-mode="remote"]').click();
      runScanner();
    });
    $("clearScannerBtn").addEventListener("click", () => {
      $("sourceEditor").value = "";
      invalidateScanResult();
      clearScanResultDisplay("Ready to scan", "No result generated");
    });
    $("exportSarifBtn").addEventListener("click", exportSARIF);
    $("exportJsonBtn").addEventListener("click", () => {
      const scanData = currentScanData();
      if (!scanData) return;
      const slug = scanData.report.target.replace(/[^a-zA-Z0-9_-]+/g, "_");
      downloadFile(`${slug}.gnosentinel.json`, JSON.stringify(scanData, null, 2), "application/json");
    });
    $("publishAdenaBtn").addEventListener("click", publishAttestation);

    document.querySelectorAll(".filter").forEach((button) => {
      button.addEventListener("click", () => {
        currentFindingFilter = button.dataset.severity;
        document.querySelectorAll(".filter").forEach((item) => item.classList.remove("active"));
        button.classList.add("active");
        if (lastScanData) renderFindings(lastScanData.report.findings);
      });
    });

    $("labEditor").addEventListener("input", analyzeLab);
    $("restoreScenarioBtn").addEventListener("click", () => selectScenario(activeScenario));
    $("applySafeScenarioBtn").addEventListener("click", () => {
      $("labEditor").value = SCENARIOS[activeScenario].safe;
      analyzeLab();
    });

    $("refreshRegistryBtn").addEventListener("click", loadRegistry);
    $("verifyAllRegistryBtn").addEventListener("click", verifyAllAttestations);
    $("refreshCommandBtn").addEventListener("click", async () => {
      await Promise.all([loadHealth(), loadRegistry(), loadRules()]);
    });
  }

  async function bootstrap() {
    bindEvents();
    initLab();
    renderRecentScans();
    ensureAdenaIntegration();
    await initWASM();
    await Promise.all([loadHealth(), loadRules()]);
    await loadRegistry();
  }

  bootstrap();
})();
