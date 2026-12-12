(function () {
  "use strict";

  const CHAIN_ID = "onyx-1";
  const DEFAULT_RPC = "https://rpc.onyx.testnets.gno.land:443";
  const IRONCLAD_REALM = "gno.land/r/g1zt8w45ecxhlsdse7hd5gwr6xzcaxy9zsej6hl2/ironclad";
  const $ = (id) => document.getElementById(id);

  let wasmReady = false;
  let adenaIntegration = null;
  let lastScanData = null;
  let registryAttestations = [];
  let rulesCatalog = [];
  let currentFindingFilter = "ALL";
  let activeScenario = 0;
  let recentScans = loadRecentScans();
  let sourceScanGeneration = 0;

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

  async function abciQuery(rpcUrl, path, data) {
    const rpc = rpcUrl.replace(/\/+$/, "");
    const url = `${rpc}/abci_query?path=${encodeURIComponent(`"${path}"`)}&data=0x${toHexUtf8(data)}`;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`RPC HTTP ${response.status}`);
    const envelope = await response.json();
    const base = envelope?.result?.response?.ResponseBase;
    if (base?.Error) throw new Error("RPC returned an application error");
    if (!base?.Data) return "";
    const binary = atob(base.Data);
    return new TextDecoder().decode(Uint8Array.from(binary, (char) => char.charCodeAt(0)));
  }

  async function fetchRemoteFiles(rpcUrl, pkgPath) {
    const pkg = pkgPath.replace(/^\/+|\/+$/g, "");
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
        typeof window.ironcladAnalyzeWASM === "function" &&
        typeof window.ironcladVerifyWASM === "function";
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
    const raw = window.ironcladAnalyzeWASM(target, CHAIN_ID, JSON.stringify(files));
    const result = JSON.parse(raw);
    if (result.error) throw new Error(result.error);
    return result;
  }

  function runWASMVerify(input) {
    if (!wasmReady) throw new Error("The Go WASM verifier is not ready.");
    const raw = window.ironcladVerifyWASM(JSON.stringify(input));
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
        pkgPath: IRONCLAD_REALM,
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
      const catalog = window.ironcladRules || null;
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

  function renderScannerResult(data) {
    lastScanData = data;
    const report = data.report;
    setGrade($("gradeDisplay"), report.grade);
    $("verdictTitle").textContent = `${report.target} — Grade ${report.grade} (${report.score}/100)`;
    $("verdictMeta").textContent = `${report.filesScanned} files · Critical ${report.counts.critical} · High ${report.counts.high} · Medium ${report.counts.medium} · Low ${report.counts.low}`;
    $("digestLine").textContent = `SOURCE ${report.sourceHash}  REPORT ${report.reportDigest}`;
    renderFindings(report.findings);
    $("exportSarifBtn").disabled = false;
    $("exportJsonBtn").disabled = false;
    $("publishAdenaBtn").disabled = false;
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

  async function scanSource() {
    const source = $("sourceEditor").value;
    const target = $("sourceTarget").value.trim() || "gno.land/r/sandbox/contract";
    const generation = ++sourceScanGeneration;
    const submittedSource = source;
    if (!source.trim()) {
      sourceScanGeneration++;
      setScannerLoading("Source is required", "Paste Gno source before running analysis.");
      return;
    }
    setScannerLoading("Analyzing source", "Running the deterministic Go WASM analyzer");
    try {
      let data = null;
      try {
        const response = await fetch("/api/scan/source", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          cache: "no-store",
          body: JSON.stringify({
            target,
            filename: "contract.gno",
            source: submittedSource,
            chainId: CHAIN_ID
          })
        });
        if (!response.ok) {
          const payload = await response.json().catch(() => ({}));
          throw new Error(payload.error || `Source analysis API returned HTTP ${response.status}`);
        }
        data = await response.json();
        data.mode = "source";
      } catch (apiError) {
        if (location.protocol === "http:" || location.protocol === "https:") {
          data = runWASMAnalyze(target, { "contract.gno": submittedSource });
          data.mode = "source";
          data.wasmFallback = true;
        } else {
          throw apiError;
        }
      }
      if (generation !== sourceScanGeneration || $("sourceEditor").value !== submittedSource) {
        return;
      }
      renderScannerResult(data);
    } catch (error) {
      if (generation === sourceScanGeneration) {
        setScannerLoading("Analysis failed", error.message);
      }
    }
  }

  async function scanRemote() {
    const rpc = $("rpcInput").value.trim() || DEFAULT_RPC;
    const pkg = $("pkgInput").value.trim();
    if (!pkg) {
      setScannerLoading("Package path is required", "Enter a Gno realm or pure package path.");
      return;
    }
    setScannerLoading("Fetching live source", `Querying vm/qfile at ${rpc}`);
    try {
      const files = await fetchRemoteFiles(rpc, pkg);
      const data = runWASMAnalyze(pkg, files);
      data.mode = "remote";
      data.sourceFiles = files;
      try {
        const raw = await abciQuery(rpc, "vm/qrender", `${IRONCLAD_REALM}:json/pkg/${pkg}`);
        data.onChainAttestation = JSON.parse(raw);
      } catch (_) {
        data.onChainAttestation = null;
      }
      renderScannerResult(data);
    } catch (error) {
      setScannerLoading("Remote scan failed", error.message);
    }
  }

  function runScanner() {
    const active = document.querySelector(".segmented-button.active")?.dataset.scanMode || "source";
    if (active === "remote") scanRemote();
    else scanSource();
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
    if (!lastScanData) return;
    const report = lastScanData.report;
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
    if (!lastScanData) return;
    const report = lastScanData.report;
    try {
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
          "https://github.com/mevlanayalcin/ironclad"
        ],
        `GnoSentinel PublishAttestation ${report.target}`
      );
      $("walletActivity").innerHTML =
        `<div class="finding-card HIGH"><div class="finding-id">PublishAttestation</div><div class="finding-message">Transaction accepted: ${esc(response.data?.hash || "hash unavailable")}</div></div>`;
      await loadRegistry();
    } catch (error) {
      $("walletActivity").innerHTML =
        `<div class="finding-card MEDIUM"><div class="finding-id">PublishAttestation</div><div class="finding-message">${esc(error.message || "Adena transaction was not completed.")}</div></div>`;
    }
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

  async function loadRegistry() {
    const rpc = $("rpcInput")?.value.trim() || DEFAULT_RPC;
    $("registryTableBody").innerHTML = `<tr><td colspan="8" class="empty-state">Loading live attestations</td></tr>`;
    try {
      const [summaryRaw, recordsRaw] = await Promise.all([
        abciQuery(rpc, "vm/qrender", `${IRONCLAD_REALM}:json/summary`),
        abciQuery(rpc, "vm/qrender", `${IRONCLAD_REALM}:json/attestations`)
      ]);
      const summary = JSON.parse(summaryRaw);
      const records = JSON.parse(recordsRaw);
      registryAttestations = Array.isArray(records) ? records : [];
      $("registryAttestationCount").textContent = summary.attestations ?? "0";
      $("registryPackageCount").textContent = summary.packages ?? "0";
      $("registryAuditorCount").textContent = summary.auditors ?? "0";
      $("registryChallengeCount").textContent = summary.challenges ?? "0";
      $("registryHeight").textContent = summary.height ? `Block ${summary.height}` : "Block height unavailable";
      $("commandRegistry").textContent = `${summary.attestations ?? 0} records`;
      $("commandRegistryDetail").textContent = `${summary.packages ?? 0} packages`;
      $("sidebarNetworkStatus").textContent = "Registry reachable";
      $("sidebarNetworkDot").className = "status-dot sage";
      $("commandNetwork").textContent = "onyx-1";
      renderRegistry();
      renderRecentAttestations();
    } catch (error) {
      registryAttestations = [];
      $("registryTableBody").innerHTML = `<tr><td colspan="8" class="empty-state">Registry unavailable: ${esc(error.message)}</td></tr>`;
      $("registryAttestationCount").textContent = "—";
      $("registryPackageCount").textContent = "—";
      $("registryAuditorCount").textContent = "—";
      $("registryChallengeCount").textContent = "—";
      $("registryHeight").textContent = "Network status unavailable";
      $("commandRegistry").textContent = "Unavailable";
      $("commandRegistryDetail").textContent = "RPC query failed";
      $("recentAttestationsBody").innerHTML = `<tr><td colspan="3" class="empty-state">Registry unavailable</td></tr>`;
      $("sidebarNetworkStatus").textContent = "RPC unavailable";
      $("sidebarNetworkDot").className = "status-dot coral";
      $("commandNetworkDetail").textContent = "Registry RPC failed";
    }
  }

  function renderRecentAttestations() {
    const body = $("recentAttestationsBody");
    if (!registryAttestations.length) {
      body.innerHTML = `<tr><td colspan="3" class="empty-state">No attestations loaded</td></tr>`;
      return;
    }
    body.innerHTML = registryAttestations.slice(0, 6).map((record) => `
      <tr>
        <td class="mono">${esc(record.targetPkgPath)}</td>
        <td>${esc(record.grade)} <span class="mono">${esc(record.score)}</span></td>
        <td><span class="badge ${record.status === "valid" ? "verified" : "unavailable"}">${esc(record.status)}</span></td>
      </tr>
    `).join("");
  }

  function renderRegistry() {
    if (!registryAttestations.length) {
      $("registryTableBody").innerHTML = `<tr><td colspan="8" class="empty-state">No on-chain attestations found</td></tr>`;
      return;
    }
    $("registryTableBody").innerHTML = registryAttestations.map((record) => `
      <tr>
        <td class="mono">#${record.id}</td>
        <td class="mono">${esc(record.targetPkgPath)}</td>
        <td class="mono">${esc(record.analyzerVersion)}</td>
        <td>${esc(record.grade)} <span class="mono">${esc(record.score)}</span></td>
        <td class="mono">${record.critical}/${record.high}/${record.medium}/${record.low}</td>
        <td><span class="badge ${record.status === "valid" ? "verified" : "unavailable"}">${esc(record.status)}</span></td>
        <td id="verification-${record.id}"><span class="badge neutral">Not checked</span></td>
        <td><button class="text-button" data-verify-attestation="${record.id}">Verify</button></td>
      </tr>
    `).join("");
    document.querySelectorAll("[data-verify-attestation]").forEach((button) => {
      button.addEventListener("click", () => verifyAttestation(Number(button.dataset.verifyAttestation)));
    });
  }

  async function verifyAttestation(id) {
    const record = registryAttestations.find((item) => item.id === id);
    if (!record) return;
    const cell = $(`verification-${id}`);
    cell.innerHTML = `<span class="badge neutral">Fetching source</span>`;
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
      const status = result.overall;
      cell.innerHTML = `<span class="badge ${esc(status)}" title="${esc(result.digestIntegrity.message)}">${esc(status.toUpperCase())}</span>`;
    } catch (error) {
      cell.innerHTML = `<span class="badge unavailable" title="${esc(error.message)}">UNAVAILABLE</span>`;
    }
  }

  async function verifyAllAttestations() {
    for (const record of registryAttestations) {
      await verifyAttestation(record.id);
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
        const remote = button.dataset.scanMode === "remote";
        $("sourceScanControls").hidden = remote;
        $("remoteScanControls").hidden = !remote;
      });
    });
    $("runScannerBtn").addEventListener("click", runScanner);
    $("sourceEditor").addEventListener("input", () => {
      sourceScanGeneration++;
      $("publishAdenaBtn").disabled = true;
      $("exportSarifBtn").disabled = true;
      $("exportJsonBtn").disabled = true;
    });
    $("sourceTarget").addEventListener("input", () => {
      sourceScanGeneration++;
    });
    $("scanRemoteTopBtn").addEventListener("click", () => {
      switchView("scanner");
      document.querySelector('.segmented-button[data-scan-mode="remote"]').click();
      runScanner();
    });
    $("clearScannerBtn").addEventListener("click", () => {
      $("sourceEditor").value = "";
      $("findingsList").innerHTML = `<div class="empty-state large">Run a source or remote package scan to inspect findings.</div>`;
      setGrade($("gradeDisplay"), "—");
      $("verdictTitle").textContent = "Ready to scan";
      $("verdictMeta").textContent = "No result generated";
      $("digestLine").textContent = "";
      lastScanData = null;
      $("exportSarifBtn").disabled = true;
      $("exportJsonBtn").disabled = true;
      $("publishAdenaBtn").disabled = true;
    });
    $("exportSarifBtn").addEventListener("click", exportSARIF);
    $("exportJsonBtn").addEventListener("click", () => {
      if (!lastScanData) return;
      const slug = lastScanData.report.target.replace(/[^a-zA-Z0-9_-]+/g, "_");
      downloadFile(`${slug}.gnosentinel.json`, JSON.stringify(lastScanData, null, 2), "application/json");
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
