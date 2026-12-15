"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const appSource = fs.readFileSync(path.join(__dirname, "app.js"), "utf8");

function scanResult(target, rulesTriggered = []) {
  return {
    report: {
      target,
      grade: "A+",
      score: 100,
      filesScanned: 1,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      sourceHash: "a".repeat(64),
      reportDigest: "b".repeat(64),
      findings: [],
      rulesTriggered,
      analyzerVersion: "ironclad-1.0.0"
    }
  };
}

function response(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  };
}

function createHarness(options = {}) {
  const registryData = options.registryData;
  const verificationResult = options.verificationResult || {};
  class Element {
    constructor(id, dataset = {}) {
      this.id = id;
      this.tagName = String(id).toUpperCase();
      this.dataset = dataset;
      this.listeners = {};
      this.value = "";
      this.children = [];
      this._textContent = "";
      this._innerHTML = "";
      this.hidden = false;
      this.disabled = false;
      this.className = "";
      this.colSpan = 1;
      this.classes = new Set();
      this.classList = {
        add: (value) => this.classes.add(value),
        remove: (value) => this.classes.delete(value),
        toggle: (value, force) => {
          if (force === undefined) {
            if (this.classes.has(value)) this.classes.delete(value);
            else this.classes.add(value);
          } else if (force) this.classes.add(value);
          else this.classes.delete(value);
        },
        contains: (value) => this.classes.has(value)
      };
    }

    get textContent() {
      return this._textContent + this.children.map((child) => child.textContent).join("");
    }

    set textContent(value) {
      this._textContent = String(value ?? "");
      this._innerHTML = "";
      this.children = [];
    }

    get innerHTML() {
      return this._innerHTML;
    }

    set innerHTML(value) {
      this._innerHTML = String(value ?? "");
      this._textContent = "";
      this.children = [];
    }

    appendChild(child) {
      this.children.push(child);
      return child;
    }

    replaceChildren(...children) {
      this._textContent = "";
      this._innerHTML = "";
      this.children = children;
    }

    addEventListener(name, handler) {
      this.listeners[name] = handler;
    }

    async trigger(name) {
      const handler = this.listeners[name];
      if (handler) return handler({ target: this });
    }

    click() {
      if (!this.disabled) return this.trigger("click");
    }
  }

  const elements = new Map();
  const getElement = (id) => {
    if (!elements.has(id)) elements.set(id, new Element(id));
    return elements.get(id);
  };
  const sourceMode = new Element("source-mode", { scanMode: "source" });
  const remoteMode = new Element("remote-mode", { scanMode: "remote" });
  sourceMode.classList.add("active");
  let sourceResponse = response(scanResult("gno.land/r/test/scan"));
  let sourceFetchError = null;
  let pendingSourceResponse = null;
  let sourceRequest = null;
  let wasmCalls = 0;
  let remoteAPIRequests = 0;
  let rpcRequests = 0;
  let adenaTransactions = 0;

  const document = {
    body: { appendChild() {} },
    getElementById: getElement,
    querySelectorAll(selector) {
      if (selector === ".segmented-button") return [sourceMode, remoteMode];
      return [];
    },
    querySelector(selector) {
      if (selector === ".segmented-button.active") {
        return sourceMode.classList.contains("active") ? sourceMode : remoteMode;
      }
      if (selector === '.segmented-button[data-scan-mode="remote"]') return remoteMode;
      return null;
    },
    createElement(tag) {
      return new Element(tag);
    }
  };

  const localStorageValues = new Map();
  const window = {
    location: { protocol: "http:" },
    gnosentinelRules: null,
    ironcladRules: null,
    adena: null
  };
  const context = {
    window,
    document,
    location: window.location,
    URL,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    JSON,
    atob: (value) => Buffer.from(value, "base64").toString("binary"),
    Blob,
    Promise,
    console,
    setTimeout: () => 0,
    localStorage: {
      getItem: (key) => localStorageValues.get(key) || null,
      setItem: (key, value) => localStorageValues.set(key, value)
    },
    WebAssembly: {
      instantiateStreaming: async () => ({ instance: {} })
    },
    Go: function Go() {
      this.importObject = {};
      this.run = () => {
        const analyze = (target) => {
          wasmCalls++;
          return JSON.stringify(scanResult(target));
        };
        const verify = () => JSON.stringify(verificationResult);
        const prefix = options.legacyWASM ? "ironclad" : "gnosentinel";
        window[`${prefix}AnalyzeWASM`] = analyze;
        window[`${prefix}VerifyWASM`] = verify;
      };
    },
    AdenaIntegration: {
      create: () => ({
        setProvider() {},
        async connect() {},
        async switchNetwork() {},
        async callContract() {
          adenaTransactions++;
          return { data: {} };
        }
      })
    },
    fetch: async (url, options) => {
      const requestURL = String(url);
      if (requestURL === "ironclad.wasm") return response({});
      if (requestURL === "/api/health" || requestURL === "/api/rules") return response({}, 404);
      if (requestURL === "/api/scan/source") {
        if (sourceFetchError) throw sourceFetchError;
        sourceRequest = JSON.parse(options.body);
        if (pendingSourceResponse) return pendingSourceResponse;
        return sourceResponse;
      }
      if (requestURL === "/api/scan/remote") {
        remoteAPIRequests++;
        return response(scanResult("gno.land/r/test/remote"));
      }
      if (requestURL.startsWith("https://rpc.onyx.testnets.gno.land:443/")) {
        rpcRequests++;
        if (registryData) {
          const url = new URL(requestURL);
          const queryPath = (url.searchParams.get("path") || "").replace(/^"|"$/g, "");
          const queryData = Buffer.from((url.searchParams.get("data") || "").slice(2), "hex").toString("utf8");
          let value;
          if (queryPath === "vm/qrender" && queryData.endsWith(":json/summary")) {
            value = registryData.summary;
          } else if (queryPath === "vm/qrender" && queryData.endsWith(":json/attestations")) {
            value = registryData.records;
          }
          if (value !== undefined) {
            return response({
              result: {
                response: {
                  ResponseBase: {
                    Data: Buffer.from(JSON.stringify(value)).toString("base64")
                  }
                }
              }
            });
          }
        }
        return response({}, 404);
      }
      return response({}, 404);
    }
  };
  vm.createContext(context);
  vm.runInContext(appSource, context, { filename: "app.js" });

  return {
    elements,
    sourceMode,
    remoteMode,
    get wasmCalls() { return wasmCalls; },
    get remoteAPIRequests() { return remoteAPIRequests; },
    get rpcRequests() { return rpcRequests; },
    get adenaTransactions() { return adenaTransactions; },
    get sourceRequest() { return sourceRequest; },
    set sourceResponse(value) { sourceResponse = value; },
    set sourceFetchError(value) { sourceFetchError = value; },
    set pendingSourceResponse(value) { pendingSourceResponse = value; }
  };
}

async function settleBootstrap() {
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setImmediate(resolve));
}

function descendants(root) {
  const result = [];
  const visit = (node) => {
    result.push(node);
    for (const child of node.children) visit(child);
  };
  visit(root);
  return result;
}

test("HTTP validation errors are shown without falling back to WASM", async () => {
  const app = createHarness();
  await settleBootstrap();
  app.sourceResponse = response({ error: "source is required" }, 400);
  app.elements.get("sourceEditor").value = "package test";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.wasmCalls, 0);
  assert.equal(app.elements.get("verdictTitle").textContent, "Analysis failed");
  assert.equal(app.elements.get("verdictMeta").textContent, "source is required");
  assert.equal(app.elements.get("exportJsonBtn").disabled, true);
});

test("HTTP API receives the exact editor source and its response is displayed", async () => {
  const app = createHarness();
  await settleBootstrap();
  const submitted = "package test\n\nfunc Safe() {}\n";
  app.sourceResponse = response(scanResult("gno.land/r/test/current"));
  app.elements.get("sourceEditor").value = submitted;
  app.elements.get("sourceTarget").value = "gno.land/r/test/current";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.sourceRequest.source, submitted);
  assert.equal(app.sourceRequest.target, "gno.land/r/test/current");
  assert.equal(app.elements.get("digestLine").textContent, `SOURCE ${"a".repeat(64)}  REPORT ${"b".repeat(64)}`);
  assert.equal(app.wasmCalls, 0);
});

test("HTTP server errors remain visible instead of falling back to WASM", async () => {
  const app = createHarness();
  await settleBootstrap();
  app.sourceResponse = response({ error: "analyzer service failed" }, 500);
  app.elements.get("sourceEditor").value = "package test";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.wasmCalls, 0);
  assert.equal(app.elements.get("verdictTitle").textContent, "Analysis failed");
  assert.equal(app.elements.get("verdictMeta").textContent, "analyzer service failed");
});

test("network unavailability falls back to WASM and target edits invalidate the result", async () => {
  const app = createHarness();
  await settleBootstrap();
  app.sourceFetchError = new TypeError("Failed to fetch");
  app.elements.get("sourceEditor").value = "package test";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.wasmCalls, 1);
  assert.match(app.elements.get("verdictTitle").textContent, /Grade A\+/);
  assert.equal(app.elements.get("exportJsonBtn").disabled, false);

  app.elements.get("sourceTarget").value = "gno.land/r/test/changed";
  await app.elements.get("sourceTarget").trigger("input");
  assert.equal(app.elements.get("verdictTitle").textContent, "Inputs changed");
  assert.equal(app.elements.get("digestLine").textContent, "");
  assert.equal(app.elements.get("exportJsonBtn").disabled, true);
  assert.equal(app.elements.get("publishAdenaBtn").disabled, true);
});

test("legacy WASM globals remain supported", async () => {
  const app = createHarness({ legacyWASM: true });
  await settleBootstrap();
  app.sourceFetchError = new TypeError("Failed to fetch");
  app.elements.get("sourceEditor").value = "package test";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.wasmCalls, 1);
  assert.match(app.elements.get("verdictTitle").textContent, /Grade A\+/);
});

test("an absent HTTP scan endpoint falls back to WASM", async () => {
  const app = createHarness();
  await settleBootstrap();
  app.sourceResponse = response({ error: "not found" }, 404);
  app.elements.get("sourceEditor").value = "package test";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.wasmCalls, 1);
  assert.match(app.elements.get("verdictTitle").textContent, /Grade A\+/);
});

test("late scan responses do not replace results after inputs change", async () => {
  const app = createHarness();
  await settleBootstrap();
  let resolveResponse;
  app.pendingSourceResponse = new Promise((resolve) => { resolveResponse = resolve; });
  app.elements.get("sourceEditor").value = "package test";

  const scan = app.elements.get("runScannerBtn").trigger("click");
  app.elements.get("sourceEditor").value = "package changed";
  await app.elements.get("sourceEditor").trigger("input");
  resolveResponse(response(scanResult("gno.land/r/test/old")));
  await scan;

  assert.equal(app.elements.get("verdictTitle").textContent, "Inputs changed");
  assert.equal(app.elements.get("exportJsonBtn").disabled, true);
});

test("remote scans reject non-approved RPC hosts before making requests", async () => {
  const app = createHarness();
  await settleBootstrap();
  const before = app.rpcRequests;
  await app.remoteMode.click();
  app.elements.get("rpcInput").value = "http://127.0.0.1:8502";
  app.elements.get("pkgInput").value = "gno.land/r/test/pkg";

  await app.elements.get("runScannerBtn").trigger("click");

  assert.equal(app.remoteAPIRequests, 0);
  assert.equal(app.rpcRequests, before);
  assert.equal(app.elements.get("verdictTitle").textContent, "Remote scan failed");
  assert.match(app.elements.get("verdictMeta").textContent, /official Onyx-1/);
});

test("V1-incompatible findings are not sent to Adena", async () => {
  const app = createHarness();
  await settleBootstrap();
  app.sourceResponse = response(scanResult("gno.land/r/test/scan", ["GNO-SEC08"]));
  app.elements.get("sourceEditor").value = "package test";
  await app.elements.get("runScannerBtn").trigger("click");

  await app.elements.get("publishAdenaBtn").trigger("click");

  assert.equal(app.adenaTransactions, 0);
  assert.match(app.elements.get("walletActivity").innerHTML, /V1 registry does not accept/);
  assert.match(app.elements.get("walletActivity").innerHTML, /No transaction was sent/);
});

test("registry fields with HTML payloads render only as inert text", async () => {
  const id = '<img src=x onerror="alert(1)">';
  const target = '<svg/onload="alert(2)">';
  const grade = '<script>alert(3)</script>';
  const count = '<iframe srcdoc="<script>alert(4)</script>"></iframe>';
  const app = createHarness({
    registryData: {
      summary: { attestations: 1, packages: 1, auditors: 1, challenges: 0, height: 123 },
      records: [{
        id,
        targetPkgPath: target,
        analyzerVersion: id,
        grade,
        score: id,
        critical: count,
        high: id,
        medium: count,
        low: id,
        status: id
      }]
    }
  });
  await settleBootstrap();

  const registry = app.elements.get("registryTableBody");
  const registryNodes = descendants(registry);
  assert.equal(registry.innerHTML, "");
  assert.equal(registry.children.length, 1);
  assert.equal(registry.children[0].children[0].textContent, `#${id}`);
  assert.equal(registry.children[0].children[1].textContent, target);
  assert.equal(registry.children[0].children[2].textContent, id);
  assert.equal(registry.children[0].children[3].textContent, `${grade} ${id}`);
  assert.equal(registry.children[0].children[4].textContent, `${count}/${id}/${count}/${id}`);
  assert.equal(registry.children[0].children[5].children[0].className, "badge unavailable");
  assert.equal(registry.children[0].children[5].textContent, id);
  assert.equal(registryNodes.some((node) => ["IMG", "SVG", "SCRIPT", "IFRAME"].includes(node.tagName)), false);
  assert.equal(registryNodes.some((node) => node.onclick || node.onerror || node.onload), false);
  assert.equal(registry.children[0].children[7].children[0].disabled, true);

  const recent = app.elements.get("recentAttestationsBody");
  assert.equal(recent.innerHTML, "");
  assert.equal(recent.children[0].children[0].textContent, target);
  assert.equal(recent.children[0].children[1].textContent, `${grade} ${id}`);
  assert.equal(recent.children[0].children[2].textContent, id);
  assert.equal(descendants(recent).some((node) => ["IMG", "SVG", "SCRIPT", "IFRAME"].includes(node.tagName)), false);
});

test("normal registry records preserve displayed values and verification action", async () => {
  const app = createHarness({
    registryData: {
      summary: { attestations: 1, packages: 1, auditors: 1, challenges: 0, height: 123 },
      records: [{
        id: 17,
        targetPkgPath: "gno.land/r/demo/vault",
        analyzerVersion: "ironclad-1.0.0",
        grade: "A+",
        score: 100,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        status: "valid"
      }]
    }
  });
  await settleBootstrap();

  const row = app.elements.get("registryTableBody").children[0];
  assert.equal(row.children[0].textContent, "#17");
  assert.equal(row.children[1].textContent, "gno.land/r/demo/vault");
  assert.equal(row.children[2].textContent, "ironclad-1.0.0");
  assert.equal(row.children[3].textContent, "A+ 100");
  assert.equal(row.children[4].textContent, "0/0/0/0");
  assert.equal(row.children[5].children[0].className, "badge verified");
  assert.equal(row.children[5].textContent, "valid");
  assert.equal(row.children[6].textContent, "Not checked");
  assert.equal(row.children[7].children[0].textContent, "Verify");
  assert.equal(row.children[7].children[0].disabled, false);
  assert.equal(app.elements.get("registryAttestationCount").textContent, "1");
  assert.equal(app.elements.get("registryHeight").textContent, "Block 123");
  assert.equal(app.elements.get("recentAttestationsBody").children[0].children[0].textContent, "gno.land/r/demo/vault");
});

test("verification displays failed-check reasons and only available comparisons", async () => {
  const hashA = "a".repeat(64);
  const hashB = "b".repeat(64);
  const hashC = "c".repeat(64);
  const hashD = "d".repeat(64);
  const cases = [
    {
      status: "mismatch",
      result: {
        overall: "mismatch",
        structuralValidity: { status: "valid", message: "record structure is valid" },
        digestIntegrity: { status: "valid", message: "digest is valid" },
        registryIntegrity: { status: "valid", message: "registry target matches" },
        sourceAvailability: { status: "valid", message: "source is available" },
        reproducibility: { status: "mismatch", message: "recomputed source/report/digest does not match the registry record" },
        reportMetadata: { status: "mismatch", message: "record metadata does not match the reproduced report" },
        recomputedSource: hashB,
        recomputedReport: hashC,
        recomputedDigest: hashD,
        grade: "B",
        score: 75
      },
      expectedDetails: [
        "Reproduction: recomputed source/report/digest does not match the registry record",
        `Source hash: expected ${hashA}; recomputed ${hashB}`,
        `Report digest: expected ${hashA}; recomputed ${hashC}`,
        `Attestation digest: expected ${hashA}; recomputed ${hashD}`,
        "Grade: expected A+; recomputed B",
        "Score: expected 100; recomputed 75"
      ]
    },
    {
      status: "invalid",
      result: {
        overall: "invalid",
        structuralValidity: { status: "invalid", message: "missing required V1 field(s): reportDigest" }
      },
      expectedDetails: ["Record structure: missing required V1 field(s): reportDigest"]
    },
    {
      status: "partial",
      result: {
        overall: "partial",
        sourceAvailability: { status: "unavailable", message: "source is unavailable: RPC request failed" },
        reproducibility: { status: "not_checked", message: "reproducibility was not checked because source is unavailable" }
      },
      expectedDetails: ["Source: source is unavailable: RPC request failed"]
    },
    {
      status: "unavailable",
      result: {
        overall: "unavailable",
        structuralValidity: { status: "unavailable", message: "registry record is unavailable" }
      },
      expectedDetails: ["Record structure: registry record is unavailable"]
    }
  ];

  for (const fixture of cases) {
    const record = {
      id: 21,
      targetPkgPath: "gno.land/r/demo/vault",
      grade: "A+",
      score: 100,
      sourceHash: hashA,
      reportDigest: hashA,
      digest: hashA
    };
    const app = createHarness({
      registryData: {
        summary: { attestations: 1, packages: 1, auditors: 1, challenges: 0, height: 123 },
        records: [record]
      },
      verificationResult: fixture.result
    });
    await settleBootstrap();

    const row = app.elements.get("registryTableBody").children[0];
    await row.children[7].children[0].trigger("click");
    const verificationCell = row.children[6];
    assert.match(verificationCell.children[0].textContent, new RegExp(fixture.status.toUpperCase()));
    for (const detail of fixture.expectedDetails) {
      assert.ok(verificationCell.textContent.includes(detail), `${fixture.status} missing detail: ${detail}`);
    }
    if (fixture.status !== "mismatch") {
      assert.doesNotMatch(verificationCell.textContent, /expected .*; recomputed/);
    }
  }
});
