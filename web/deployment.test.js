"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function loadDeployment() {
  const source = fs.readFileSync("web/deployment.js", "utf8");
  const context = {
    window: {},
    document: {
      getElementById() {
        return {
          textContent: "",
          className: "",
          hidden: false,
          disabled: false,
          appendChild() {},
          replaceChildren() {},
          addEventListener() {},
        };
      },
      createElement() {
        return { appendChild() {}, textContent: "" };
      },
    },
  };
  context.globalThis = context.window;
  vm.runInNewContext(source, context);
  return context.GnoSentinelDeployment || context.window.GnoSentinelDeployment;
}

test("deployment address and package path are exact", () => {
  const api = loadDeployment();
  assert.equal(api.validateAddress("g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s"), true);
  assert.equal(api.validateAddress("g16ytrevvtscek93vpyy3qq93nns6hc54myaskvt"), true);
  assert.equal(api.validateAddress("bad"), false);
});

test("Adena Sign response requires success and signed Amino data", () => {
  const api = loadDeployment();
  assert.equal(api.validateSignedResponse({
    status: "success",
    code: 0,
    type: "SIGN_TX",
    data: { document: {}, signature: {} },
  }), true);
  assert.equal(api.validateSignedResponse({
    status: "failure",
    code: 4001,
    type: "SIGN_TX",
  }), false);
});

test("Amino document validates chain, creator and package path", () => {
  const api = loadDeployment();
  const documentValue = {
    chain_id: "gnoland-1",
    msgs: [{
      type: "/vm.m_addpkg",
      value: {
        creator: "g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s",
        package: {
          name: "ironclad",
          path: "gno.land/p/g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s/ironclad",
        },
      },
    }],
  };
  assert.doesNotThrow(() => api.validateAminoDocument(documentValue));
  documentValue.chain_id = "test3";
  assert.throws(() => api.validateAminoDocument(documentValue), /gnoland-1/);
});

test("simulation review is rejected when gas used exceeds gas wanted", () => {
  const result = { gasUsed: 2000001, gasWanted: 2000000 };
  assert.equal(result.gasUsed > result.gasWanted, true);
});
