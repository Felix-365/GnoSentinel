"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const AdenaIntegration = require("./adena.js");

const ACCOUNT_A = "g1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ACCOUNT_B = "g1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CHAIN_ID = "gnoland-1";
const RPC_URL = "https://rpc.gno.land:443";

function success(type, data) {
  return { code: 0, status: "success", type, data };
}

function failure(type, code, message) {
  return { code, status: "failure", type, message, data: {} };
}

function createProvider(overrides) {
  const handlers = {};
  let account = {
    address: ACCOUNT_A,
    chainId: CHAIN_ID,
    coins: "1000000ugnot",
  };
  let network = {
    chainId: CHAIN_ID,
    rpcUrl: RPC_URL,
  };

  const provider = {
    AddEstablish: async function () {
      return success("CONNECTION_SUCCESS", {});
    },
    GetAccount: async function () {
      return success("GET_ACCOUNT", account);
    },
    GetNetwork: async function () {
      return success("GET_NETWORK", network);
    },
    SwitchNetwork: async function () {
      return success("SWITCH_NETWORK_SUCCESS", { chainId: CHAIN_ID });
    },
    DoContract: async function () {
      return success("TRANSACTION_SUCCESS", {
        hash: "transaction-hash",
        height: "123",
      });
    },
    On: function (event, handler) {
      handlers[event] = handler;
    },
  };

  Object.assign(provider, overrides || {});
  provider._handlers = handlers;
  provider._setAccount = function (next) {
    account = next;
  };
  provider._setNetwork = function (next) {
    network = next;
  };
  provider._emit = function (event, value) {
    if (handlers[event]) {
      handlers[event](value);
    }
  };
  return provider;
}

function createIntegration(provider, overrides) {
  return AdenaIntegration.create(
    Object.assign(
      {
        provider,
        appName: "GnoSentinel",
        chainId: CHAIN_ID,
        rpcUrl: RPC_URL,
        pkgPath: "gno.land/r/test/gnosentinel",
      },
      overrides || {}
    )
  );
}

test("provider unavailable does not throw and scanning remains independent", async function () {
  const integration = createIntegration(null);
  assert.equal(await integration.connect(), null);
  assert.equal(integration.getState().status, "unavailable");
});

test("successful establishment retrieves account and network", async function () {
  let establishArgs;
  const provider = createProvider();
  provider.AddEstablish = async function (appName, chainIds) {
    establishArgs = [appName, chainIds];
    return success("CONNECTION_SUCCESS", {});
  };
  const integration = createIntegration(provider);
  const account = await integration.connect();
  assert.equal(account.address, ACCOUNT_A);
  assert.equal(integration.getState().status, "connected");
  assert.equal(integration.getState().networkCorrect, true);
  assert.deepEqual(establishArgs, ["GnoSentinel", [CHAIN_ID]]);
});

test("already connected establishment response is accepted", async function () {
  const provider = createProvider({
    AddEstablish: async function () {
      return failure("ALREADY_CONNECTED", 4001, "already connected");
    },
  });
  const integration = createIntegration(provider);
  assert.equal((await integration.connect()).address, ACCOUNT_A);
});

test("user rejects connection", async function () {
  const provider = createProvider({
    AddEstablish: async function () {
      return failure("CONNECTION_REJECTED", 4000, "rejected");
    },
  });
  const integration = createIntegration(provider);
  await assert.rejects(integration.connect(), /rejected/i);
});

test("malformed establishment response is rejected", async function () {
  const provider = createProvider({
    AddEstablish: async function () {
      return { status: "success", code: 0 };
    },
  });
  const integration = createIntegration(provider);
  await assert.rejects(integration.connect(), /invalid connection response/i);
});

test("account retrieval failure is surfaced", async function () {
  const provider = createProvider({
    GetAccount: async function () {
      return failure("NO_ACCOUNT", 3002, "no account");
    },
  });
  const integration = createIntegration(provider);
  await assert.rejects(integration.connect(), /No Adena account/i);
});

test("missing account address is rejected", async function () {
  const provider = createProvider({
    GetAccount: async function () {
      return success("GET_ACCOUNT", { chainId: CHAIN_ID });
    },
  });
  const integration = createIntegration(provider);
  await assert.rejects(integration.connect(), /invalid account address/i);
});

test("wrong network is distinguished from connected state", async function () {
  const provider = createProvider({
    GetNetwork: async function () {
      return success("GET_NETWORK", {
        chainId: "onyx-1",
        rpcUrl: "https://rpc.onyx.testnets.gno.land:443",
      });
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  assert.equal(integration.getState().status, "wrong-network");
  assert.equal(integration.getState().networkCorrect, false);
});

test("account change refreshes the current account", async function () {
  const provider = createProvider();
  const integration = createIntegration(provider);
  await integration.connect();

  provider._setAccount({
    address: ACCOUNT_B,
    chainId: CHAIN_ID,
    coins: "2000000ugnot",
  });
  provider._emit("changedAccount", ACCOUNT_B);
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });

  assert.equal(integration.getState().account.address, ACCOUNT_B);
});

test("network change refreshes the current network", async function () {
  const provider = createProvider();
  const integration = createIntegration(provider);
  await integration.connect();

  provider._setNetwork({
    chainId: "onyx-1",
    rpcUrl: "https://rpc.onyx.testnets.gno.land:443",
  });
  provider._emit("changedNetwork", "onyx-1");
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });

  assert.equal(integration.getState().status, "wrong-network");
});

test("connection attempts register account and network listeners once", async function () {
  let accountListeners = 0;
  let networkListeners = 0;
  const provider = createProvider({
    On: function (event) {
      if (event === "changedAccount") accountListeners++;
      if (event === "changedNetwork") networkListeners++;
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  await integration.connect();
  assert.equal(accountListeners, 1);
  assert.equal(networkListeners, 1);
});

test("transaction request succeeds with networkInfo and preserved gas fields", async function () {
  let request;
  const provider = createProvider({
    DoContract: async function (payload) {
      request = payload;
      return success("TRANSACTION_SUCCESS", {
        hash: "transaction-hash",
        height: "123",
      });
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  const response = await integration.callContract("RegisterAuditor", ["Alice", "Bio", ""], "memo");

  assert.equal(response.data.hash, "transaction-hash");
  assert.equal(request.networkInfo.chainId, CHAIN_ID);
  assert.equal(request.networkInfo.rpcUrl, RPC_URL);
  assert.equal(request.gasFee, 1000000);
  assert.equal(request.gasWanted, 35000000);
  assert.equal(request.messages[0].value.caller, ACCOUNT_A);
  assert.deepEqual(request.messages[0].value.args, ["Alice", "Bio", ""]);
});

test("transaction rejection is surfaced", async function () {
  const provider = createProvider({
    DoContract: async function () {
      return failure("TRANSACTION_REJECTED", 4000, "rejected");
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  await assert.rejects(integration.callContract("RegisterAuditor", [], "memo"), /rejected/i);
});

test("transaction provider failure is surfaced", async function () {
  const provider = createProvider({
    DoContract: async function () {
      return failure("TRANSACTION_FAILED", 4001, "failed");
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  await assert.rejects(integration.callContract("RegisterAuditor", [], "memo"), /could not execute/i);
});

test("transaction is blocked while Adena is on the wrong network", async function () {
  const provider = createProvider({
    GetNetwork: async function () {
      return success("GET_NETWORK", {
        chainId: "onyx-1",
        rpcUrl: "https://rpc.onyx.testnets.gno.land:443",
      });
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  await assert.rejects(integration.callContract("RegisterAuditor", [], "memo"), /Switch Adena/i);
});

test("SwitchNetwork validates response and refreshes state", async function () {
  let switched = false;
  const provider = createProvider({
    SwitchNetwork: async function () {
      switched = true;
      return success("SWITCH_NETWORK_SUCCESS", { chainId: CHAIN_ID });
    },
  });
  const integration = createIntegration(provider);
  await integration.connect();
  await integration.switchNetwork();
  assert.equal(switched, true);
  assert.equal(integration.getState().status, "connected");
});
