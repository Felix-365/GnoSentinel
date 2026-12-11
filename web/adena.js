(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.AdenaIntegration = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const GNO_ADDRESS_PATTERN = /^g1[0-9a-z]{38}$/;

  class AdenaError extends Error {
    constructor(message, type, code) {
      super(message);
      this.name = "AdenaError";
      this.type = type || "UNKNOWN";
      this.code = code;
    }
  }

  function create(options) {
    const appName = options.appName || "GnoSentinel";
    const chainId = options.chainId;
    const rpcUrl = options.rpcUrl;
    const onStateChange = options.onStateChange || function () {};
    const gasFee = options.gasFee === undefined ? 1000000 : options.gasFee;
    const gasWanted = options.gasWanted === undefined ? 35000000 : options.gasWanted;

    let provider = options.provider || null;
    let listenersRegistered = false;
    let refreshInFlight = null;
    let destroyed = false;

    let state = {
      providerAvailable: !!provider,
      status: provider ? "disconnected" : "unavailable",
      established: false,
      account: null,
      network: null,
      networkCorrect: false,
      error: null,
    };

    function publish(nextState) {
      state = Object.assign({}, state, nextState);
      onStateChange(getState());
    }

    function getState() {
      return {
        providerAvailable: state.providerAvailable,
        status: state.status,
        established: state.established,
        account: state.account ? Object.assign({}, state.account) : null,
        network: state.network ? Object.assign({}, state.network) : null,
        networkCorrect: state.networkCorrect,
        error: state.error,
      };
    }

    function setProvider(nextProvider) {
      if (provider === nextProvider) {
        return;
      }
      provider = nextProvider || null;
      listenersRegistered = false;
      publish({
        providerAvailable: !!provider,
        status: provider ? "disconnected" : "unavailable",
        established: false,
        account: null,
        network: null,
        networkCorrect: false,
        error: null,
      });
    }

    function providerError(response, fallback) {
      const type = response && response.type;
      const code = response && response.code;
      const messages = {
        CONNECTION_REJECTED: "Adena connection was rejected.",
        UNADDED_NETWORK: `${chainId} is not added to Adena.`,
        NOT_CONNECTED: "Adena connection has not been established.",
        WALLET_LOCKED: "Unlock Adena and try again.",
        NO_ACCOUNT: "No Adena account was found.",
        ACCOUNT_MISMATCH: "The Adena account changed. Reconnect and try again.",
        TRANSACTION_REJECTED: "The transaction was rejected.",
        TRANSACTION_FAILED: "Adena could not execute the transaction.",
        INVALID_FORMAT: "Adena rejected the transaction format.",
        UNSUPPORTED_TYPE: "Adena does not support this transaction type.",
        NETWORK_TIMEOUT: "The Adena network request timed out.",
        UNEXPECTED_ERROR: "Adena returned an unexpected error.",
        SWITCH_NETWORK_REJECTED: "Adena network switching was rejected.",
        REDUNDANT_CHANGE_REQUEST: "Adena is already on the requested network.",
        NETWORK_ALREADY_EXISTS: "The requested Adena network already exists.",
        UNRESOLVED_TRANSACTION_EXISTS: "Resolve the existing Adena transaction before trying again.",
        NOT_INITIALIZED_NETWORK: "The requested Adena network is not initialized.",
      };
      return new AdenaError(messages[type] || fallback, type, code);
    }

    function validateResponse(response, expectedType, fallback) {
      if (!response || response.status !== "success" || response.code !== 0 || response.type !== expectedType) {
        throw providerError(response, fallback);
      }
      return response.data;
    }

    function validateEstablishment(response) {
      if (
        response &&
        response.status === "success" &&
        response.code === 0 &&
        response.type === "CONNECTION_SUCCESS"
      ) {
        return;
      }
      if (
        response &&
        response.status === "failure" &&
        response.code === 4001 &&
        response.type === "ALREADY_CONNECTED"
      ) {
        return;
      }
      throw providerError(response, "Adena returned an invalid connection response.");
    }

    function validateAccount(account) {
      if (!account || typeof account.address !== "string" || !GNO_ADDRESS_PATTERN.test(account.address)) {
        throw new AdenaError("Adena returned an invalid account address.", "INVALID_ACCOUNT");
      }
      if (typeof account.chainId !== "string" || account.chainId.length === 0) {
        throw new AdenaError("Adena returned an invalid account network.", "INVALID_ACCOUNT");
      }
      return account;
    }

    function validateNetwork(network) {
      if (!network || typeof network.chainId !== "string" || network.chainId.length === 0) {
        throw new AdenaError("Adena returned an invalid network response.", "INVALID_NETWORK");
      }
      if (typeof network.rpcUrl !== "string" || network.rpcUrl.length === 0) {
        throw new AdenaError("Adena returned an invalid network RPC URL.", "INVALID_NETWORK");
      }
      return network;
    }

    async function getAccount() {
      const data = validateResponse(
        await provider.GetAccount(),
        "GET_ACCOUNT",
        "Adena returned an invalid account response."
      );
      return validateAccount(data);
    }

    async function getNetwork() {
      const data = validateResponse(
        await provider.GetNetwork(),
        "GET_NETWORK",
        "Adena returned an invalid network response."
      );
      return validateNetwork(data);
    }

    async function refreshState() {
      if (!provider || destroyed) {
        return null;
      }
      if (refreshInFlight) {
        return refreshInFlight;
      }

      refreshInFlight = (async function () {
        publish({
          status: "connecting",
          account: null,
          network: null,
          networkCorrect: false,
          error: null,
        });
        try {
          const account = await getAccount();
          const network = await getNetwork();
          const networkCorrect = account.chainId === chainId && network.chainId === chainId;
          publish({
            status: networkCorrect ? "connected" : "wrong-network",
            established: true,
            account,
            network,
            networkCorrect,
            error: networkCorrect ? null : `Adena is connected to ${network.chainId}. Switch to ${chainId}.`,
          });
          return account;
        } catch (error) {
          publish({
            status: "error",
            established: false,
            account: null,
            network: null,
            networkCorrect: false,
            error: error.message || "Adena account or network retrieval failed.",
          });
          throw error;
        } finally {
          refreshInFlight = null;
        }
      })();

      return refreshInFlight;
    }

    function registerListeners() {
      if (listenersRegistered || !provider || typeof provider.On !== "function") {
        return;
      }
      provider.On("changedAccount", function () {
        void refreshState().catch(function () {});
      });
      provider.On("changedNetwork", function () {
        void refreshState().catch(function () {});
      });
      listenersRegistered = true;
    }

    async function connect() {
      if (!provider) {
        publish({
          providerAvailable: false,
          status: "unavailable",
          established: false,
          account: null,
          network: null,
          networkCorrect: false,
          error: null,
        });
        return null;
      }

      publish({
        providerAvailable: true,
        status: "connecting",
        established: false,
        account: null,
        network: null,
        networkCorrect: false,
        error: null,
      });

      try {
        validateEstablishment(await provider.AddEstablish(appName, [chainId]));
        registerListeners();
        const account = await refreshState();
        return account;
      } catch (error) {
        publish({
          status: "error",
          established: false,
          account: null,
          network: null,
          networkCorrect: false,
          error: error.message || "Adena connection failed.",
        });
        throw error;
      }
    }

    async function switchNetwork() {
      if (!provider) {
        throw new AdenaError("Adena is unavailable.", "PROVIDER_UNAVAILABLE");
      }
      const response = await provider.SwitchNetwork(chainId);
      validateResponse(response, "SWITCH_NETWORK_SUCCESS", "Adena returned an invalid network switch response.");
      await refreshState();
      if (!state.networkCorrect) {
        throw new AdenaError(`Adena did not switch to ${chainId}.`, "WRONG_NETWORK");
      }
      return getState();
    }

    async function ensureTransactionReady() {
      if (!provider) {
        throw new AdenaError("Adena is unavailable.", "PROVIDER_UNAVAILABLE");
      }
      if (!state.account || !state.network || !state.networkCorrect) {
        await connect();
      }
      if (!state.account || !state.network || !state.networkCorrect) {
        throw new AdenaError(`Switch Adena to ${chainId} before submitting a transaction.`, "WRONG_NETWORK");
      }
      return state.account;
    }

    async function callContract(funcName, args, memo) {
      const account = await ensureTransactionReady();
      const response = await provider.DoContract({
        messages: [
          {
            type: "/vm.m_call",
            value: {
              caller: account.address,
              send: "",
              pkg_path: options.pkgPath,
              func: funcName,
              args: args.map(function (arg) {
                return String(arg);
              }),
            },
          },
        ],
        gasFee,
        gasWanted,
        networkInfo: {
          chainId,
          rpcUrl,
        },
        memo: memo || `GnoSentinel ${funcName}`,
      });
      validateResponse(response, "TRANSACTION_SUCCESS", "Adena returned an invalid transaction response.");
      if (!response.data || typeof response.data.hash !== "string" || response.data.hash.length === 0) {
        throw new AdenaError("Adena returned a transaction without a hash.", "INVALID_TRANSACTION");
      }
      return response;
    }

    function destroy() {
      destroyed = true;
      refreshInFlight = null;
    }

    return {
      connect,
      switchNetwork,
      callContract,
      ensureTransactionReady,
      getState,
      setProvider,
      destroy,
    };
  }

  return {
    AdenaError,
    create,
  };
});
