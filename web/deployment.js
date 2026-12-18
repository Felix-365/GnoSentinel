(function (root) {
  "use strict";

  const CHAIN_ID = "gnoland-1";
  const RPC_URL = "https://rpc.gno.land:443";
  const CREATOR = "g19a2ngt2d6stgcrpcwc99k5kdnlrt63aa4luv6s";
  const PACKAGE_PATH = "gno.land/p/" + CREATOR + "/ironclad";

  function setStatus(message, isError) {
    const status = document.getElementById("status");
    status.textContent = message;
    status.className = isError ? "error" : "success";
  }

  function validateAddress(address) {
    return typeof address === "string" && /^g1[0-9a-z]{38}$/.test(address);
  }

  function validateSignedResponse(response) {
    return !!(response &&
      response.status === "success" &&
      response.code === 0 &&
      response.type === "SIGN_TX" &&
      response.data &&
      response.data.document &&
      response.data.signature);
  }

  function validateAminoDocument(documentValue) {
    if (!documentValue || documentValue.chain_id !== CHAIN_ID) {
      throw new Error("The signed transaction is not for gnoland-1.");
    }
    if (!Array.isArray(documentValue.msgs) || documentValue.msgs.length !== 1) {
      throw new Error("The signed transaction must contain exactly one AddPackage message.");
    }
    const msg = documentValue.msgs[0];
    if (!msg || msg.type !== "/vm.m_addpkg") {
      throw new Error("The signed transaction does not contain /vm.m_addpkg.");
    }
    const value = msg.value;
    if (!value || value.creator !== CREATOR) {
      throw new Error("The signed transaction creator does not match GnoSentinel.");
    }
    if (!value.package || value.package.path !== PACKAGE_PATH || value.package.name !== "ironclad") {
      throw new Error("The signed package path or name is incorrect.");
    }
  }

  async function fetchPackage() {
    const response = await fetch("/api/deployment/package", { headers: { Accept: "application/json" } });
    if (!response.ok) {
      throw new Error("Unable to load the local pure package.");
    }
    const pkg = await response.json();
    if (pkg.Name !== "ironclad" || pkg.Path !== PACKAGE_PATH || !Array.isArray(pkg.Files) || pkg.Files.length === 0) {
      throw new Error("The local deployment package is invalid.");
    }
    return pkg;
  }

  async function establishAdena(provider) {
    if (typeof provider.AddEstablish === "function") {
      await provider.AddEstablish({ chainIds: [CHAIN_ID] });
    } else if (typeof provider.Enable === "function") {
      await provider.Enable({ chainIds: [CHAIN_ID] });
    }
  }

  async function getAdenaAccount(provider) {
    const accountResponse = await provider.GetAccount();
    if (accountResponse.status !== "success" || accountResponse.code !== 0 || accountResponse.type !== "GET_ACCOUNT") {
      throw new Error("Adena account verification failed.");
    }
    const account = accountResponse.data;
    if (!validateAddress(account.address)) {
      throw new Error("Adena returned an invalid Gno address.");
    }
    if (account.address !== CREATOR) {
      throw new Error("The Adena account is not the GnoSentinel creator.");
    }
    if (account.chainId !== CHAIN_ID) {
      throw new Error("Switch Adena to gnoland-1 before signing.");
    }
    return account;
  }

  async function getAdenaNetwork(provider) {
    const networkResponse = await provider.GetNetwork();
    if (networkResponse.status !== "success" || networkResponse.code !== 0 || networkResponse.type !== "GET_NETWORK") {
      throw new Error("Adena network verification failed.");
    }
    if (networkResponse.data.chainId !== CHAIN_ID) {
      throw new Error("Adena is not connected to gnoland-1.");
    }
  }

  async function signPackage(provider, pkg) {
    if (typeof provider.Sign !== "function") {
      throw new Error("Adena 1.24.1 Sign API is unavailable.");
    }
    const adenaPackage = {
      name: "ironclad",
      path: PACKAGE_PATH,
      files: pkg.Files.map(function (file) {
        return { name: file.Name, body: file.Body };
      }),
    };
    const response = await provider.Sign({
      messages: [{
        type: "/vm.m_addpkg",
        value: {
          creator: CREATOR,
          send: "",
          deposit: "",
          max_deposit: "",
          package: adenaPackage,
        },
      }],
      memo: "GnoSentinel Ironclad mainnet submission",
    });
    if (!validateSignedResponse(response)) {
      throw new Error("Adena returned an invalid signed transaction.");
    }
    validateAminoDocument(response.data.document);
    return response.data;
  }

  function appendReview(label, value) {
    const details = document.getElementById("reviewDetails");
    const wrapper = document.createElement("div");
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = value;
    wrapper.appendChild(dt);
    wrapper.appendChild(dd);
    details.appendChild(wrapper);
  }

  async function run() {
    const provider = root.adena;
    if (!provider) {
      throw new Error("Adena extension was not detected.");
    }
    await establishAdena(provider);
    const account = await getAdenaAccount(provider);
    await getAdenaNetwork(provider);
    const pkg = await fetchPackage();
    setStatus("Adena PIN approval is requested by the wallet. Nothing is being broadcast.", false);
    const signed = await signPackage(provider, pkg);

    const simulationResponse = await fetch("/api/deployment/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chainId: CHAIN_ID,
        address: account.address,
        document: signed.document,
        signature: signed.signature,
      }),
    });
    const result = await simulationResponse.json();
    if (!simulationResponse.ok) {
      throw new Error(result.detail || result.error || "Gno v1.9.0 simulation failed.");
    }
    if (result.gasUsed > result.gasWanted) {
      throw new Error("Gas used exceeds Adena-signed gas wanted. Submission stopped.");
    }

    document.getElementById("reviewPanel").hidden = false;
    document.getElementById("reviewDetails").replaceChildren();
    appendReview("Creator", result.creator);
    appendReview("Package", result.packagePath);
    appendReview("Account number", result.accountNumber);
    appendReview("Sequence", result.sequence);
    appendReview("Gas wanted", String(result.gasWanted));
    appendReview("Gas used", String(result.gasUsed));
    appendReview("Gas fee", result.gasFee);
    appendReview("Source digest", result.sourceDigest);
    appendReview("Public key address", result.pubKeyAddress);
    appendReview("Chain", result.chainId);
    document.getElementById("encodedTx").textContent = result.encodedTxBase64;
    setStatus("Signed transaction validated and simulated successfully. Manual review only; broadcast is disabled.", false);
  }

  root.GnoSentinelDeployment = {
    validateAddress,
    validateSignedResponse,
    validateAminoDocument,
    run,
  };

  document.getElementById("signButton").addEventListener("click", function () {
    const button = document.getElementById("signButton");
    button.disabled = true;
    run().catch(function (error) {
      setStatus(error.message || "Deployment preparation failed.", true);
    }).finally(function () {
      button.disabled = false;
    });
  });
})(typeof globalThis !== "undefined" ? globalThis : window);
