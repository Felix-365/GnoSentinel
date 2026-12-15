# Railway deployment

GnoSentinel runs as one Railway service: the Go HTTP server serves the frontend, API, and WebAssembly assets from the same origin. No database or separate frontend service is required.

## Railway setup

1. In Railway, create a project and choose **Deploy from GitHub repo**. Connect `Felix-365/GnoSentinel`.
2. Select the `main` branch after the prepared changes have been reviewed and pushed.
3. Keep the service root directory at the repository root. Railway should detect and build the root `Dockerfile`; do not add a separate frontend service or override the Dockerfile start command.
4. In the service settings, set the health-check path to `/api/health`.
5. In **Networking**, choose **Generate Domain** to create the public URL.

These are manual Railway dashboard steps; this guide does not deploy or configure a Railway project.

## Runtime configuration

- `PORT` is assigned by Railway. The server binds to `0.0.0.0:$PORT` when it is present. The Docker image supplies `8080` as a local/default fallback; do not set a fixed port in Railway.
- The Docker command keeps the existing RPC at `https://rpc.onyx.testnets.gno.land:443` and chain ID `onyx-1`, and uses the existing registry realm `gno.land/r/g1zt8w45ecxhlsdse7hd5gwr6xzcaxy9zsej6hl2/ironclad`. These are existing network and compatibility values, not new deployments.
- `GNOSENTINEL_ALLOWED_ORIGINS` is optional and only needed if a separate origin must call the API. The single-service setup is same-origin and does not require it.
- The server has no application database. Do not provision PostgreSQL or other storage for this deployment.

The RPC can also be selected with the server's `-rpc` flag when deliberately changing the launch command. No RPC credential is required for the existing public Onyx endpoint. Do not change the chain, RPC, realm, or contract compatibility values without a separate review.

## Verify the service

After Railway reports the service healthy and the domain is available, check:

- `https://<generated-domain>/` loads the GnoSentinel interface.
- `https://<generated-domain>/api/health` returns JSON with `ok: true`, the Onyx RPC, and the configured registry realm.
- `https://<generated-domain>/api/rules` returns the analyzer rule catalog.
- `https://<generated-domain>/app.js` and `https://<generated-domain>/ironclad.wasm` return the frontend and WASM runtime assets.
- In the browser, run a source scan that does not publish an attestation. Remote scans and registry reads use the configured public Onyx RPC; no wallet connection or transaction is needed for those checks.

For a local Docker smoke test, if Docker is installed:

```sh
docker build -t gnosentinel .
docker run --rm -p 8080:8080 gnosentinel
```

Then open `http://localhost:8080/api/health`. Railway deployment, domain generation, and any on-chain transaction are outside this preparation.
