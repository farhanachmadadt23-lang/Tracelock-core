# TraceLock Core v0.1

A minimal signed-receipt prototype for proving that a JSON payload matches a previously issued cryptographic digest.

## What this prototype does

- Canonicalizes JSON using RFC 8785 (JCS).
- Hashes canonical payloads with SHA-256.
- Signs receipt claims using Ed25519.
- Verifies payload integrity and receipt signatures.
- Publishes the active public key at `/.well-known/keys.json`.

## Important limitations

This is an MVP prototype, not a production trust service.

- The first version uses one signing key configured by the operator.
- It does not yet implement key rotation, revocation, transparency logging, durable audit storage, authentication, per-customer quotas, or rate limiting.
- `/v1/attest` is intentionally unauthenticated for local testing. Do not expose it as a paid public service until authentication and abuse controls are added.
- A valid signature proves control of the signing key and integrity of signed claims; it does not prove that the underlying payload is truthful.
- Keep the private key secret. Anyone who obtains it can issue receipts as the configured issuer.

## Deploy from a phone

You can use GitHub's web editor and Cloudflare dashboard in a mobile browser. A terminal-based route is easier if you have a mobile terminal app.

1. Create a GitHub repository and upload this project.
2. Open Cloudflare dashboard and create a Workers application.
3. Connect the repository or deploy using Wrangler from a terminal environment.
4. Generate a keypair on a trusted machine/environment:
   `npm install && npm run keys`
5. Add the two values as Worker secrets:
   - `PRIVATE_KEY_PKCS8_B64`
   - `PUBLIC_KEY_SPKI_B64`
6. Set `ISSUER` and `KEY_ID` in `wrangler.toml`.
7. Deploy and test `/health`.

Never paste a production private key into a public repository, issue, chat, or client-side code.

## Local development

Requires Node.js 20+.

```bash
npm install
npm run keys
npx wrangler secret put PRIVATE_KEY_PKCS8_B64
npx wrangler secret put PUBLIC_KEY_SPKI_B64
npm run dev
```

Set the generated secrets in your local Wrangler environment before testing. For local development, use `.dev.vars` (never commit it):

```text
PRIVATE_KEY_PKCS8_B64=...
PUBLIC_KEY_SPKI_B64=...
```

## API

### `GET /health`

Returns service health.

### `GET /.well-known/keys.json`

Returns the active Ed25519 public key in base64 SPKI encoding.

### `POST /v1/attest`

Request:

```json
{
  "payload": {
    "order_id": "A-100",
    "status": "issued"
  }
}
```

Response:

```json
{
  "receipt": {
    "protocol": "tracelock",
    "version": "0.1",
    "issuer": "tracelock",
    "key_id": "tl-dev-001",
    "hash_algorithm": "SHA-256",
    "digest": "<64 lowercase hex characters>",
    "issued_at": "<ISO-8601 timestamp>",
    "signature_algorithm": "Ed25519",
    "signature": "<base64 signature>"
  }
}
```

### `POST /v1/verify`

Request:

```json
{
  "payload": {
    "order_id": "A-100",
    "status": "issued"
  },
  "receipt": {
    "...": "the complete receipt returned by /v1/attest"
  }
}
```

Returns `valid: true` only when the payload digest matches and the signature verifies.

## Protocol signing rule

The Ed25519 signature is computed over the RFC 8785 canonical JSON serialization of the receipt claims, excluding `signature` and `signature_algorithm`. The claims include protocol, version, issuer, key_id, hash_algorithm, digest, and issued_at.

The payload itself is canonicalized separately before SHA-256 hashing.

## Next engineering milestones

1. Add offline verifier package and cross-language test vectors.
2. Add key rotation and a public key history format.
3. Add authentication and rate limiting before public hosted usage.
4. Add append-only transparency log with Merkle inclusion proofs.
5. Add a stable v1 specification only after independent implementations pass conformance tests.
CI trigger test.
