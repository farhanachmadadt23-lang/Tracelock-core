import {
  canonicalJson,
  sha256Hex,
  signCanonical,
  verifyCanonical
} from "./crypto";
import type { Env, Receipt, ReceiptClaims } from "./types";

const encoder = new TextEncoder();
const MAX_BODY_BYTES = 64 * 1024;

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

async function readJson(request: Request): Promise<any> {
  const contentLength = Number(request.headers.get("content-length") || "0");
  if (contentLength > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  const text = await request.text();
  if (encoder.encode(text).byteLength > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  return JSON.parse(text);
}

function claimsFromReceipt(receipt: Receipt): ReceiptClaims {
  return {
    protocol: receipt.protocol,
    version: receipt.version,
    issuer: receipt.issuer,
    key_id: receipt.key_id,
    hash_algorithm: receipt.hash_algorithm,
    digest: receipt.digest,
    issued_at: receipt.issued_at
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json({ ok: true, service: "tracelock", version: "0.1.0" });
    }

    if (request.method === "GET" && url.pathname === "/.well-known/keys.json") {
      return json({
        protocol: "tracelock",
        keys: [{
          key_id: env.KEY_ID,
          algorithm: "Ed25519",
          encoding: "base64-spki",
          public_key: env.PUBLIC_KEY_SPKI_B64
        }]
      });
    }

    if (request.method === "POST" && url.pathname === "/v1/attest") {
      try {
        const body = await readJson(request);
        if (!body || typeof body !== "object" || !("payload" in body)) {
          return json({ error: "INVALID_REQUEST", message: "Expected { payload: ... }" }, 400);
        }

        const canonicalPayload = canonicalJson(body.payload);
        const digest = await sha256Hex(canonicalPayload);
        const claims: ReceiptClaims = {
          protocol: "tracelock",
          version: "0.1",
          issuer: env.ISSUER,
          key_id: env.KEY_ID,
          hash_algorithm: "SHA-256",
          digest,
          issued_at: new Date().toISOString()
        };

        const signature = await signCanonical(claims, env.PRIVATE_KEY_PKCS8_B64);
        const receipt: Receipt = {
          ...claims,
          signature_algorithm: "Ed25519",
          signature
        };
        return json({ receipt });
      } catch (error) {
        const message = error instanceof Error ? error.message : "UNKNOWN_ERROR";
        const status = message === "BODY_TOO_LARGE" ? 413 : 400;
        return json({ error: message === "BODY_TOO_LARGE" ? message : "INVALID_PAYLOAD" }, status);
      }
    }

    if (request.method === "POST" && url.pathname === "/v1/verify") {
      try {
        const body = await readJson(request);
        if (!body || typeof body !== "object" || !("payload" in body) || !body.receipt) {
          return json({ error: "INVALID_REQUEST", message: "Expected { payload, receipt }" }, 400);
        }

        const receipt = body.receipt as Receipt;
        if (
          receipt.protocol !== "tracelock" ||
          receipt.version !== "0.1" ||
          receipt.hash_algorithm !== "SHA-256" ||
          receipt.signature_algorithm !== "Ed25519" ||
          receipt.key_id !== env.KEY_ID ||
          typeof receipt.digest !== "string" ||
          typeof receipt.signature !== "string"
        ) {
          return json({ valid: false, reason: "UNSUPPORTED_OR_UNKNOWN_RECEIPT" });
        }

        const digest = await sha256Hex(canonicalJson(body.payload));
        if (digest !== receipt.digest) {
          return json({ valid: false, reason: "PAYLOAD_MISMATCH" });
        }

        const signatureValid = await verifyCanonical(
          claimsFromReceipt(receipt),
          receipt.signature,
          env.PUBLIC_KEY_SPKI_B64
        );

        return json({
          valid: signatureValid,
          reason: signatureValid ? "VALID" : "INVALID_SIGNATURE"
        });
      } catch {
        return json({ error: "INVALID_REQUEST" }, 400);
      }
    }

    return json({ error: "NOT_FOUND" }, 404);
  }
};
