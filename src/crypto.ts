
import canonicalize from "canonicalize";

const encoder = new TextEncoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer as ArrayBuffer;
}

export function canonicalJson(value: unknown): string {
  const result = canonicalize(value);
  if (typeof result !== "string") {
    throw new Error("Payload is not valid RFC 8785 JSON data");
  }
  return result;
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    toArrayBuffer(encoder.encode(value))
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export async function importPrivateKey(pkcs8Base64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "pkcs8",
    toArrayBuffer(fromBase64(pkcs8Base64)),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
}

export async function importPublicKey(spkiBase64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    toArrayBuffer(fromBase64(spkiBase64)),
    { name: "Ed25519" },
    true,
    ["verify"]
  );
}

export async function signCanonical(
  claims: unknown,
  privateKeyBase64: string
): Promise<string> {
  const key = await importPrivateKey(privateKeyBase64);
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    key,
    toArrayBuffer(encoder.encode(canonicalJson(claims)))
  );
  return toBase64(new Uint8Array(signature));
}

export async function verifyCanonical(
  claims: unknown,
  signatureBase64: string,
  publicKeyBase64: string
): Promise<boolean> {
  const key = await importPublicKey(publicKeyBase64);
  return crypto.subtle.verify(
    { name: "Ed25519" },
    key,
    toArrayBuffer(fromBase64(signatureBase64)),
    toArrayBuffer(encoder.encode(canonicalJson(claims)))
  );
}
