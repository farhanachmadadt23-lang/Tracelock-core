export interface Env {
  PRIVATE_KEY_PKCS8_B64: string;
  PUBLIC_KEY_SPKI_B64: string;
  ISSUER: string;
  KEY_ID: string;
}

export interface ReceiptClaims {
  protocol: "tracelock";
  version: "0.1";
  issuer: string;
  key_id: string;
  hash_algorithm: "SHA-256";
  digest: string;
  issued_at: string;
}

export interface Receipt extends ReceiptClaims {
  signature_algorithm: "Ed25519";
  signature: string;
}
