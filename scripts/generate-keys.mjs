import { generateKeyPairSync } from "node:crypto";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");

const privateDer = privateKey.export({ format: "der", type: "pkcs8" });
const publicDer = publicKey.export({ format: "der", type: "spki" });

console.log("\nCopy these values into Cloudflare Worker secrets.\n");
console.log("PRIVATE_KEY_PKCS8_B64=");
console.log(privateDer.toString("base64"));
console.log("\nPUBLIC_KEY_SPKI_B64=");
console.log(publicDer.toString("base64"));
console.log("\nKeep PRIVATE_KEY_PKCS8_B64 secret. Never commit it to Git.\n");
