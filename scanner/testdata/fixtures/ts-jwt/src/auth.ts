import jwt from "jsonwebtoken";
import { createSign, createHash } from "crypto";

const payload = { sub: "user-1" };

// Classical RSA JWT signing — intentional fixture
export function signToken(key: string): string {
  return jwt.sign(payload, key, { algorithm: "RS256" });
}

export function signDigest(data: string): Buffer {
  const signer = createSign("RSA-SHA256");
  signer.update(data);
  return signer.sign("dummy-key");
}

export function hash(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}
