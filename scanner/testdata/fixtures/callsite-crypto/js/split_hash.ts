import { createHash, generateKeyPairSync } from "crypto";

export function digest(data: string): string {
  return createHash(
    "sha384"
  ).update(data).digest("hex");
}

export function makeRsa() {
  return generateKeyPairSync(
    "rsa",
    { modulusLength: 4096 }
  );
}
