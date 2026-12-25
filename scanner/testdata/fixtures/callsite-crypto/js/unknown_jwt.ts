import jwt from "jsonwebtoken";

export function signUnknown(payload: object, key: string, algorithm: string): string {
  return jwt.sign(payload, key, { algorithm });
}
