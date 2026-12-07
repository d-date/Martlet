import { createHash } from "node:crypto";

export const digest = createHash("sha256").update("x").digest("hex");
export const keys = crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
