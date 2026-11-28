export async function sha256Hex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyHmacSignature(
  secret: string,
  method: string,
  path: string,
  timestamp: string,
  nonce: string,
  bodyBytes: Uint8Array,
  providedSignature: string,
  maxSkewSeconds: number
): Promise<{ ok: boolean; reason?: string }> {
  if (!secret) return { ok: false, reason: "Missing AGENT_SHARED_SECRET" };
  if (!timestamp || !nonce || !providedSignature) {
    return { ok: false, reason: "Missing required HMAC headers" };
  }
  const ts = Number.parseInt(timestamp, 10);
  if (!Number.isFinite(ts)) return { ok: false, reason: "Invalid timestamp" };
  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - ts) > maxSkewSeconds) {
    return { ok: false, reason: "Timestamp expired" };
  }

  const bodyHash = await sha256Hex(bodyBytes);
  const canonical = new TextEncoder().encode(
    `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`
  );
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, canonical);
  const expected = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  if (!constantTimeEquals(expected, providedSignature.trim().toLowerCase())) {
    return { ok: false, reason: "Signature mismatch" };
  }
  return { ok: true };
}
