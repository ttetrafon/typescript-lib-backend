import { SessionTokenInfo } from "library/lib/types/authentication";
import { SESSION_DURATION_MS, SESSION_PREFIX } from "../constants";

/**
 * Generate a cryptographically secure random session ID
 */
export function generateSessionId(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Create an HMAC signature for a session token
 */
export async function signToken(data: string, secret: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Verify an HMAC signature
 */
export async function verifySignature(data: string, signature: string, secret: string): Promise<boolean> {
  const expectedSignature = await signToken(data, secret);
  // Constant-time comparison
  if (signature.length !== expectedSignature.length) return false;
  let result = 0;
  for (let i = 0; i < signature.length; i++) {
    result |= signature.charCodeAt(i) ^ expectedSignature.charCodeAt(i);
  }
  return result === 0;
}

/**
 * Create a new session and return the session token
 */
export async function createSession(
  setSessionSecretCb: (key: string, value: string, options: { expirationTtl: number }) => Promise<unknown>,
  secret: string
): Promise<string> {
  const sessionId = generateSessionId();
  const expiresAt = Date.now() + SESSION_DURATION_MS;

  // Store the session with a TTL
  await setSessionSecretCb(
    `${SESSION_PREFIX}${sessionId}`,
    JSON.stringify({ createdAt: Date.now() }),
    { expirationTtl: Math.floor(SESSION_DURATION_MS / 1000) }
  );
  // await kv.put(
  //   `${SESSION_PREFIX}${sessionId}`,
  //   JSON.stringify({ createdAt: Date.now() }),
  //   { expirationTtl: Math.floor(SESSION_DURATION_MS / 1000) }
  // );

  // Create signed token: sessionId.expiresAt.signature
  const data = `${sessionId}.${expiresAt}`;
  const signature = await signToken(data, secret);

  return `${data}.${signature}`;
}

/**
 * Verify a session token (`<sessionId>.<expiresAt>.<signature>`).
 * Returns null if it is malformed, has a bad signature, is expired, or (when a lookup is given) was revoked.
 *
 * @param getSessionDataCb Looks up the stored session by key (`SESSION_PREFIX` + id); a falsy result means revoked or unknown.
 *                         Pass null for purely stateless verification (no revocation).
 */
export async function verifySession(
  token: string,
  getSessionDataCb: ((key: string) => Promise<unknown>) | null,
  secret: string
): Promise<SessionTokenInfo | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [sessionId, expiresAtStr, signature] = parts;
  if (!sessionId || !expiresAtStr || !signature) return null;
  if (!/^\d+$/.test(expiresAtStr)) return null;

  const isValid = await verifySignature(`${sessionId}.${expiresAtStr}`, signature, secret);
  if (!isValid) return null;

  const expiresAt = parseInt(expiresAtStr, 10);
  if (Date.now() > expiresAt) return null;

  if (getSessionDataCb != null) {
    const sessionData = await getSessionDataCb(`${SESSION_PREFIX}${sessionId}`);
    if (!sessionData) return null;
  }

  return { sessionId, expiresAt };
}

/**
 * Invalidate a session (logout). Does nothing if the token is not valid.
 */
export async function invalidateSession(
  token: string,
  secret: string,
  getSessionDataCb: (key: string) => Promise<unknown>,
  deleteSessionCb: (key: string) => Promise<unknown>
): Promise<void> {
  const session = await verifySession(token, getSessionDataCb, secret);
  if (session) {
    await deleteSessionCb(`${SESSION_PREFIX}${session.sessionId}`);
  }
}
