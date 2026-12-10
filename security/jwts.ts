import { JWTPayload } from "library/lib/types/authentication";
import { SESSION_DURATION_MS } from "../constants";
import { strToBase64, bytesToBase64, base64urlToStr } from "./conversions";
import { signToken } from "./sessions";

/**
 * Create a signed JWT containing user info
 */
export async function createJWT<T extends JWTPayload>(
  payload: Omit<T, 'iat' | 'exp'>,
  secret: string,
  ttlSeconds: number = Math.floor(SESSION_DURATION_MS / 1000)
): Promise<string> {
  const header = strToBase64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const body = strToBase64(
    JSON.stringify({ ...payload, iat: now, exp: now + ttlSeconds })
  );
  const data = `${header}.${body}`;
  const sigHex = await signToken(data, secret);
  const sigBytes = new Uint8Array(sigHex.match(/.{2}/g)!.map((b) => parseInt(b, 16)));
  return `${data}.${bytesToBase64(sigBytes)}`;
}

/**
 * Verify a JWT and return its payload, or null if invalid, malformed or expired.
 * The JWT travels in the session cookie; use the helpers in `cookies.ts` to set, clear and read it.
 */
export async function verifyJWT<T extends JWTPayload>(token: string, secret: string): Promise<T | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [header, body, sig] = parts;
  const data = `${header}.${body}`;

  if (!sig || !body) return null;

  const expectedHex = await signToken(data, secret);
  const expectedBytes = new Uint8Array(expectedHex.match(/.{2}/g)!.map((b) => parseInt(b, 16)));
  const expectedSig = bytesToBase64(expectedBytes);

  // Constant-time comparison
  if (sig.length !== expectedSig.length) return null;
  let diff = 0;
  for (let i = 0; i < sig.length; i++) {
    diff |= sig.charCodeAt(i) ^ expectedSig.charCodeAt(i);
  }
  if (diff !== 0) return null;

  try {
    const decoded = JSON.parse(base64urlToStr(body)) as T;
    if (typeof decoded.exp !== "number" || Date.now() / 1000 > decoded.exp) return null;
    return decoded;
  } catch {
    return null;
  }
}
