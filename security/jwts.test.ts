import { DpopJWTPayload, JWTPayload } from "library/lib/types/authentication";
import { describe, expect, it } from "vitest";
import { getSessionFromCookie } from "./cookies";
import { bytesToBase64, strToBase64 } from "./conversions";
import { signToken } from "./sessions";
import { createJWT, verifyJWT } from "./jwts";

describe('JWT Utilities', () => {
  const secret = 'test-secret';
  const payload: JWTPayload = {
    sub: 125,
    username: 'test-user',
    iat: 0,
    exp: 0
  };

  it('should create a valid JWT', async () => {
    const token = await createJWT(payload, secret);

    expect(typeof token).toBe('string');
    expect(token.length).toBeGreaterThan(0);
  });

  it('should verify a valid JWT', async () => {
    const token = await createJWT(payload, secret);
    const verified = await verifyJWT<typeof payload>(token, secret);

    expect(verified).not.toBeNull();
    if (verified) {
      expect(verified.sub).toBe(125);
      expect(verified.username).toBe('test-user');
    }
  });

  it('should reject a JWT signed with another secret', async () => {
    const token = await createJWT(payload, secret);
    expect(await verifyJWT<JWTPayload>(token, 'other-secret')).toBeNull();
  });

  it('should reject a JWT whose body was tampered with', async () => {
    const [h, , s] = (await createJWT(payload, secret)).split('.');
    const forged = strToBase64(JSON.stringify({ ...payload, sub: 1, iat: 0, exp: 9999999999 }));
    expect(await verifyJWT<JWTPayload>(`${h}.${forged}.${s}`, secret)).toBeNull();
  });

  it('should reject an expired JWT', async () => {
    const token = await createJWT(payload, secret, -10);
    expect(await verifyJWT<JWTPayload>(token, secret)).toBeNull();
  });

  it('should carry extra (DPoP) claims through', async () => {
    const dpop: DpopJWTPayload = { ...payload, sid: 's1', cnf: { jkt: 'k1' } };
    const verified = await verifyJWT<DpopJWTPayload>(await createJWT(dpop, secret), secret);
    expect(verified?.sid).toBe('s1');
    expect(verified?.cnf.jkt).toBe('k1');
  });

  it('should reject an invalid JWT', async () => {
    const verified = await verifyJWT<JWTPayload>('invalid-token', secret);

    expect(verified).toBeNull();
  });

  it('should return null for a token with a malformed body', async () => {
    // correctly signed, but the body is not valid base64/JSON
    const data = 'aGVhZGVy.bm90LWpzb24';
    const hex = await signToken(data, secret);
    const sig = bytesToBase64(new Uint8Array(hex.match(/.{2}/g)!.map((b) => parseInt(b, 16))));
    expect(await verifyJWT<JWTPayload>(`${data}.${sig}`, secret)).toBeNull();
  });

  it('should extract JWT from cookie header', () => {
    const cookieHeader = 'token=abc123; other=value';
    const token = getSessionFromCookie(cookieHeader);

    expect(token).toBe('abc123');
  });

  it('should return null when no token found in cookie', () => {
    const cookieHeader = 'other=value; another=test';
    const token = getSessionFromCookie(cookieHeader);

    expect(token).toBeNull();
  });
});
