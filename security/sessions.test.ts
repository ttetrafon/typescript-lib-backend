import { describe, expect, it, vi } from "vitest";
import { SESSION_PREFIX } from "../constants";
import { createSession, generateSessionId, invalidateSession, signToken, verifySession, verifySignature } from "./sessions";

describe('Session Utilities', () => {
  const secret = 'test-secret';
  const tokenDuration = 7 * 24 * 60 * 60 * 1000;

  describe('generateSessionId', () => {
    it('should generate a valid session id', async () => {
      const sessionId = generateSessionId();

      expect(sessionId.length).toBeGreaterThan(0);
    });
  });

  describe('signToken', () => {
    it('should generate a valid signature', async () => {
      const sessionId = generateSessionId();
      const expiresAt = Date.now() + tokenDuration;
      const data = `${sessionId}.${expiresAt}`;
      const signature = await signToken(data, secret);

      expect(signature.length).greaterThan(0);
    });
  });

  describe('verifySignature', () => {
    it('should verify a signed token', async () => {
      const sessionId = generateSessionId();
      const expiresAt = Date.now() + tokenDuration;
      const data = `${sessionId}.${expiresAt}`;
      const signature = await signToken(data, secret);

      const verificationResult = await verifySignature(data, signature, secret);

      expect(verificationResult).toBeTruthy();
    });

    it('should not verify a modified token', async () => {
      const sessionId = generateSessionId();
      const expiresAt = Date.now() + tokenDuration;
      const data = `${sessionId}.${expiresAt}`;
      const signature = await signToken(data, secret);

      const dataModified = `${sessionId}.${expiresAt + 1000}`;
      const verificationResult = await verifySignature(dataModified, signature, secret);

      expect(verificationResult).toBeFalsy();
    });
  });

  describe('createSession', () => {
    it('stores the session with a TTL and returns a signed token', async () => {
      const store = vi.fn().mockResolvedValue(undefined);
      const token = await createSession(store, secret);

      const [sessionId, expiresAt, signature] = token.split('.');
      expect(sessionId).toBeTruthy();
      expect(Number(expiresAt)).toBeGreaterThan(Date.now());
      expect(await verifySignature(`${sessionId}.${expiresAt}`, signature!, secret)).toBe(true);

      expect(store).toHaveBeenCalledTimes(1);
      const [key, , options] = store.mock.calls[0]!;
      expect(key).toBe(`${SESSION_PREFIX}${sessionId}`);
      expect(options.expirationTtl).toBe(Math.floor(tokenDuration / 1000));
    });

    it('creates a different session each time', async () => {
      const store = vi.fn().mockResolvedValue(undefined);
      expect(await createSession(store, secret)).not.toBe(await createSession(store, secret));
    });
  });

  describe('verifySession', () => {
    const sign = async (sessionId: string, expiresAt: number | string) => {
      const data = `${sessionId}.${expiresAt}`;
      return `${data}.${await signToken(data, secret)}`;
    };

    it('accepts a valid token when the session is stored', async () => {
      const token = await createSession(vi.fn(), secret);
      const lookup = vi.fn().mockResolvedValue('{"createdAt":1}');
      const result = await verifySession(token, lookup, secret);

      expect(result).not.toBeNull();
      expect(lookup).toHaveBeenCalledWith(`${SESSION_PREFIX}${result!.sessionId}`);
    });

    it('accepts a valid token without a lookup (stateless)', async () => {
      const token = await createSession(vi.fn(), secret);
      expect(await verifySession(token, null, secret)).not.toBeNull();
    });

    it('rejects a revoked or unknown session', async () => {
      const token = await createSession(vi.fn(), secret);
      expect(await verifySession(token, vi.fn().mockResolvedValue(null), secret)).toBeNull();
    });

    it('rejects a wrong secret', async () => {
      const token = await createSession(vi.fn(), secret);
      expect(await verifySession(token, null, 'other-secret')).toBeNull();
    });

    it('rejects a tampered expiry', async () => {
      const token = await createSession(vi.fn(), secret);
      const [id, exp, sig] = token.split('.');
      expect(await verifySession(`${id}.${Number(exp) + 1000}.${sig}`, null, secret)).toBeNull();
    });

    it('rejects an expired token', async () => {
      const token = await sign('abc', Date.now() - 1000);
      expect(await verifySession(token, null, secret)).toBeNull();
    });

    it('rejects a non-numeric expiry even when correctly signed', async () => {
      expect(await verifySession(await sign('abc', 'soon'), null, secret)).toBeNull();
    });

    it('rejects malformed tokens', async () => {
      for (const t of ['', 'a.b', 'a.b.c.d', '..', 'a..c']) {
        expect(await verifySession(t, null, secret)).toBeNull();
      }
    });
  });

  describe('invalidateSession', () => {
    it('deletes the session of a valid token', async () => {
      const token = await createSession(vi.fn(), secret);
      const remove = vi.fn().mockResolvedValue(undefined);
      await invalidateSession(token, secret, vi.fn().mockResolvedValue('x'), remove);

      expect(remove).toHaveBeenCalledWith(`${SESSION_PREFIX}${token.split('.')[0]}`);
    });

    it('does nothing for an invalid token', async () => {
      const remove = vi.fn();
      await invalidateSession('garbage', secret, vi.fn(), remove);
      expect(remove).not.toHaveBeenCalled();
    });

    it('does nothing when the session is already gone', async () => {
      const token = await createSession(vi.fn(), secret);
      const remove = vi.fn();
      await invalidateSession(token, secret, vi.fn().mockResolvedValue(null), remove);
      expect(remove).not.toHaveBeenCalled();
    });
  });
});
