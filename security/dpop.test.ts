import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { sha256 } from "./conversions";
import { getDpopToken, verifyDpopProof } from "./dpop";

const BASE = "https://api.example.com";

describe('DPoP', () => {
  let key: CryptoKeyPair;
  let jwk: Awaited<ReturnType<typeof exportJWK>>;

  beforeAll(async () => {
    key = await generateKeyPair("ES256", { extractable: true }) as CryptoKeyPair;
    jwk = await exportJWK(key.publicKey);
  });

  async function proof(claims: Record<string, unknown> = {}, header: Record<string, unknown> = {}, signWith: CryptoKey = key.privateKey) {
    const payload = { htm: "POST", htu: `${BASE}/user/login`, jti: "jti-1", iat: Math.floor(Date.now() / 1000), ...claims };
    return new SignJWT(payload).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk, ...header }).sign(signWith);
  }

  const request = (dpop?: string, url = `${BASE}/user/login`, method = "POST") =>
    new Request(url, { method, headers: dpop ? { DPoP: dpop } : {} });

  describe('getDpopToken', () => {
    it('parses the DPoP scheme case-insensitively', () => {
      expect(getDpopToken("DPoP abc")).toBe("abc");
      expect(getDpopToken("dpop abc")).toBe("abc");
    });

    it('rejects Bearer, missing and malformed headers', () => {
      for (const h of [undefined, "", "Bearer abc", "DPoP", "DPoP a b", "abc"]) {
        expect(getDpopToken(h)).toBeNull();
      }
    });
  });

  describe('verifyDpopProof', () => {
    it('accepts a valid proof and returns the thumbprint and jti', async () => {
      const result = await verifyDpopProof(request(await proof()), BASE);
      expect(result?.jti).toBe("jti-1");
      expect(result?.jkt).toBe(await calculateJwkThumbprint(jwk));
    });

    it('tolerates a trailing slash on publicBase and ignores the query string', async () => {
      const req = request(await proof(), `${BASE}/user/login?x=1`);
      expect(await verifyDpopProof(req, `${BASE}/`)).not.toBeNull();
    });

    it('returns the nonce claim when present', async () => {
      const result = await verifyDpopProof(request(await proof({ nonce: "n1" })), BASE);
      expect(result?.nonce).toBe("n1");
    });

    it('rejects a missing header or garbage', async () => {
      expect(await verifyDpopProof(request(), BASE)).toBeNull();
      expect(await verifyDpopProof(request("not-a-jwt"), BASE)).toBeNull();
    });

    it('rejects a wrong method or url', async () => {
      const p = await proof();
      expect(await verifyDpopProof(request(p, `${BASE}/user/login`, "GET"), BASE)).toBeNull();
      expect(await verifyDpopProof(request(p, `${BASE}/other`), BASE)).toBeNull();
      expect(await verifyDpopProof(request(p), "https://evil.example.com")).toBeNull();
    });

    it('rejects a stale or future iat', async () => {
      const now = Math.floor(Date.now() / 1000);
      expect(await verifyDpopProof(request(await proof({ iat: now - 3600 })), BASE)).toBeNull();
      expect(await verifyDpopProof(request(await proof({ iat: now + 3600 })), BASE)).toBeNull();
    });

    it('rejects a missing or empty jti', async () => {
      expect(await verifyDpopProof(request(await proof({ jti: "" })), BASE)).toBeNull();
      expect(await verifyDpopProof(request(await proof({ jti: undefined })), BASE)).toBeNull();
    });

    it('rejects a wrong typ', async () => {
      expect(await verifyDpopProof(request(await proof({}, { typ: "JWT" })), BASE)).toBeNull();
    });

    it('rejects a proof signed by a different key than the embedded one', async () => {
      const other = await generateKeyPair("ES256", { extractable: true }) as CryptoKeyPair;
      expect(await verifyDpopProof(request(await proof({}, {}, other.privateKey)), BASE)).toBeNull();
    });

    it('rejects a jwk that carries a private key', async () => {
      const priv = await exportJWK(key.privateKey);
      expect(await verifyDpopProof(request(await proof({}, { jwk: priv })), BASE)).toBeNull();
    });

    it('checks ath against the access token when one is given', async () => {
      const token = "access-token";
      const good = await proof({ ath: await sha256(token) });
      expect(await verifyDpopProof(request(good), BASE, token)).not.toBeNull();
      expect(await verifyDpopProof(request(good), BASE, "other-token")).toBeNull();
      expect(await verifyDpopProof(request(await proof()), BASE, token)).toBeNull();
    });
  });
});
