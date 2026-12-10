import { describe, expect, it } from "vitest";
import { DPOP_NONCE_TTL_S } from "../constants";
import { createDpopNonce, verifyDpopNonce } from "./dpop-nonce";

describe('DPoP nonce', () => {
  const secret = 'nonce-secret';
  const now = 1_800_000_000_000;

  it('accepts a fresh nonce', async () => {
    expect(await verifyDpopNonce(await createDpopNonce(secret, now), secret, now)).toBe(true);
  });

  it('accepts a nonce up to the TTL old, and rejects it after', async () => {
    const nonce = await createDpopNonce(secret, now);
    expect(await verifyDpopNonce(nonce, secret, now + DPOP_NONCE_TTL_S * 1000)).toBe(true);
    expect(await verifyDpopNonce(nonce, secret, now + (DPOP_NONCE_TTL_S + 2) * 1000)).toBe(false);
  });

  it('rejects a nonce from the future', async () => {
    const nonce = await createDpopNonce(secret, now + 3_600_000);
    expect(await verifyDpopNonce(nonce, secret, now)).toBe(false);
  });

  it('rejects a different secret', async () => {
    expect(await verifyDpopNonce(await createDpopNonce(secret, now), 'other', now)).toBe(false);
  });

  it('rejects a tampered timestamp', async () => {
    const [, sig] = (await createDpopNonce(secret, now)).split('.');
    const later = Math.floor((now + 30_000) / 1000).toString(36);
    expect(await verifyDpopNonce(`${later}.${sig}`, secret, now)).toBe(false);
  });

  it('rejects missing and malformed values', async () => {
    for (const n of [undefined, '', 'abc', 'a.b.c', '!!.sig']) {
      expect(await verifyDpopNonce(n, secret, now)).toBe(false);
    }
  });
});
