import { describe, expect, it } from "vitest";
import { formatRefreshToken, parseRefreshToken, randomToken } from "./tokens";

describe('Tokens', () => {
  it('randomToken is url-safe and unique', () => {
    const a = randomToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(a.length).toBeGreaterThanOrEqual(43);
    expect(a).not.toBe(randomToken());
  });

  it('round-trips a refresh token', () => {
    const t = formatRefreshToken(42, 'sid1', 'secret1');
    expect(t).toBe('42.sid1.secret1');
    expect(parseRefreshToken(t)).toEqual({ userId: 42, sid: 'sid1', secret: 'secret1' });
  });

  it('round-trips a real random secret', () => {
    const secret = randomToken();
    expect(parseRefreshToken(formatRefreshToken(1, 'abc', secret))?.secret).toBe(secret);
  });

  it('rejects missing, oversized and malformed tokens', () => {
    for (const t of [null, undefined, '', 'a.b', '1.2', '1.2.3.4', '1..3', '.2.3', 'x.2.3', '-1.2.3', `1.2.${'a'.repeat(600)}`]) {
      expect(parseRefreshToken(t as string | null | undefined)).toBeNull();
    }
  });

  it('rejects user ids beyond the safe integer range', () => {
    expect(parseRefreshToken('99999999999999999999.s.x')).toBeNull();
  });
});
