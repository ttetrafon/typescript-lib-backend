import { describe, expect, it } from "vitest";
import { strToBase64 } from "./conversions";
import {
  clearRefreshCookie, clearSessionCookie, createRefreshCookie, createSessionCookie,
  getPayloadFromCookie, getSessionFromCookie
} from "./cookies";
import { ABSOLUTE_TTL_MS, REFRESH_COOKIE_NAME, SESSION_COOKIE_NAME, SESSION_DURATION_MS } from "../constants";

describe('Cookies', () => {
  describe('session cookie', () => {
    it('is HttpOnly, Lax, Secure and lasts the session duration', () => {
      const c = createSessionCookie('tok');
      expect(c).toContain(`${SESSION_COOKIE_NAME}=tok`);
      expect(c).toContain(`Max-Age=${SESSION_DURATION_MS / 1000}`);
      for (const part of ['Path=/', 'HttpOnly', 'SameSite=Lax', 'Secure']) expect(c).toContain(part);
    });

    it('omits Secure when asked (local development)', () => {
      expect(createSessionCookie('tok', false)).not.toContain('Secure');
    });

    it('clears with Max-Age=0', () => {
      const c = clearSessionCookie();
      expect(c).toContain(`${SESSION_COOKIE_NAME}=;`);
      expect(c).toContain('Max-Age=0');
    });
  });

  describe('getSessionFromCookie', () => {
    it('finds the token among other cookies', () => {
      expect(getSessionFromCookie(`a=1; ${SESSION_COOKIE_NAME}=abc; b=2`)).toBe('abc');
    });

    it('keeps "=" characters inside the value', () => {
      expect(getSessionFromCookie(`${SESSION_COOKIE_NAME}=a=b==`)).toBe('a=b==');
    });

    it('returns null for a missing header, missing cookie or empty value', () => {
      expect(getSessionFromCookie(null)).toBeNull();
      expect(getSessionFromCookie('a=1')).toBeNull();
      expect(getSessionFromCookie(`${SESSION_COOKIE_NAME}=`)).toBeNull();
    });
  });

  describe('getPayloadFromCookie', () => {
    const jwt = (body: string) => `${strToBase64('{}')}.${body}.sig`;

    it('decodes the payload of the cookie JWT', () => {
      const cookie = `${SESSION_COOKIE_NAME}=${jwt(strToBase64(JSON.stringify({ sub: 7 })))}`;
      expect(getPayloadFromCookie<{ sub: number; username: string; iat: number; exp: number }>(cookie)?.sub).toBe(7);
    });

    it('returns null for no cookie, a non-JWT value or a bad body', () => {
      expect(getPayloadFromCookie(null)).toBeNull();
      expect(getPayloadFromCookie(`${SESSION_COOKIE_NAME}=notajwt`)).toBeNull();
      expect(getPayloadFromCookie(`${SESSION_COOKIE_NAME}=${jwt('!!!')}`)).toBeNull();
      expect(getPayloadFromCookie(`${SESSION_COOKIE_NAME}=${jwt(strToBase64('not json'))}`)).toBeNull();
    });
  });

  describe('refresh cookie', () => {
    it('is scoped to the given path, HttpOnly, Strict and Secure by default', () => {
      const c = createRefreshCookie('r', '/user/refresh');
      expect(c).toContain(`${REFRESH_COOKIE_NAME}=r`);
      expect(c).toContain('Path=/user/refresh');
      expect(c).toContain(`Max-Age=${ABSOLUTE_TTL_MS / 1000}`);
      for (const part of ['HttpOnly', 'SameSite=Strict', 'Secure']) expect(c).toContain(part);
    });

    it('can drop SameSite and Secure', () => {
      const c = createRefreshCookie('r', '/p', false, false);
      expect(c).not.toContain('SameSite');
      expect(c).not.toContain('Secure');
    });

    it('clears on the same path', () => {
      const c = clearRefreshCookie('/user/refresh');
      expect(c).toContain('Max-Age=0');
      expect(c).toContain('Path=/user/refresh');
    });
  });
});
