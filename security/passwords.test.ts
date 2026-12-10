import { describe, expect, it, vi } from "vitest";
import { PASSWORD_PBKDF2_ITERATIONS } from "../constants";
import { getStoredPasswordHash, isPasswordConfigured, hashPassword, setPasswordHash, verifyPassword } from "./passwords";

describe('Password Utilities', () => {
  describe('hashPassword', () => {
    it('should hash a password correctly', async () => {
      const password = 'testPassword123';
      const hash = await hashPassword(password);

      expect(typeof hash).toBe('string');
      expect(hash.length).toBeGreaterThan(0);
    });

    it('should produce different hashes for different passwords', async () => {
      const hash1 = await hashPassword('password1');
      const hash2 = await hashPassword('password2');

      expect(hash1).not.toBe(hash2);
    });
  });

  describe('verifyPassword', () => {
    it('should verify a correct password', async () => {
      const password = 'testPassword123';
      const hash = await hashPassword(password);
      const result = await verifyPassword(password, hash);

      expect(result).toBe(true);
    });

    it('should reject an incorrect password', async () => {
      const password = 'testPassword123';
      const hash = await hashPassword(password);
      const result = await verifyPassword('wrongPassword', hash);

      expect(result).toBe(false);
    });

    it('should reject a hash that is truncated or has a different length', async () => {
      const hash = await hashPassword('pw');
      expect(await verifyPassword('pw', hash.slice(0, hash.length - 8))).toBe(false);
      expect(await verifyPassword('pw', '')).toBe(false);
    });

    it('should reject a hash with a single flipped bit', async () => {
      const hash = await hashPassword('pw');
      const bytes = Uint8Array.from(atob(hash), (c) => c.charCodeAt(0));
      bytes[bytes.length - 1]! ^= 1;
      expect(await verifyPassword('pw', btoa(String.fromCharCode(...bytes)))).toBe(false);
    });

    it('should use a different salt for the same password', async () => {
      expect(await hashPassword('same')).not.toBe(await hashPassword('same'));
    });

    it('should verify a hash built in the documented format (salt + PBKDF2-SHA256)', async () => {
      const salt = new Uint8Array(32).fill(7);
      const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('known'), { name: 'PBKDF2' }, false, ['deriveBits']);
      const bits = new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt, iterations: PASSWORD_PBKDF2_ITERATIONS, hash: 'SHA-256' }, key, 256));
      const stored = btoa(String.fromCharCode(...salt, ...bits));
      expect(await verifyPassword('known', stored)).toBe(true);
      expect(await verifyPassword('Known', stored)).toBe(false);
    });

    it('should handle invalid hash gracefully', async () => {
      const result = await verifyPassword('password', 'invalid-hash');

      expect(result).toBe(false);
    });
  });

  describe('getStoredPasswordHash and setPasswordHash', () => {
    it('should get password hash through callback', async () => {
      const mockCb = vi.fn().mockResolvedValue('mock-hash');
      const result = await getStoredPasswordHash(mockCb);

      expect(result).toBe('mock-hash');
      expect(mockCb).toHaveBeenCalled();
    });

    it('should set password hash through callback', async () => {
      const mockCb = vi.fn();
      await setPasswordHash(mockCb, 'test-hash');

      expect(mockCb).toHaveBeenCalledWith('test-hash');
    });
  });

  describe('isPasswordConfigured', () => {
    it('is false when no hash is stored', async () => {
      expect(await isPasswordConfigured(vi.fn().mockResolvedValue(null))).toBe(false);
    });

    it('is true when a hash is stored', async () => {
      expect(await isPasswordConfigured(vi.fn().mockResolvedValue('hash'))).toBe(true);
    });
  });
});
