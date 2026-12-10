import { PASSWORD_PBKDF2_ITERATIONS } from "../constants";

/**
 * Hash a password for storage using Web Crypto API
 */
export async function hashPassword(password: string): Promise<string> {
  // Convert password to bytes
  const encoder = new TextEncoder();
  const data = encoder.encode(password);

  // Generate salt (32 bytes)
  const salt = new Uint8Array(32);
  crypto.getRandomValues(salt);

  // Use PBKDF2 with SHA-256 for password hashing directly
  const key = await crypto.subtle.importKey(
    'raw',
    data,
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: PASSWORD_PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    key,
    256 // 256 bits for AES-256
  );

  // Combine salt and derived bits for storage
  const combined = new Uint8Array(salt.length + derivedBits.byteLength);
  combined.set(salt, 0);
  combined.set(new Uint8Array(derivedBits), salt.length);

  // Convert to base64 string for storage
  return btoa(String.fromCharCode(...combined));
}

/**
 * Verify a password against a stored hash using Web Crypto API
 */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  try {
    // Decode the stored hash
    const decoded = new Uint8Array(atob(hash).split('').map(c => c.charCodeAt(0)));

    // Extract salt (first 32 bytes) and hash (remaining bytes)
    const salt = decoded.slice(0, 32);
    const expectedHash = decoded.slice(32);

    // Hash the provided password with the same salt
    const encoder = new TextEncoder();
    const data = encoder.encode(password);

    // Use PBKDF2 with SHA-256 for password verification directly
    const key = await crypto.subtle.importKey(
      'raw',
      data,
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: PASSWORD_PBKDF2_ITERATIONS,
        hash: 'SHA-256'
      },
      key,
      256 // 256 bits for AES-256
    );

    // Compare hashes
    const actualHash = new Uint8Array(derivedBits);
    if (actualHash.length !== expectedHash.length) {
      return false;
    }

    // Constant-time comparison
    let diff = 0;
    for (let i = 0; i < actualHash.length; i++) {
      diff |= actualHash[i]! ^ expectedHash[i]!;
    }

    return diff === 0;
  } catch (error) {
    // If there's any error in verification, return false
    return false;
  }
}

/**
 * Get the stored password hash from storage
 */
export async function getStoredPasswordHash(passwordHashCb: () => Promise<string | null>): Promise<string | null> {
  return passwordHashCb();
}

/**
 * Set the password hash in storage (for initial setup or password change)
 */
export async function setPasswordHash(setPasswordHashCb: (hash: string) => Promise<unknown>, hash: string): Promise<void> {
  await setPasswordHashCb(hash);
}

/**
 * Check if a password has been set up
 */
export async function isPasswordConfigured(passwordHashCb: () => Promise<string | null>): Promise<boolean> {
  const hash = await getStoredPasswordHash(passwordHashCb);
  return hash !== null;
}
