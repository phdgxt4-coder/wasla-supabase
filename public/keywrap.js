// Key wrapping for the private key, shared by the browser and the tests.
// The private key is wrapped with AES-GCM under a key from PBKDF2(password, salt).
// Changing the password re-wraps the same key bytes with the new password.
(function (root) {
  const PBKDF2_ITER = 310000;
  const enc = new TextEncoder();
  const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); };
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

  async function wrapKey(password, salt) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  // Unwraps with the old password (fails if it is wrong) and wraps the same bytes with the new one.
  async function rewrap(oldPassword, newPassword, wrapped) {
    const oldKey = await wrapKey(oldPassword, unb64(wrapped.salt));
    const pkcs8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv) }, oldKey, unb64(wrapped.ct)));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const newKey = await wrapKey(newPassword, salt);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, newKey, pkcs8));
    pkcs8.fill(0);
    return { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  }

  // Opens a wrapped blob with a password and returns the raw key bytes (used by tests and by the change check).
  async function unwrapBytes(password, wrapped) {
    const key = await wrapKey(password, unb64(wrapped.salt));
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv) }, key, unb64(wrapped.ct)));
  }

  root.WaslaWrap = { wrapKey, rewrap, unwrapBytes, b64, unb64 };
})(typeof window !== 'undefined' ? window : globalThis);
