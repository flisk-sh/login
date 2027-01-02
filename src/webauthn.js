// Checks what a browser says about a passkey (WebAuthn, https://www.w3.org/TR/webauthn-3/, part 7). Only what login needs: no
// attestation, so a device says nothing about its maker, and the person must always show the device who they are (finger, face or PIN).
// No package: this is a few fixed offsets and one signature, next to the most sensitive rows we have.
const UP = 1, UV = 4, AT = 64; // flags: a person was there, the device knows who, a new key is in the data
const bytes = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
export const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// The kinds of key we take, by their number in the standard (COSE), in the order we like them.
const ALGS = {
  '-7': { key: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' }, raw: derToRaw },
  '-8': { key: { name: 'Ed25519' }, sign: { name: 'Ed25519' } },
  '-257': { key: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, sign: { name: 'RSASSA-PKCS1-v1_5' } },
};
export const ALG_IDS = [-7, -8, -257];

// A device signs P-256 in DER; WebCrypto wants r and s, 32 bytes each.
function derToRaw(der) {
  const out = new Uint8Array(64);
  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new Error('not DER');
  let at = 2;
  for (const end of [32, 64]) {
    if (der[at] !== 2) throw new Error('not DER');
    const n = der.subarray(at + 2, at + 2 + der[at + 1]);
    const int = n[0] === 0 ? n.subarray(1) : n;
    if (!n.length || n.length !== der[at + 1] || int.length > 32) throw new Error('not DER');
    out.set(int, end - int.length);
    at += 2 + n.length;
  }
  if (at !== der.length) throw new Error('not DER');
  return out;
}

// What both answers have in common. The challenge is checked here against the one that the caller took out of the database.
async function common({ clientData, authData }, { type, challenge, origin }) {
  const client = JSON.parse(new TextDecoder().decode(clientData));
  if (client.type !== type || client.challenge !== challenge || client.origin !== origin || client.crossOrigin === true) throw new Error('not for this page');
  if (authData.length < 37 || !same(authData.subarray(0, 32), await sha256(new TextEncoder().encode(new URL(origin).hostname)))) throw new Error('not for this host');
  if ((authData[32] & (UP | UV)) !== (UP | UV)) throw new Error('the device did not check who it was');
}
const importKey = (publicKey, alg) => crypto.subtle.importKey('spki', bytes(publicKey), ALGS[alg].key, false, ['verify']);

/** The challenge in an answer, to find it in the database. It proves nothing yet. */
export function challengeIn(answer) {
  try { return String(JSON.parse(new TextDecoder().decode(bytes(answer.clientDataJSON))).challenge); } catch { return ''; }
}

/** A new passkey: { id, publicKey, alg }, or null. `answer` is what src/passkey-page.js sends. */
export async function readNewPasskey(answer, { challenge, origin }) {
  try {
    const [clientData, authData] = [bytes(answer.clientDataJSON), bytes(answer.authenticatorData)];
    await common({ clientData, authData }, { type: 'webauthn.create', challenge, origin });
    const size = authData.length > 55 ? authData[53] * 256 + authData[54] : 0;
    const id = b64u(authData.subarray(55, 55 + size));
    if (!(authData[32] & AT) || size < 16 || size > 1023 || authData.length <= 55 + size || id !== answer.id) return null;
    if (!Object.hasOwn(ALGS, answer.alg)) return null;
    const key = await importKey(answer.publicKey, answer.alg); // throws when it is no such key
    if (key.algorithm.modulusLength && key.algorithm.modulusLength < 2048) return null;
    return { id, publicKey: answer.publicKey, alg: Number(answer.alg) };
  } catch { return null; }
}

/** Did the device with this key sign this challenge? key: { publicKey, alg, userId } from the database. */
export async function isSignedBy(key, answer, { challenge, origin }) {
  try {
    const [clientData, authData, signature] = [bytes(answer.clientDataJSON), bytes(answer.authenticatorData), bytes(answer.signature)];
    await common({ clientData, authData }, { type: 'webauthn.get', challenge, origin });
    if (answer.userHandle && new TextDecoder().decode(bytes(answer.userHandle)) !== key.userId) return false;
    const signed = new Uint8Array([...authData, ...(await sha256(clientData))]);
    const { sign, raw } = ALGS[key.alg];
    return await crypto.subtle.verify(sign, await importKey(key.publicKey, key.alg), raw ? raw(signature) : signature, signed);
  } catch { return false; }
}
