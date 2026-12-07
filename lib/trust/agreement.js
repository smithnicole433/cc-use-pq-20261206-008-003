import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman,
  generateKeyPairSync, randomBytes
} from 'node:crypto';
import { ensure } from '../contract.js';
import { decode, newPublicKey } from './signatures.js';

const p25519 = (1n << 255n) - 19n;
const montgomeryPrefix = Buffer.from('302a300506032b656e032100', 'hex');
const x25519PrivatePrefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
const wrapLabel = Buffer.from('gallery-relay/v2/key-wrap');

function littleEndian(bytes) {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[index]);
  }
  return value;
}

function fromLittleEndian(value, length) {
  const bytes = Buffer.alloc(length);
  for (let index = 0; index < length; index += 1) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

function power(base, exponent) {
  let result = 1n;
  let factor = base % p25519;
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) result = (result * factor) % p25519;
    factor = (factor * factor) % p25519;
    remaining >>= 1n;
  }
  return result;
}

// An Ed25519 public key encodes the twisted-Edwards y coordinate. X25519 uses
// the Montgomery u coordinate, related by u = (1 + y) / (1 - y).
export function edwardsToMontgomery(der) {
  ensure(Buffer.isBuffer(der) && der.length === 44, 422, 'INVALID_PUBLIC_KEY');
  const raw = Buffer.from(der.subarray(der.length - 32));
  raw[31] &= 0x7f;
  const y = littleEndian(raw);
  ensure(y !== 1n && (y * y) % p25519 !== 1n, 422, 'INVALID_PUBLIC_KEY');
  const denominator = ((1n - y) % p25519 + p25519) % p25519;
  ensure(denominator !== 0n, 422, 'INVALID_PUBLIC_KEY');
  const u = ((1n + y) * power(denominator, p25519 - 2n)) % p25519;
  return Buffer.concat([montgomeryPrefix, fromLittleEndian(u, 32)]);
}

// Ed25519 expands a 32-byte seed with SHA-512; X25519 uses the first half of
// that expansion as its clamped scalar. Both sides therefore share a secret.
export function privateScalar(der) {
  ensure(Buffer.isBuffer(der) && der.length === 48, 422, 'INVALID_PRIVATE_KEY');
  const expanded = createHash('sha512').update(der.subarray(der.length - 32)).digest();
  const scalar = Buffer.from(expanded.subarray(0, 32));
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  return Buffer.concat([x25519PrivatePrefix, scalar]);
}

export function montgomeryAgreement(privateDer, peerDer) {
  const privateKey = createPrivateKey({ key: privateScalar(privateDer), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey({ key: peerDer, format: 'der', type: 'spki' });
  ensure(publicKey.asymmetricKeyType === 'x25519', 422, 'INVALID_PUBLIC_KEY');
  const secret = diffieHellman({ privateKey, publicKey });
  ensure(secret.length === 32, 500, 'AGREEMENT_FAILED');
  return secret;
}

function wrappingKey(shared) {
  return Buffer.from(createHash('sha256').update(Buffer.concat([wrapLabel, shared])).digest())
    .subarray(0, 32);
}

export function wrapForTerminal(contentKey, terminalPublicDer) {
  ensure(Buffer.isBuffer(contentKey) && contentKey.length === 32, 500, 'INVALID_CONTENT_KEY');
  const ephemeral = generateKeyPairSync('x25519');
  const shared = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: createPublicKey({
      key: edwardsToMontgomery(terminalPublicDer), format: 'der', type: 'spki'
    })
  });
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', wrappingKey(shared), iv);
  cipher.setAAD(wrapLabel);
  const body = Buffer.concat([cipher.update(contentKey), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    ephemeralKey: ephemeral.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
    wrappedKey: Buffer.concat([iv, tag, body]).toString('base64url')
  };
}

export function unwrapForTerminal(wrapped, terminalPrivateDer, ephemeralPublicDer) {
  const blob = decode(wrapped, 'wrappedKey', 128);
  ensure(blob.length === 60, 502, 'SEALED_KEY_MALFORMED');
  const shared = montgomeryAgreement(terminalPrivateDer, ephemeralPublicDer);
  try {
    const decipher = createDecipheriv('aes-256-gcm', wrappingKey(shared), blob.subarray(0, 12));
    decipher.setAAD(wrapLabel);
    decipher.setAuthTag(blob.subarray(12, 28));
    const key = Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]);
    ensure(key.length === 32, 502, 'SEALED_KEY_MALFORMED');
    return key;
  } catch {
    ensure(false, 502, 'SEALED_KEY_UNREADABLE');
  }
}

export function edPublicDer(encoded) {
  return newPublicKey(encoded).export({ format: 'der', type: 'spki' });
}

export function decodePublic(encoded) {
  return decode(encoded, 'publicKey', 64);
}
