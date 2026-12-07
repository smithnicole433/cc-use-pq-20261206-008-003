import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { ensure } from '../contract.js';

const itemDomain = Buffer.from('gallery-relay/v2/sealed-item');

function itemKey(contentKey, header) {
  return Buffer.from(createHash('sha256').update(
    Buffer.concat([itemDomain, contentKey, Buffer.from(header)])
  ).digest()).subarray(0, 32);
}

export function itemHeader(manifest, digest) {
  return manifest + '/' + digest;
}

export function sealBytes(contentKey, header, plaintext) {
  ensure(Buffer.isBuffer(contentKey) && contentKey.length === 32, 500, 'INVALID_CONTENT_KEY');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', itemKey(contentKey, header), iv);
  cipher.setAAD(Buffer.from(header));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

export function openBytes(contentKey, header, sealed) {
  ensure(Buffer.isBuffer(sealed) && sealed.length >= 29, 409, 'SEALED_ITEM_CORRUPT');
  try {
    const decipher = createDecipheriv('aes-256-gcm', itemKey(contentKey, header), sealed.subarray(0, 12));
    decipher.setAAD(Buffer.from(header));
    decipher.setAuthTag(sealed.subarray(12, 28));
    return Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]);
  } catch {
    ensure(false, 409, 'SEALED_ITEM_UNREADABLE');
  }
}

export function newContentKey() {
  return randomBytes(32);
}
