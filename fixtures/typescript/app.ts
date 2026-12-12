import { createSign, generateKeyPairSync, createCipheriv, createHash } from 'node:crypto';

createSign('RSA-SHA256');
generateKeyPairSync('rsa', { modulusLength: 2048 } as any);
createCipheriv('aes-256-gcm', key, iv);
createHash('sha256');
const key2 = await crypto.subtle.generateKey(
  { name: 'RSA-OAEP', modulusLength: 4096 },
  true,
  ['encrypt', 'decrypt'],
);
