const crypto = require('crypto');
const forge = require('node-forge');
const nacl = require('tweetnacl');
import { sha256 } from '@noble/hashes/sha256';

crypto.createSign('RSA-SHA256');
crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
crypto.createCipheriv('aes-256-gcm', key, iv);
crypto.createHash('sha256');
crypto.createECDH('prime256v1');
crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
forge.pki.rsa.generateKeyPair({ bits: 2048 });
nacl.sign.keyPair();
const digest = sha256(new Uint8Array());
