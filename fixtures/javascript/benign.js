const crypto = { createHash: () => 'not cryptographic' };
const value = crypto.createHash('sha256');
console.log(value);
