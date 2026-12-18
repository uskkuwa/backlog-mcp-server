import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from 'node:crypto';

const IV_BYTES = 12;
const TAG_BYTES = 16;

export type SecretBox = {
  seal(plaintext: string): string;
  open(sealed: string): string | undefined;
};

export function createSecretBox(secret: string | Buffer): SecretBox {
  const key = Buffer.from(
    hkdfSync('sha256', secret, 'backlog-mcp-server', 'oauth-store-v1', 32)
  );

  return {
    seal(plaintext) {
      const iv = randomBytes(IV_BYTES);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      const body = Buffer.concat([
        cipher.update(plaintext, 'utf8'),
        cipher.final(),
      ]);
      return Buffer.concat([iv, cipher.getAuthTag(), body]).toString(
        'base64url'
      );
    },

    // A row sealed under another secret (rotated client secret) reads as absent, not as an error.
    open(sealed) {
      try {
        const raw = Buffer.from(sealed, 'base64url');
        const decipher = createDecipheriv(
          'aes-256-gcm',
          key,
          raw.subarray(0, IV_BYTES)
        );
        decipher.setAuthTag(raw.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));
        return Buffer.concat([
          decipher.update(raw.subarray(IV_BYTES + TAG_BYTES)),
          decipher.final(),
        ]).toString('utf8');
      } catch {
        return undefined;
      }
    },
  };
}

// Bearer and refresh tokens are 256-bit random values, so an unsalted hash cannot be reversed.
export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('base64url');
}
