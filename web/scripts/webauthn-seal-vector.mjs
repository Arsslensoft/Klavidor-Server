// Writes the known answer of the passkey page's second seal (docs/crypto.md, "Server-side
// secrets", the connector page): `web/src/lib/webauthnSeal2.vector.json`, which the page's tests
// reproduce byte for byte and kemlock-core's tests open (`test/fixtures/passkeys/webauthn-seal-2.json`,
// the same file). Node's own crypto makes it, apart from the page's WebCrypto and the apps' Dart.
// Every input comes from a fixed label, so it writes the same bytes each time:
//
//   node scripts/webauthn-seal-vector.mjs      (from web/)
//
// A vector other code holds itself to is never changed: a new format is a new file.
import { createCipheriv, createECDH, createHash, hkdfSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const label = (name) => createHash('sha256').update(`webauthn-seal-2 vector: ${name}`).digest();
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

function keyPair(name) {
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(label(name));
  return { ecdh, d: label(name), point: ecdh.getPublicKey() };
}

const app = keyPair('app key');
const page = keyPair('page key');
const secret = label('secret');
const nonce = label('nonce').subarray(0, 12);
const state = 'c3RhdGUtZm9yLXRoaXMtcmVxdWVzdA';

// What the page sends for a passkey with a PRF output, as its own JSON.stringify writes it.
const id = b64url(Uint8Array.from({ length: 16 }, (_, i) => i));
const body = JSON.stringify({
  state,
  credential: {
    id,
    rawId: id,
    type: 'public-key',
    response: { attestationObject: 'YXR0', clientDataJSON: 'Y2xp', transports: ['usb'] },
    clientExtensionResults: {},
  },
  prf: b64url(new Uint8Array(32).fill(9)),
});

const shared = page.ecdh.computeSecret(app.point);
const key = Buffer.from(
  hkdfSync(
    'sha256',
    Buffer.concat([shared, secret]),
    Buffer.concat([page.point, app.point]),
    'kemlock-webauthn-result-v2',
    32,
  ),
);
const cipher = createCipheriv('aes-256-gcm', key, nonce);
cipher.setAAD(Buffer.from(state));
const result = Buffer.concat([nonce, cipher.update(body, 'utf8'), cipher.final(), cipher.getAuthTag()]);

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const vector = {
  format: 'webauthn-seal',
  version: 2,
  description:
    "The passkey page's answer under the second seal: ECDH P-256 of the page's one-time key and the app's (rk), followed by the app's one-time secret (rs), through HKDF-SHA-256 with salt epk || rk and info kemlock-webauthn-result-v2; AES-256-GCM with the state's UTF-8 bytes as additional data; result is nonce || ciphertext || tag. Binary values are lower-case hex; state and body are UTF-8 text.",
  cases: [
    {
      app_private: hex(app.d),
      app_public: hex(app.point),
      secret: hex(secret),
      page_private: hex(page.d),
      epk: hex(page.point),
      shared: hex(shared),
      key: hex(key),
      state,
      nonce: hex(nonce),
      body,
      result: hex(result),
    },
  ],
};

const out = fileURLToPath(new URL('../src/lib/webauthnSeal2.vector.json', import.meta.url));
writeFileSync(out, `${JSON.stringify(vector, null, 2)}\n`);
console.log(out);
