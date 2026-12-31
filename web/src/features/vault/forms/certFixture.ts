// A minimal DER X.509 certificate whose notAfter is chosen, for the tests of the certificate's end date.
import { fromB64, toB64 } from './keyMaterial';

const tlv = (tag: number, value: number[]): number[] => [tag, value.length, ...value];
const text = (tag: number, value: string): number[] => tlv(tag, Array.from(value, (c) => c.charCodeAt(0)));

const ED25519 = tlv(0x30, [0x06, 0x03, 0x2b, 0x65, 0x70]);

/** A PEM certificate of the public key whose DER is `spki` (base64, a short one). Its signature is not valid. */
export function certificateOf(spki: string, notAfter = '300101000000Z'): string {
  const empty = tlv(0x30, []);
  const validity = tlv(0x30, [...text(0x17, '200101000000Z'), ...text(notAfter.length === 13 ? 0x17 : 0x18, notAfter)]);
  const key = Array.from(fromB64(spki));
  const tbs = tlv(0x30, [...tlv(0xa0, [0x02, 0x01, 0x02]), 0x02, 0x01, 0x01, ...ED25519, ...empty, ...validity, ...empty, ...key]);
  const der = Uint8Array.from(tlv(0x30, [...tbs, ...ED25519, 0x03, 0x01, 0x00]));
  return `-----BEGIN CERTIFICATE-----\n${toB64(der)}\n-----END CERTIFICATE-----\n`;
}

/**
 * A PEM certificate that ends at `notAfter`: a UTCTime when it is 13 characters (`YYMMDDHHMMSSZ`), else a
 * GeneralizedTime (`YYYYMMDDHHMMSSZ`). Its key is an Ed25519 one and its signature is not valid.
 */
export function certificateEndingAt(notAfter: string): string {
  return certificateOf(toB64(Uint8Array.from(tlv(0x30, [...ED25519, 0x03, 0x21, 0x00, ...new Array(32).fill(1)]))), notAfter);
}
