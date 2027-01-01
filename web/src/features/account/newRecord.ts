// The password record that replaces an account's: registered again with the protocol the account is
// on (docs/opaque2-pq-spec.md, 4.9). Nothing here moves an account to `opaque2`; only the move after
// a sign-in does.
import type { CryptoPort, OpaqueState } from '@/crypto-port';
import type { RecordProtocol } from '@/features/auth/signIn';
import { decodeB64, encodeB64 } from '@/lib/b64url';
import { SignInAgainError } from '@/lib/errors';

export type RecordCrypto = Pick<CryptoPort, 'opaqueRegisterStart' | 'opaqueRegisterFinish' | 'release'> &
  Partial<Pick<CryptoPort, 'opaque2RegisterStart' | 'opaque2RegisterFinish'>>;

/** Fails before anything is made where the account's record can't be replaced without a new sign-in. */
export function assertCanRecord(record: RecordProtocol): void {
  if (record.protocol === 2 && !record.server) throw new SignInAgainError();
}

/**
 * Registers `secret` again, through `start` (the route's first message), for the account at `email`.
 * The export key's handle is the caller's to use or release; the state is dropped if `start` fails.
 */
export async function registerRecord(
  crypto: RecordCrypto,
  record: RecordProtocol,
  email: string,
  secret: Uint8Array,
  start: (request: string) => Promise<{ response: string; ticket: string }>,
): Promise<{ ticket: string; upload: string; exportKey: Uint8Array }> {
  assertCanRecord(record);
  const { opaque2RegisterStart, opaque2RegisterFinish } = crypto;
  let first: { request: Uint8Array; state: OpaqueState };
  if (record.protocol === 2) {
    if (!opaque2RegisterStart || !opaque2RegisterFinish || !record.server) {
      throw new Error('opaque2 registration is unavailable');
    }
    first = await opaque2RegisterStart(secret, email, record.server);
  } else {
    first = await crypto.opaqueRegisterStart(secret);
  }
  const started = await start(encodeB64(first.request)).catch(async (error: unknown) => {
    await crypto.release(first.state).catch(() => undefined);
    throw error;
  });
  const finish = record.protocol === 2 ? opaque2RegisterFinish! : crypto.opaqueRegisterFinish;
  const second = await finish(first.state, secret, decodeB64(started.response));
  return { ticket: started.ticket, upload: encodeB64(second.upload), exportKey: second.exportKey };
}
