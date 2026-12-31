// kemlock-core's phone as a journey drives it: test/live/web_vault_test.dart of the checkout
// KEMLOCK_CORE_DIR names (`dart pub get` run in it), one step at a time, the phone kept in a folder
// between steps.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readState } from './state';

export const CORE = process.env['KEMLOCK_CORE_DIR'];
const RESULT = 'KEMLOCK_RESULT ';

/** Whose phone it is, and what it signs in with. */
export interface PhoneAccount {
  email: string;
  password: string;
  secretKey?: string | undefined;
  /** The authenticator app's secret, for an account that asks for a code, and the last step used. */
  totpSecret?: string | undefined;
  totpStep?: number | undefined;
}

const run = promisify(execFile);

/** Runs one step of the phone whose device is in `folder`, and answers what it says. */
export async function phoneStep<T>(folder: string, step: string, account: PhoneAccount, input: object = {}): Promise<T> {
  const env = {
    ...process.env,
    KEMLOCK_URL: readState().baseURL,
    KEMLOCK_EMAIL: account.email,
    KEMLOCK_PASSWORD: account.password,
    KEMLOCK_SECRET_KEY: account.secretKey ?? '',
    KEMLOCK_TOTP_SECRET: account.totpSecret ?? '',
    KEMLOCK_TOTP_AFTER: String(account.totpStep ?? 0),
    KEMLOCK_STATE: folder,
    KEMLOCK_STEP: step,
    KEMLOCK_INPUT: JSON.stringify(input),
  };
  const args = ['test', 'test/live/web_vault_test.dart', '--reporter', 'expanded', '--no-color'];
  let out: string;
  try {
    ({ stdout: out } = await run('dart', args, { cwd: CORE, env, maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60_000 }));
  } catch (error) {
    const failed = error as { message: string; stdout?: string; stderr?: string };
    throw new Error(`the phone's ${step} step failed: ${failed.message}\n${failed.stdout ?? ''}\n${failed.stderr ?? ''}`);
  }
  const line = out.split('\n').find((candidate) => candidate.includes(RESULT));
  if (!line) throw new Error(`the phone's ${step} step printed no result:\n${out}`);
  return JSON.parse(line.slice(line.indexOf(RESULT) + RESULT.length)) as T;
}
