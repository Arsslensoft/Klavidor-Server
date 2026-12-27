// The Secret Key as people carry it: `KL2-…` text, and the line the emergency sheet's QR code holds,
// `klavidor-setup:1?server=…&email=…&key=KL2-…`. No React and no keys in here: the key worker
// checks the check digits (`secretKeyV2Check`).

const PREFIX = 'KL2';
const BODY = 55;
const SETUP = 'klavidor-setup:1?';

/** Characters that people confuse, as the key's alphabet reads them. */
function plain(text: string): string {
  return text.replace(/[\s-]/g, '').toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
}

/** `KL2-XXXXX-…` however it was spaced and cased; the text as typed when it is not the right shape. */
export function formatSecretKey(text: string): string {
  const cleaned = text.replace(/[\s-]/g, '').toUpperCase();
  const body = plain(cleaned.slice(PREFIX.length));
  if (!cleaned.startsWith(PREFIX) || body.length !== BODY) return text.trim();
  return [PREFIX, ...(body.match(/.{5}/g) ?? [])].join('-');
}

/** The key's last group, which the person types to show they have the sheet. */
export function lastGroup(key: string): string {
  return plain(formatSecretKey(key)).slice(-5);
}

export function matchesLastGroup(key: string, typed: string): boolean {
  return plain(typed) === lastGroup(key);
}

/** The text of the sheet's QR code. */
export function sheetText(server: string, email: string, key: string): string {
  return `${SETUP}server=${encodeURIComponent(server)}&email=${encodeURIComponent(email)}&key=${formatSecretKey(key)}`;
}

export interface SecretKeyInput {
  key: string;
  /** What a pasted or scanned sheet says the key is for. */
  server?: string;
  email?: string;
}

/**
 * What a person put in the Secret Key box: the key itself, or the sheet's QR text (pasted or
 * scanned), alone or among other words.
 */
export function readSecretKeyInput(text: string): SecretKeyInput {
  const at = text.toLowerCase().indexOf(SETUP);
  if (at < 0) return { key: formatSecretKey(text) };
  const query = text.slice(at + SETUP.length).split(/\s/)[0] ?? '';
  const params = new URLSearchParams(query);
  const server = params.get('server');
  const email = params.get('email');
  return {
    key: formatSecretKey(params.get('key') ?? ''),
    ...(server ? { server } : {}),
    ...(email ? { email } : {}),
  };
}
