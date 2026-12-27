// The signed-only flag as this browser remembers it (docs/crypto.md, "The signed-only flag"): a
// `true` once read from the server is kept and not lowered by what the server says later. It goes
// only when the person turns it off here.

const keyOf = (owner: string) => `kemlock.signedOnly.${owner}`;

function kept(owner: string): boolean {
  try {
    return window.localStorage.getItem(keyOf(owner)) !== null;
  } catch {
    return false;
  }
}

export function rememberSignedOnly(owner: string): void {
  try {
    window.localStorage.setItem(keyOf(owner), '1');
  } catch {
    // Not remembered: the server's word stands.
  }
}

export function forgetSignedOnly(owner: string): void {
  try {
    window.localStorage.removeItem(keyOf(owner));
  } catch {
    // Nothing was kept.
  }
}

/** Whether `owner` takes signed writes only: as remembered here, else as `ask` says now. */
export async function signedOnlyOf(owner: string, ask: (owner: string) => Promise<boolean>): Promise<boolean> {
  if (kept(owner)) return true;
  const required = await ask(owner);
  if (required) rememberSignedOnly(owner);
  return required;
}
