// Which accounts have had their vault locked in this browser and not opened since. Single sign-on
// that comes back for one of them opens nothing unless the provider asked the person to sign in
// again (features/auth/SsoReturn.tsx): a session left at the provider is no unlock. The marks are
// kept beyond the tab, as this browser's trusted copy of the key is, and are not secret.
const PREFIX = 'klavidor.locked.';

/** What stands in where the browser blocks storage: it lasts as long as the page. */
const held = new Set<string>();

export function markLocked(userId: string | null): void {
  if (!userId) return;
  held.add(userId);
  try {
    localStorage.setItem(`${PREFIX}${userId}`, '1');
  } catch {
    // Blocked or full: this page still remembers.
  }
}

/** The vault was opened: a later single sign-on may open it as before. */
export function clearLockMark(userId: string | null): void {
  if (!userId) return;
  held.delete(userId);
  try {
    localStorage.removeItem(`${PREFIX}${userId}`);
  } catch {
    // Nothing was kept there.
  }
}

export function lockedHere(userId: string | null): boolean {
  if (!userId) return false;
  try {
    return localStorage.getItem(`${PREFIX}${userId}`) !== null;
  } catch {
    return held.has(userId);
  }
}
