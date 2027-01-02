// What was typed into the vault's search. It says what is in the vault, so it stays out of the
// address: not left in the browser's history, not sent to a server with a reload. A history entry
// holds only a number for it, so Back still finds the search; the words are here until a lock or a
// sign-out drops them.
import { useLocation } from '@tanstack/react-router';
import { onForget } from './forget';

const held = new Map<number, string>();
/** Never reused, so an entry from before a sign-out finds nothing typed after it. */
let last = 0;
onForget(() => held.clear());

/** The history state that goes with a search for `q`: nothing for an empty box. */
export function queryState(q: string): { vaultQuery?: number } {
  if (q === '') return {};
  last += 1;
  held.set(last, q);
  return { vaultQuery: last };
}

/** The search of the history entry being shown, and the state that keeps it in another entry. */
export function useVaultQuery(): { q: string; state: { vaultQuery?: number } } {
  const id = useLocation({ select: ({ state }) => state.vaultQuery });
  const q = id === undefined ? undefined : held.get(id);
  return q === undefined || id === undefined ? { q: '', state: {} } : { q, state: { vaultQuery: id } };
}
