// A browser that saw newer keys than this tab holds, with a server that has the older ones too: what
// reads, writes or seals for the account is refused until the person chooses (local/gate.ts).
import { setKeyWatch } from '@/local/gate';

export function rolledBack(): void {
  setKeyWatch({
    held: async () => 1,
    served: async () => ({ version: 1 }),
    marked: async () => ({ version: 2 }),
    mark: async () => undefined,
    behind: () => undefined,
  });
}
