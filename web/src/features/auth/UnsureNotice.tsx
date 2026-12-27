import { useState } from 'react';
import { useT } from '@/i18n';
import { unsureNotes } from '@/lib/unsureNotes';
import { Notice } from '@/ui/Notice';

/** What this browser could not learn about a change to an account's keys, said before signing in. */
export function UnsureNotice({ email }: { email?: string }) {
  const t = useT();
  const [notes] = useState(() => unsureNotes.all());
  const only = email?.trim().toLowerCase();
  return notes
    .filter((note) => !only || note.email === only)
    .map((note) => (
      <Notice key={note.email} tone="warn">
        <p>{t(`signIn.unsure.${note.what}`, { email: note.email })}</p>
      </Notice>
    ));
}
