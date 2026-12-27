import { type CSSProperties, useEffect, useId, useState } from 'react';
import { TextInput } from '@/features/account/controls';
import { useT } from '@/i18n';
import { pickAtRandom } from '@/lib/pickAtRandom';
import { Notice } from '@/ui/Notice';

/** How many of a fingerprint's groups are typed rather than shown. */
export const ASKED_GROUPS = 4;

/**
 * A fingerprint to compare. Some of its groups are hidden here and typed as the other screen, or
 * the other person, gives them, so "they are the same" can't be said without looking. They are
 * picked at random once the keys have arrived (this is mounted then), so keys made up beforehand
 * can't have been made to agree in the groups asked. Give it a `key` of the fingerprint, so a
 * different one is asked afresh.
 */
export function CompareGroups({
  fingerprint,
  onMatch,
  heading,
  label,
  hint,
  prompt,
  wrong,
}: {
  fingerprint: string;
  /** Told the fingerprint once every hidden group is typed right, and '' while that is not so. */
  onMatch: (matched: string) => void;
  /** Shown above the fingerprint and naming it; without it `label` names it. */
  heading?: string | undefined;
  label?: string | undefined;
  hint?: string | undefined;
  /** What to do with the boxes. */
  prompt: string;
  /** Said once every box is filled and one is not right. */
  wrong: string;
}) {
  const t = useT();
  const id = useId();
  const groups = fingerprint.trim().split(/\s+/);
  const [asked] = useState(() => pickAtRandom(ASKED_GROUPS, groups.length));
  const [typed, setTyped] = useState<Record<number, string>>({});
  const answers = asked.map((group) => ({ want: groups[group] ?? '', got: (typed[group] ?? '').replace(/\s+/g, '') }));
  // A fingerprint with no digits matches nothing.
  const right = answers.length > 0 && answers.every(({ want, got }) => want !== '' && got === want);
  const filled = answers.every(({ want, got }) => got.length >= want.length);
  useEffect(() => {
    onMatch(right ? fingerprint : '');
  }, [right, fingerprint, onMatch]);
  const large: CSSProperties = { fontSize: '1.25rem', letterSpacing: '0.02em' };
  return (
    <>
      <div className="stack">
        {heading ? (
          <p className="lbl" id={id}>
            {heading}
          </p>
        ) : null}
        {/* A group, not the paragraph, takes the name: the digits stay readable. */}
        <div role="group" aria-labelledby={heading ? id : undefined} aria-label={heading ? undefined : label}>
          <p className={heading ? 'mono phrase' : 'fp'} style={heading ? large : undefined}>
            {groups.map((group, i) => (asked.includes(i) ? '\u2022'.repeat(group.length) : group)).join(' ')}
          </p>
        </div>
        {hint ? <p className="hint">{hint}</p> : null}
        <p>{prompt}</p>
      </div>
      {asked.map((group) => (
        <TextInput
          key={group}
          label={t('fingerprint.group', { n: group + 1 })}
          value={typed[group] ?? ''}
          onChange={(value) => setTyped((held) => ({ ...held, [group]: value }))}
          mono
          placeholder={t('ph.group')}
        />
      ))}
      {filled && !right ? (
        <Notice tone="warn" live>
          {wrong}
        </Notice>
      ) : null}
    </>
  );
}
