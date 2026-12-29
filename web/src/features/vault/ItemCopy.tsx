// The copy button at the end of a list row: a login's password, an MFA code's or a safe code's code
// right now. All are secrets, so the clipboard is cleared 30 seconds later (lib/clipboard.ts).
import { useEffect, useRef, useState } from 'react';
import { useT } from '@/i18n';
import { copyText } from '@/lib/clipboard';
import { IconButton } from '@/ui/Button';
import { CopyButton } from '@/ui/CopyButton';
import { Icon } from '@/ui/Icon';
import { codeAt, otpParamsOf } from './details/otp';
import { counterAt, digitsAt, isValidSecret, safeCodeOf } from './safeCode';
import { type VaultItem, heldName, loginOf } from './vault';

/** Copies the code an item shows at the moment of the press, not one made earlier. */
function CopyCode({ item, make }: { item: VaultItem; make: () => Promise<string | undefined> }) {
  const t = useT();
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  // An item with no name of its own is not called by its kind here: "Copy the Safe code".
  const name = heldName(item);
  const label = !name
    ? t('lists.copyCodePlain')
    : t(/code$/i.test(name.trim()) ? 'lists.copyCodeNamed' : 'lists.copyCode', { name });
  return (
    <>
      <IconButton
        aria-label={label}
        onPress={() => {
          void make()
            .then((code) => (code === undefined ? false : copyText(code, { secret: true })))
            .catch(() => false)
            .then((ok) => {
              setState(ok ? 'copied' : 'failed');
              clearTimeout(timer.current);
              timer.current = setTimeout(() => setState('idle'), 2000);
            });
        }}
      >
        <Icon name={state === 'copied' ? 'check' : 'copy'} />
      </IconButton>
      <span className="sr" role="status">
        {state === 'copied' ? t('copy.done') : state === 'failed' ? t('copy.failed') : ''}
      </span>
    </>
  );
}

/** The row's copy button, or nothing for an item with no one value to copy, or one its space hides (`hidden`). */
export function RowCopy({ item, hidden = false }: { item: VaultItem; hidden?: boolean }) {
  const t = useT();
  if (item.kind === 'login') {
    const { password } = loginOf(item);
    const name = heldName(item);
    return password && !hidden ? (
      <CopyButton value={password} secret label={name ? t('main.copyPassword', { name }) : t('main.copyPasswordPlain')} />
    ) : null;
  }
  // A counter code has no code of the moment to copy: the counter moves when it is used.
  const params = item.kind === 'otp' ? otpParamsOf(item.data) : undefined;
  if (params && params.type !== 'hotp') return <CopyCode item={item} make={() => codeAt(params, Date.now())} />;
  if (item.kind === 'safe-code') {
    const code = safeCodeOf(item.data);
    if (!isValidSecret(code.secret)) return null;
    return <CopyCode item={item} make={() => digitsAt(code, counterAt(code.period, Math.floor(Date.now() / 1000)))} />;
  }
  return null;
}
