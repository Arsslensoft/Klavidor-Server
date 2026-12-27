// Said after a password change: a new password does not take back a copy somebody already made of
// the vault or the server, replacing the vault key does (docs/crypto.md, "Rotating the root key").
import { useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';

/** Where the prompt's button leads: the Security page, with the replacement's form open. */
export const REPLACE_KEY_HASH = 'replace-vault-key';

export function ReplaceKeyPrompt({ onReplace }: { onReplace: () => void }) {
  const t = useT();
  return (
    <Notice tone="warn">
      <p>{t('security.rotate.afterPassword')}</p>
      <div>
        <Button size="small" onPress={onReplace}>
          {t('security.rotate.afterPassword.button')}
        </Button>
      </div>
    </Notice>
  );
}
