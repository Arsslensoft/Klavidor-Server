// With the vault open, the account's copy of the Secret Key is read (by any road the vault was
// opened): a browser that holds none keeps it, and the server is given one where it has none. Said
// above every vault screen only when what the account holds is not what this browser holds. Here too,
// once, the offer to replace the vault key after a passkey's old copy of it opened the vault. The
// link's hash has the replacement make a new Secret Key as well.
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useEffect, useState, useSyncExternalStore } from 'react';
import { session } from '@/app/services';
import { useSessionState } from '@/app/session';
import { type OldCopy, passkeyNotes } from '@/features/auth/passkeyNotes';
import { useT } from '@/i18n';
import '@/i18n/account';
import { oldCopyNotes } from '@/lib/wrapMarks';
import { Button, buttonClass } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import '@/styles/tools.css';

const OLD_COPY_NOTES = {
  renewed: 'passkey.note.renewed',
  kept: 'passkey.note.oldCopyKept',
  uncompared: 'passkey.note.uncompared',
} as const satisfies Record<OldCopy, string>;

export function SecretKeyBanner() {
  const t = useT();
  const { status, userId } = useSessionState(session);
  const copy = useQuery({
    queryKey: ['secret-key-copy', userId],
    // Loaded on demand: the sign-in screen's scripts do without it.
    queryFn: async () => (await import('./browser')).syncInBrowser(),
    enabled: status === 'unlocked' && userId !== undefined,
    // Once for each time the vault screens are opened.
    refetchOnMount: 'always',
    refetchOnWindowFocus: false,
    retry: false,
  });
  // Said until it is dismissed: the next read of the copy already answers that it is the one kept.
  const [replaced, setReplaced] = useState(false);
  useEffect(() => {
    if (copy.data === 'replaced') setReplaced(true);
  }, [copy.data]);
  useSyncExternalStore(passkeyNotes.subscribe, passkeyNotes.changes);
  const said = passkeyNotes.oldCopy();
  // "Not now" is for this time: what is written down says it again the next time the vault is opened.
  const [later, setLater] = useState(false);
  const noted = !!userId && oldCopyNotes.has(userId);
  const oldCopy = later ? undefined : (said ?? (noted ? 'noted' : undefined));
  const answered = () => {
    passkeyNotes.setOldCopy(undefined);
    setLater(true);
  };
  // A passkey's sign-in may have refused an old copy of the vault key and opened another way.
  const [refused, setRefused] = useState(() => passkeyNotes.notOpened() === 'oldCopyRefused');
  const wrong = copy.data === 'differs' || copy.data === 'unreadable';
  if (!wrong && !oldCopy && !refused && !replaced) return null;
  return (
    <>
      {wrong ? (
        <div className="failover-banner" role="status">
          <Icon name="alert" />
          <p>{t(copy.data === 'differs' ? 'secretKey.differs' : 'secretKey.unreadable.banner')}</p>
          <Link to="/security" className={buttonClass({ size: 'small' })}>
            {t('secretKey.open')}
          </Link>
        </div>
      ) : null}
      {replaced ? (
        <div className="failover-banner" role="status">
          <Icon name="alert" />
          <p>{t('secretKey.replaced')}</p>
          <Button size="small" onPress={() => setReplaced(false)}>
            {t('passkey.note.dismiss')}
          </Button>
        </div>
      ) : null}
      {refused ? (
        <div className="failover-banner" role="alert">
          <Icon name="alert" />
          <p>{t('passkey.note.oldCopyRefused')}</p>
          <Button
            size="small"
            onPress={() => {
              passkeyNotes.setNotOpened(undefined);
              setRefused(false);
            }}
          >
            {t('passkey.note.dismiss')}
          </Button>
        </div>
      ) : null}
      {oldCopy ? (
        <div className="failover-banner" role="status">
          <Icon name="alert" />
          <p>{t(oldCopy === 'noted' ? 'passkey.note.oldCopyNoted' : OLD_COPY_NOTES[oldCopy])}</p>
          <Link to="/security" hash="replace-vault-key" className={buttonClass({ size: 'small' })} onClick={answered}>
            {t('passkey.note.replace')}
          </Link>
          <Button size="small" onPress={answered}>
            {t('passkey.note.notNow')}
          </Button>
        </div>
      ) : null}
    </>
  );
}
