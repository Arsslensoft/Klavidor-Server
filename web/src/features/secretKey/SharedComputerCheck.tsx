// "This is a shared computer", beside every place a Secret Key is made or typed. Ticked, this browser
// keeps the account's keys for the open page only; what it stored of them goes at once.
import { useEffect, useRef, useState } from 'react';
import { useT } from '@/i18n';
import { type SecretKeyStore, secretKeys } from './store';

export function SharedComputerCheck({ email, store = secretKeys }: { email: string; store?: SecretKeyStore }) {
  const t = useT();
  const [shared, setShared] = useState(false);
  const touched = useRef(false);

  useEffect(() => {
    let live = true;
    if (!email) return undefined;
    void store.find(email).then(
      (held) => {
        if (live && !touched.current) setShared(held.shared);
      },
      // What can't be read is said where the key is used.
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [email, store]);

  if (!email) return null;
  return (
    <label className="check">
      <input
        type="checkbox"
        checked={shared}
        onChange={(event) => {
          touched.current = true;
          setShared(event.target.checked);
          void store.setShared(email, event.target.checked);
        }}
      />{' '}
      {t('secretKey.sharedComputer')}
    </label>
  );
}
