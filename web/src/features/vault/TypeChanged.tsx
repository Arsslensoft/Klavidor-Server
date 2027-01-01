// "Type changed", with Undo, on the page of the item a change of type just made. It shows only while
// that item is as it was saved: once it is changed, undoing would lose the change.
import { useNavigate } from '@tanstack/react-router';
import { useState, useSyncExternalStore } from 'react';
import { useT } from '@/i18n';
import '@/i18n/tools';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { Notice } from '@/ui/Notice';
import { type Conversion, offerUndo, pendingUndo, subscribeUndo } from './convertSave';
import { useCanWrite, useVaultActions } from './hooks';
import type { VaultItem } from './vault';

function Offer({ conversion }: { conversion: Conversion }) {
  const t = useT();
  const navigate = useNavigate();
  const canWrite = useCanWrite();
  const { unconvert } = useVaultActions();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  async function undo() {
    setBusy(true);
    setFailed(false);
    try {
      // Awaited rather than given a callback: the new item's page is gone once the item is.
      const old = await unconvert.mutateAsync({ conversion, writable: canWrite });
      offerUndo(undefined);
      void navigate({ to: '/vault/$itemId', params: { itemId: old.id }, replace: true });
    } catch {
      setFailed(true);
      setBusy(false);
    }
  }

  return (
    <>
      <div className="notice" role="status">
        <Icon name="check" />
        <p className="grow">{t('convert.done')}</p>
        <Button size="small" isDisabled={busy} onPress={() => void undo()}>
          {t('dup.undo')}
        </Button>
      </div>
      {failed ? (
        <Notice tone="error" live>
          <p>{t('convert.undoFailed')}</p>
        </Notice>
      ) : null}
    </>
  );
}

export function TypeChanged({ item }: { item: VaultItem }) {
  const conversion = useSyncExternalStore(subscribeUndo, pendingUndo);
  if (!conversion || conversion.createdId !== item.id || conversion.createdRevision !== item.revision) return null;
  return <Offer conversion={conversion} />;
}
