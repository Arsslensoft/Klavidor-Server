// "Change to": the types an item can become, the ones recognised in what it holds first. Picking one
// opens that type's new-item form, filled in (ChangeType.tsx); nothing is written here, and the
// address carries only the item's id and the type.
import { useNavigate } from '@tanstack/react-router';
import { useEffect, useState } from 'react';
import { Button as AriaButton } from 'react-aria-components';
import { useT } from '@/i18n';
import '@/styles/item.css';
import { AppDialog } from '@/ui/AppDialog';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import { type ConvertTarget, type TargetKind, convertTargets } from './convert';
import { kindIcon, kindLabel } from './kinds';
import { type VaultItem, spaceOf } from './vault';

/** The kind whose name and icon stand for a type: "Key" is one choice, and what it holds decides which key. */
const SHOWN_AS: Record<TargetKind, string> = {
  login: 'login',
  note: 'note',
  code: 'otp',
  backupCodes: 'backup-codes',
  card: 'card',
  identity: 'identity',
  key: 'key',
  contact: 'contact',
};

export function ChangeTypeDialog({ item, onClose }: { item: VaultItem; onClose: () => void }) {
  const t = useT();
  const navigate = useNavigate();
  const [targets, setTargets] = useState<ConvertTarget[]>();
  useEffect(() => {
    let live = true;
    void convertTargets(item).then((found) => {
      if (live) setTargets(found);
    });
    return () => {
      live = false;
    };
  }, [item]);
  // A contact stays in the account's own vault.
  const offered = targets?.filter((target) => target.kind !== 'contact' || spaceOf(item.owner) === null);

  return (
    <AppDialog
      isOpen
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t('convert.title')}
      icon="transfer"
      footer={<Button onPress={onClose}>{t('action.cancel')}</Button>}
    >
      {offered === undefined ? (
        <p className="muted" role="status">
          {t('main.loading')}
        </p>
      ) : offered.length === 0 ? (
        <p className="muted">{t('convert.unavailable')}</p>
      ) : (
        <ul className="opts type-list">
          {offered.map((target, index) => (
            <li key={target.kind}>
              <AriaButton
                className="opt type-opt"
                autoFocus={index === 0}
                onPress={() => {
                  onClose();
                  void navigate({ to: '/vault/new', search: { changeOf: item.id, to: target.kind } });
                }}
              >
                <Icon name={kindIcon(SHOWN_AS[target.kind])} />
                <span className="t">{t(kindLabel(SHOWN_AS[target.kind]))}</span>
                {target.suggested ? <span className="tag ok">{t('convert.suggested')}</span> : null}
              </AriaButton>
            </li>
          ))}
        </ul>
      )}
    </AppDialog>
  );
}
