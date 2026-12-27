// The changes another server made under keys that had since been replaced: nothing opens them, so
// the person is told, and can write them again on a device that still has the text.
import type { NotKeptDto } from '@/api/types';
import { useT } from '@/i18n';
import { Notice } from '@/ui/Notice';
import { itemName, vaultStore } from './vault';

export function NotKeptView({ lost, nameOf }: { lost: NotKeptDto[]; nameOf: (id: string) => string | undefined }) {
  const t = useT();
  if (lost.length === 0) return null;
  return (
    <Notice tone="warn">
      {lost.map((entry) => {
        const names = entry.items.flatMap((id) => nameOf(id) ?? []);
        return (
          <p key={entry.serverId}>
            {t('repair.notKept', { count: entry.count, server: entry.address || t('repair.notKept.server') })}
            {names.length > 0 ? ` ${names.join(', ')}` : ''}
          </p>
        );
      })}
      <p className="hint">{t('repair.notKept.hint')}</p>
    </Notice>
  );
}

export function NotKeptNotice() {
  return (
    <NotKeptView
      lost={vaultStore.notKept}
      nameOf={(id) => {
        const item = vaultStore.items.get(id);
        return item ? itemName(item) : undefined;
      }}
    />
  );
}
