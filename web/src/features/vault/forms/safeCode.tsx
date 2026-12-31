// The safe code form (kind `safe-code`, kemlock-core `SafeCode`): a name, a note and the compatibility
// mode. A new code gets a random secret, which the form never shows; editing never changes it (the
// page's "Rotate secret" does).
import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { useT } from '@/i18n';
import { CheckField, Field } from '@/ui/fields';
import { itemNote, noteMembers, pinMembers } from '../members';
import { COMPAT_PERIOD, DEFAULT_PERIOD, WORDLIST, isCompatibilityMode, newSecret, safeCodeOf } from '../safeCode';
import type { ItemData, VaultItem } from '../vault';
import { ExtrasSections } from './ExtrasSections';
import { extrasDefaults, extrasFields, extrasShape } from './extras';
import { keepingResolver } from './limits';
import { Actions, type FormProps, entryBase, isPinned, orUndefined, str } from './parts';

export const safeCodeSchema = z.object({
  name: z.string().trim().min(1, 'error.required').max(200, 'error.tooLong'),
  note: z.string().max(10000, 'error.tooLong'),
  compat: z.boolean(),
  /** The secret of a new code, made as the form opens. */
  secret: z.string(),
  pinned: z.boolean(),
  ...extrasShape,
});
export type SafeCodeValues = z.infer<typeof safeCodeSchema>;

export function safeCodeDefaults(item?: VaultItem): SafeCodeValues {
  return {
    name: str(item?.data, 'name'),
    note: itemNote('safe-code', item?.data),
    compat: isCompatibilityMode(safeCodeOf(item?.data).period),
    secret: newSecret(),
    pinned: isPinned(item),
    ...extrasDefaults(item),
  };
}

/**
 * The keys `SafeCode.toJson` writes. The secret, the word list and the period are written for a new
 * code; after that the period only when the compatibility mode is switched, so one an app chose stays.
 */
export function safeCodeFields(values: SafeCodeValues, existing?: VaultItem): ItemData {
  const period = values.compat ? COMPAT_PERIOD : DEFAULT_PERIOD;
  const secretAndMode =
    existing === undefined
      ? { secret: values.secret, period, wordlist: WORDLIST }
      : values.compat === isCompatibilityMode(safeCodeOf(existing.data).period)
        ? {}
        : { period };
  return {
    ...entryBase(existing),
    name: values.name.trim(),
    ...secretAndMode,
    ...noteMembers('safe-code', orUndefined(values.note)),
    ...pinMembers('safe-code', values.pinned),
    ...extrasFields(values, existing),
  };
}

export function SafeCodeForm({ initial, editing, onSubmit, onCancel, pending, error, submitLabel }: FormProps<SafeCodeValues>) {
  const t = useT();
  const { control, handleSubmit } = useForm<SafeCodeValues>({
    resolver: keepingResolver(zodResolver(safeCodeSchema), initial),
    defaultValues: initial,
  });
  return (
    <form className="stack form-wide" noValidate onSubmit={handleSubmit(onSubmit)}>
      <section className="card pad" aria-labelledby="h-safe-code">
        <h2 id="h-safe-code">{t('newItem.safeCode.details')}</h2>
        {editing ? null : <p className="muted">{t('newItem.safeCode.intro')}</p>}
        <Field control={control} name="name" label={t('newItem.name')} autoFocus placeholder={t('ph.safeCodeName')} />
        <Field control={control} name="note" label={t('newItem.safeCode.note')} multiline placeholder={t('ph.safeCodeNote')} />
        <CheckField control={control} name="compat" hint={t('newItem.safeCode.compatHint')}>
          {t('newItem.safeCode.compat')}
        </CheckField>
      </section>
      <ExtrasSections control={control} kind="safe-code" />
      <section className="card pad" aria-labelledby="h-safe-code-more">
        <h2 id="h-safe-code-more" className="sr">
          {t('newItem.more')}
        </h2>
        <CheckField control={control} name="pinned">
          {t('newItem.favorite')}
        </CheckField>
      </section>
      <Actions control={control} pending={pending} onCancel={onCancel} submitLabel={submitLabel} error={error} />
    </form>
  );
}
