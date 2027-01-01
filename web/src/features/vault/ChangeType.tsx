// "Change type" (`/vault/new?changeOf=<item id>&to=<type>`): the chosen type's new-item form, filled
// from the item (convert.ts), with a notice on top. Leaving changes nothing. Save adds the new item,
// moves the links to it and the old item to the Trash (convertSave.ts). What was read out of the
// item is held by this page alone: never in the address or in storage.
import { Link, useCanGoBack, useNavigate, useRouter } from '@tanstack/react-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import { isApiError } from '@/api/errors';
import { useStillHere } from '@/app/stillHere';
import { type MessageId, useT } from '@/i18n';
import { describeError } from '@/lib/errors';
import { Button, buttonClass } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import '@/styles/itemForms.css';
import { CONVERT_TYPES, type Converted, type LabelKey, allowedTypes, convertEntry, withForm } from './convert';
import { mayChangeType, useTypeHeld } from './convertRule';
import { ConvertSaveError, offerUndo } from './convertSave';
import { useExportRule } from './exportRule';
import { KindForm } from './forms';
import { FormEnvContext } from './forms/env';
import type { Described } from './forms/parts';
import { itemFiles, useCanWrite, useHidesSecrets, useVault, useVaultActions, useVaultItem } from './hooks';
import { isEditable } from './kinds';
import { linkedItems } from './links';
import { type FormResult, saveWithExtras } from './saveFlow';
import { hasSecrets } from './secrets';
import { TWIN_MESSAGES, twinOf } from './twins';
import { useItemFormEnv } from './useItemFormEnv';
import { type ItemData, type VaultItem, itemName, vaultStore } from './vault';

interface Draft {
  /** The item as the form was filled from it. */
  source: VaultItem;
  converted: Converted;
}

/** Whether the item the form was filled from has another revision now. */
function changedMeanwhile(source: VaultItem): boolean {
  const now = vaultStore.items.get(source.id);
  return now !== undefined && now.revision !== source.revision;
}

export function ChangeType({ sourceId, to }: { sourceId: string; to: string | undefined }) {
  const t = useT();
  const navigate = useNavigate();
  const router = useRouter();
  const canGoBack = useCanGoBack();
  const { item, isLoading } = useVaultItem(sourceId);
  const { all } = useVault();
  const canWrite = useCanWrite();
  const hidesSecrets = useHidesSecrets();
  const exportRule = useExportRule(item ? [item] : []);
  const typeRule = useTypeHeld(item);
  const { convert, save, readBack } = useVaultActions();
  const env = useItemFormEnv(sourceId);
  const stillHere = useStillHere();
  /** The id the new item is made under, the same for every try. */
  const [newId] = useState(() => globalThis.crypto.randomUUID());
  /** What each item held before a try set out to write it (convertSave.ts). */
  const [earlier] = useState(() => new Map<string, ItemData>());
  const [draft, setDraft] = useState<Draft>();
  const [unreadable, setUnreadable] = useState(false);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const [error, setError] = useState<Described>();
  /** The new item was saved and something after it was not: it is said, with a way to it. */
  const [stopped, setStopped] = useState<{ message: MessageId; id: string }>();
  const [saved, setSaved] = useState(false);

  const target = CONVERT_TYPES.find((kind) => kind === to);
  // The same rule as the menu entry: the address can be typed.
  const allowed =
    item !== undefined &&
    target !== undefined &&
    allowedTypes(item).includes(target) &&
    canWrite(item) &&
    !(hidesSecrets(item) && hasSecrets(item)) &&
    !exportRule.stays(item) &&
    !typeRule.held;

  useEffect(() => {
    if (draft || !allowed || !item || !target || exportRule.checking) return undefined;
    let live = true;
    const label = (key: LabelKey) => t(`convert.field.${key}`);
    convertEntry(item, target, { id: newId, now: Date.now(), label }).then(
      (converted) => {
        if (live) setDraft({ source: item, converted });
      },
      () => {
        if (live) setUnreadable(true);
      },
    );
    return () => {
      live = false;
    };
  }, [draft, allowed, item, target, exportRule.checking, newId, t]);

  const prefill = useMemo<VaultItem | undefined>(
    () =>
      draft && {
        id: newId,
        owner: draft.source.owner,
        kind: draft.converted.kind,
        revision: 1,
        keyVersion: draft.source.keyVersion,
        collectionId: draft.source.collectionId,
        data: draft.converted.data,
        sizes: draft.source.sizes,
      },
    [draft, newId],
  );

  const cancel = () => {
    if (canGoBack) router.history.back();
    else void navigate({ to: '/vault/$itemId', params: { itemId: sourceId }, replace: true });
  };

  if (stopped) {
    return (
      <Notice tone="warn" live>
        <p>{t(stopped.message)}</p>
        <Link to="/vault/$itemId" params={{ itemId: stopped.id }} className={buttonClass({ size: 'small' })}>
          {t('convert.openNew')}
        </Link>
      </Notice>
    );
  }
  if (!draft || !prefill) {
    if (isLoading || exportRule.checking || typeRule.checking || (allowed && !unreadable)) {
      return (
        <p className="empty" role="status">
          {t('main.loading')}
        </p>
      );
    }
    return (
      <div className="empty">
        <h1 className="page-title">{t('item.missing.title')}</h1>
        <p>{t('convert.unavailable')}</p>
        <Link to="/vault" className={buttonClass({ variant: 'primary' })}>
          {t('nav.all')}
        </Link>
      </div>
    );
  }

  const { source, converted } = draft;
  const kind = converted.kind;
  if (!isEditable(kind)) return null;
  const has = (notice: Converted['notices'][number]) => converted.notices.includes(notice);
  // Changed or deleted elsewhere since the form was filled: what it holds may be out of date. Not so
  // once the new item is there: the change was this form's own, from a try whose answer was lost.
  const landed = all.some((other) => other.id === newId);
  const stale = !pending && !saved && !landed && (item === undefined || item.revision !== source.revision);

  async function submit(result: FormResult) {
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setError(undefined);
    try {
      // Read again: a grant or a policy may have changed since the form was opened.
      if (!(await mayChangeType(source))) {
        setError({ id: 'convert.unavailable' });
        return;
      }
      const fields = withForm(converted, result.fields);
      const twin = await twinOf(
        { kind, fields, owner: source.owner, selfId: newId },
        env.items.filter((other) => other.id !== source.id),
      );
      const message = TWIN_MESSAGES[kind];
      if (twin && message) {
        setError({ id: message, values: { name: itemName(twin) } });
        return;
      }
      const { created, undo } = await convert.mutateAsync({
        writable: canWrite,
        request: { source, id: newId, kind, fields, links: result.links, filesStay: has('filesStay'), earlier },
      });
      let revision = created.revision;
      if (result.uploads.length > 0) {
        // Files chosen in the new form go up once the item is there to take them.
        try {
          const sent = await saveWithExtras(
            {
              save: (input) => save.mutateAsync(input),
              lookup: (id) => vaultStore.items.get(id),
              files: itemFiles,
              refresh: readBack,
            },
            {
              existing: created,
              kind,
              owner: created.owner,
              collectionId: created.collectionId,
              result: { ...result, fields: {}, links: [] },
              linksBefore: [],
              filesBefore: [],
            },
          );
          revision = sent.item.revision;
        } catch {
          setStopped({ message: 'convert.fileFailed', id: created.id });
          return;
        }
      }
      setSaved(true);
      offerUndo({ ...undo, createdRevision: revision });
      if (stillHere()) void navigate({ to: '/vault/$itemId', params: { itemId: created.id }, replace: true });
    } catch (caught) {
      if (caught instanceof ConvertSaveError && caught.reason === 'both-exist' && caught.created) {
        setStopped({ message: 'convert.bothExist', id: caught.created.id });
      } else if (caught instanceof ConvertSaveError || changedMeanwhile(source)) {
        // Someone changed it: the form is filled from it again, so that a second press saves nothing old.
        earlier.clear();
        setError({ id: 'convert.refilled' });
        setDraft(undefined);
      } else if (isApiError(caught, 'stale-revision')) {
        // Another item of the change was written meanwhile: what was typed stays, for a second press.
        setError({ id: 'error.stale' });
      } else {
        setError(describeError(caught));
      }
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return (
    <>
      <nav className="crumbs" aria-label={t('item.breadcrumb')}>
        <Link to="/vault">{t('nav.all')}</Link>
        <span aria-hidden="true">/</span>
        <Link to="/vault/$itemId" params={{ itemId: sourceId }}>
          {itemName(source)}
        </Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">{t('convert.menu')}</span>
      </nav>
      <div>
        <h1 className="page-title">{t(`itemForm.title.${kind}` as MessageId)}</h1>
        <p className="lede">{t('newItem.lede')}</p>
      </div>

      <Notice>
        <p>{t(has('filesStay') ? 'convert.notice.check' : 'convert.notice')}</p>
        {has('filesStay') ? <p>{t('convert.notice.files')}</p> : null}
        {has('historyStays') ? <p>{t('convert.notice.history')}</p> : null}
        {has('codesUnsure') ? <p>{t('convert.notice.codesUnsure')}</p> : null}
      </Notice>

      {stale ? (
        <Notice tone="warn" live>
          <p>{t('convert.changed')}</p>
          {item ? (
            <div className="actions">
              <Button
                size="small"
                onPress={() => {
                  setError(undefined);
                  setDraft(undefined);
                }}
              >
                {t('newItem.conflict.reload')}
              </Button>
            </div>
          ) : null}
        </Notice>
      ) : null}

      <FormEnvContext.Provider value={env}>
        <KindForm
          kind={kind}
          prefill={prefill}
          paste={converted.paste}
          incoming={linkedItems(source, all).map((other) => other.id.toLowerCase())}
          submitLabel={t('action.save')}
          pending={pending}
          error={error}
          onCancel={cancel}
          onSubmit={(result) => void submit(result)}
        />
      </FormEnvContext.Provider>
    </>
  );
}
