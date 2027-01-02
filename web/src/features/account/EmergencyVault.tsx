// The grantor's vault as their emergency contact reads it: a list and one item's page, with no way
// to change anything. It lives in this component's state alone, so closing it, locking or signing
// out (which leave the page) forgets it.
import { useCallback, useEffect, useState } from 'react';
import type { EmergencyApi } from '@/api/emergency';
import { type MessageId, useT } from '@/i18n';
import '@/i18n/account';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { CustomFieldRows } from '@/features/vault/details/CustomFieldRows';
import { AttachmentsCard } from '@/features/vault/details/FileDetails';
import { KindDetails } from '@/features/vault/details/KindDetails';
import { downloadFile } from '@/features/vault/details/fileDownload';
import type { AttachedFile } from '@/features/vault/details/files';
import { Card, Row, SecretRow } from '@/features/vault/details/rows';
import { readCustomFields } from '@/features/vault/customFields';
import { kindLabel } from '@/features/vault/kinds';
import { itemNote, tagsOf } from '@/features/vault/members';
import { type VaultItem, isTrashed, itemName, loginOf, noteOf } from '@/features/vault/vault';
import { readWebsites } from '@/features/vault/websites';
import {
  type EmergencyVaultCrypto,
  type GrantorVault,
  type ReleasedGrant,
  type Signature,
  readGrantorVault,
} from './emergencyVault';
import { CompareGrantor } from './GrantorFingerprint';
import { type GrantorKey, comparedFingerprint, grantorKey, rememberFingerprint } from './grantorKey';

export interface EmergencyVaultProps {
  grant: ReleasedGrant;
  api: Pick<EmergencyApi, 'items' | 'file'>;
  crypto: EmergencyVaultCrypto;
  /** The signed-in account, under which a compared fingerprint is kept. */
  accountId?: string | null;
  onClose: () => void;
}

/** The mark of an item whose signature doesn't vouch for it, and what is said on its page. */
const MARKS: Record<Exclude<Signature, 'signed'>, { tag: MessageId; body: MessageId }> = {
  unsigned: { tag: 'emergency.view.notSigned', body: 'emergency.view.notSignedItem' },
  older: { tag: 'emergency.view.oldSignature', body: 'emergency.view.oldSignatureItem' },
  invalid: { tag: 'emergency.view.badSignature', body: 'emergency.view.badSignatureItem' },
};

function markOf(vault: GrantorVault, id: string) {
  const signature = vault.signatures.get(id);
  return signature === undefined || signature === 'signed' ? null : MARKS[signature];
}

function SignatureTag({ mark }: { mark: ReturnType<typeof markOf> }) {
  const t = useT();
  return mark ? <span className="tag warn">{t(mark.tag)}</span> : null;
}

function EmergencyItem({ item, download }: { item: VaultItem; download: (file: AttachedFile) => Promise<void> }) {
  const t = useT();
  const login = item.kind === 'login' ? loginOf(item) : undefined;
  const custom = readCustomFields(item.data);
  const customRows = custom.length > 0 ? <CustomFieldRows fields={custom} /> : null;
  const notes = item.kind === 'note' ? noteOf(item) : itemNote(item.kind, item.data);
  const websites = login ? readWebsites(item.data).map((rule) => rule.uri).filter((uri) => uri !== '') : [];
  const tags = tagsOf(item.data);
  return (
    <>
      {isTrashed(item) ? (
        <Notice tone="warn">
          <p>{t('emergency.view.trashedItem')}</p>
        </Notice>
      ) : null}
      {login ? (
        <Card id="h-em-signin" title={t('item.signIn')} custom={false}>
          {login.username ? (
            <Row label={t('item.username')} copy={login.username} copyLabel={t('item.copyUsername')}>
              <div className="wrap">{login.username}</div>
            </Row>
          ) : null}
          {login.password ? <SecretRow label={t('item.password')} value={login.password} /> : null}
          {websites.length > 0 ? (
            <Row label={t('item.website')}>
              {websites.map((url) => (
                <div key={url} className="wrap">
                  {url}
                </div>
              ))}
            </Row>
          ) : null}
          {customRows}
        </Card>
      ) : item.kind === 'note' ? (
        <Card id="h-em-text" title={t('item.text')} custom={false}>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
          {customRows}
        </Card>
      ) : (
        <KindDetails item={item} extra={customRows} download={download} />
      )}
      {item.kind === 'note' ? <AttachmentsCard data={item.data} download={download} /> : null}
      {item.kind !== 'note' && notes ? (
        <Card id="h-em-notes" title={t('item.notes')} custom={false}>
          <div className="row">
            <p className="grow pre-wrap">{notes}</p>
          </div>
        </Card>
      ) : null}
      {tags.length > 0 ? (
        <Card id="h-em-tags" title={t('item.tags')} custom={false}>
          <div className="row">
            <p className="grow wrap">{tags.join(', ')}</p>
          </div>
        </Card>
      ) : null}
    </>
  );
}

export function EmergencyVault({ grant, api, crypto, accountId = null, onClose }: EmergencyVaultProps) {
  const t = useT();
  const { grantId, grantorId, sealedKey, grantorKeys } = grant;
  const name = grant.grantor ?? grantorId;
  const [vault, setVault] = useState<GrantorVault | 'loading' | 'failed'>('loading');
  const [openId, setOpenId] = useState<string | null>(null);
  const [signer, setSigner] = useState<GrantorKey | null>(null);
  const [compared, setCompared] = useState(() => comparedFingerprint(accountId, grantorId));
  const onMatched = useCallback(
    (fingerprint: string) => {
      rememberFingerprint(accountId, grantorId, fingerprint);
      setCompared(fingerprint);
    },
    [accountId, grantorId],
  );

  useEffect(() => {
    let closed = false;
    setVault('loading');
    grantorKey(grantorKeys, grantorId, crypto)
      .then((key) => {
        if (!closed) setSigner(key);
        return readGrantorVault(
          { api, crypto },
          { grantId, grantorId, sealedKey, grantorKeys },
          () => closed,
          key,
        );
      })
      .then(
        (read) => {
          if (!closed && read) setVault(read);
        },
        () => {
          if (!closed) setVault('failed');
        },
      );
    return () => {
      closed = true;
    };
  }, [api, crypto, grantId, grantorId, sealedKey, grantorKeys]);

  const download = useCallback(
    (file: AttachedFile) => downloadFile({ download: (_item, fileId) => api.file(grantId, fileId) }, '', file),
    [api, grantId],
  );

  const open = typeof vault === 'object' ? vault.items.find((item) => item.id === openId) : undefined;

  const openMark = open && typeof vault === 'object' ? markOf(vault, open.id) : null;
  // Whether the key the signatures are checked with is the one this account compared.
  const known = signer !== null && compared === signer.fingerprint;
  const changed = signer !== null && compared !== null && compared !== signer.fingerprint;

  return (
    <div className="em-vault">
      <div className="actions">
        {open ? <Button onPress={() => setOpenId(null)}>{t('emergency.view.back')}</Button> : null}
        <Button onPress={onClose}>{t('emergency.view.close')}</Button>
      </div>
      {/* What the server hands over is only as good as their signatures and the key that checks
          them, so that is said on every page of it. */}
      <Notice tone={changed ? 'error' : 'warn'}>
        <p>
          {changed
            ? t('emergency.view.otherKey', { name })
            : known
              ? t('emergency.view.checked', { name })
              : t('emergency.view.unsigned')}
        </p>
      </Notice>
      {signer && !known && !open ? (
        <CompareGrantor name={name} fingerprint={signer.fingerprint} onMatched={onMatched} />
      ) : null}
      {vault === 'loading' ? (
        <p className="empty" role="status">
          {t('emergency.view.loading')}
        </p>
      ) : vault === 'failed' ? (
        <Notice tone="error" live>
          <p>{t('emergency.view.failed')}</p>
        </Notice>
      ) : open ? (
        <>
          <h3 className="lbl">{itemName(open)}</h3>
          {openMark ? (
            <Notice tone={openMark === MARKS.invalid ? 'error' : 'warn'}>
              <p>{t(openMark.body)}</p>
            </Notice>
          ) : null}
          <EmergencyItem key={open.id} item={open} download={download} />
        </>
      ) : (
        <>
          {vault.unreadable > 0 ? (
            <Notice tone="warn">
              <p>{t('emergency.view.unreadable', { n: vault.unreadable })}</p>
            </Notice>
          ) : null}
          {vault.items.length === 0 ? (
            <p className="empty">{t('emergency.view.empty')}</p>
          ) : (
            // What they threw away comes last, and says so.
            [...vault.items]
              .sort((a, b) => Number(isTrashed(a)) - Number(isTrashed(b)) || itemName(a).localeCompare(itemName(b)))
              .map((item) => (
                <div className="row" key={item.id}>
                  <div className="grow">
                    <div className="wrap">{itemName(item)}</div>
                    <div className="hint">{t(kindLabel(item.kind))}</div>
                  </div>
                  {isTrashed(item) ? <span className="tag warn">{t('emergency.view.inTrash')}</span> : null}
                  <SignatureTag mark={markOf(vault, item.id)} />
                  <Button
                    size="small"
                    aria-label={t('emergency.view.openNamed', { name: itemName(item) })}
                    onPress={() => setOpenId(item.id)}
                  >
                    {t('emergency.view.open')}
                  </Button>
                </div>
              ))
          )}
        </>
      )}
    </div>
  );
}
