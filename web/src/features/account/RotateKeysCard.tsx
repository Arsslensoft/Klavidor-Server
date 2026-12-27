import { useCallback, useEffect, useRef, useState } from 'react';
import { EmergencySheet } from '@/features/secretKey/EmergencySheet';
import { useUnsavedMark } from '@/features/vault/forms/unsaved';
import { useT } from '@/i18n';
import '@/i18n/account';
import { displayPiece } from '@/lib/kitPiece';
import { Button } from '@/ui/Button';
import { CompareGroups } from '@/ui/CompareGroups';
import { CopyButton } from '@/ui/CopyButton';
import { Notice } from '@/ui/Notice';
import { QrCode } from '@/ui/QrCode';
import { focusStep, reveal } from '@/ui/reveal';
import { TextInput } from './controls';
import { type KeyProof, ProofInput, type StepProof, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain } from './proofMail';
import type { Described } from './errors';
import { type RotationProgress, namesNothingNew } from './rotationModel';
import { itemName, vaultStore } from '@/features/vault/vault';
import { type SpaceMove, type SpacesOutcome, isUnsettled, unsettled } from './rotationSpaces';

/** What the page knows of the account before it rotates: what the rotation removes. */
export interface RotateContact {
  id: string;
  email: string;
  /** The contact's bundle as the server serves it now, base64url; null when it can't be verified. */
  bundle: string | null;
  /**
   * Its fingerprint, worked out here, for the person to compare with the contact's own screen; null
   * when the bundle can't be verified, so the contact can't be kept.
   */
  fingerprint: string | null;
}

export interface RotateImpact {
  /** Emergency contacts the person may keep by comparing their fingerprint. */
  contacts: RotateContact[];
  passkeys: number;
  emergency: number;
  /** People who named this account as their emergency contact: they confirm it again. */
  asContact: number;
  recovery: number;
  hasKit: boolean;
  hasPassword: boolean;
  /** Shared spaces whose keys move to the new vault key. */
  spaces?: number;
  /** Items with two versions waiting to be chosen between. */
  conflicts?: number;
  /** Which versions those are, where the server says. */
  conflictsSeen?: string;
  /** Addresses of the other servers that hold copies. */
  replicas?: string[];
  /** Changes made on another server that could not be kept, by server. */
  notKept?: Array<{ serverId: string; address?: string | null; count: number }>;
  /** The server takes a new Secret Key with the replacement. */
  offersNewKey?: boolean;
  /** False where the server takes no new copy of the vault key for a passkey. */
  takesPrfWrap?: boolean;
  /** A passkey still has a copy of the old kind, which counts as a copy that may be out. */
  oldPasskeyCopy?: boolean;
  /** This browser holds the account's Secret Key, so it needn't be typed. */
  holdsKey?: boolean;
}

/** The outcome the person must see: the new kit to save, and what was removed. */
export interface RotateDone {
  fingerprint: string;
  kit: { kitId: string; pieces: string[] } | null;
  removed: { passkeys: Array<{ id: string; credentialId: string }>; emergency: number; recovery: number };
  /** The server has the new keys but this browser could not finish: the kit is all that is shown. */
  failed?: boolean;
  /** With `failed`: no answer says what became of the install, so the server may not have the new keys. */
  unknown?: boolean;
  /** The passkeys whose unlock was removed, to add back one by one. */
  passkeys: Array<{ id: string; name: string }>;
  /** A new Secret Key went with it. */
  newKey?: boolean;
  /** With `failed`: the new Secret Key, which may be the account's now. */
  secretKey?: string;
  /** Servers that haven't had the new keys yet. */
  oldCopies?: Array<{ address: string; keepsOldCopies: boolean }>;
  spaces?: SpacesOutcome | null;
  /** False where a passkey's unlock can't be made again here. */
  canReadd?: boolean;
  /** The account's copy of the Secret Key was not the one this browser holds, which was used. */
  keyDiffers?: boolean;
}

/** The step right before the install. */
export interface KitConfirm {
  /** The new kit's pieces; empty where none is made. */
  pieces: string[];
  /** Whether the install needs a fresh proof, asked here so that saving the kit costs it no time. */
  askProof?: boolean;
  /** What stopped the last try; nothing has changed. */
  refused?: Described;
  /** More items now wait to be chosen between than were agreed to. */
  conflicts?: number;
  keyProof?: KeyProof;
  /** Why a key's answer could not be had. */
  keyError?: Described;
  busy?: boolean;
}

export interface RotateKeysProps {
  /** undefined while loading */
  impact: RotateImpact | undefined;
  /** The account is in a space or on a federated server: the page does not rotate it. */
  blocked: 'spaces' | 'federated' | null;
  twoStep: boolean;
  /** Whether the account uses a 2SKD Secret Key beside its master password. */
  usesSecretKey?: boolean;
  keyProof?: KeyProof | undefined;
  busy: boolean;
  progress: RotationProgress | null;
  done: RotateDone | null;
  /** The new kit, to be saved and confirmed before the keys are rotated. */
  confirming?: KitConfirm | null;
  /** The passkeys that open the vault, each to be used once for its copy of the new vault key. */
  passkeyStep?: {
    passkeys: Array<{ id: string; name: string; used: boolean }>;
    keyDiffers?: boolean;
    busy?: boolean;
    error?: Described;
  } | null;
  /** A new kit was shown and the rotation ended without it: its pieces open nothing. */
  kitUnused?: boolean;
  /** A new Secret Key's sheet was saved and the replacement ended without it. */
  keyUnused?: boolean;
  /** Another device replaced the key meanwhile: what was made here opens nothing. */
  overtaken?: boolean;
  /** The person came here to replace the key: the form opens by itself. */
  openNow?: boolean;
  /** The account's address, for a new emergency sheet. */
  email?: string;
  /**
   * The shared spaces' part is not finished: what the last try left of them (empty when none ran
   * here). Null when there is nothing to finish.
   */
  toFinish?: SpaceMove[] | null;
  /** The last try found the server listing fewer spaces than it counts. */
  unlisted?: boolean;
  /** What finishing the spaces left for others to do, once it is finished. */
  finishedSpaces?: SpaceMove[] | null;
  /** The unfinished replacement was made because somebody may have a copy. */
  renewDue?: boolean;
  /** The items under an older key the last try stopped at. */
  leftBehind?: string[] | null;
  /** A Secret Key was added while the page was open: the replacement is offered with it. */
  keyAdded?: boolean;
  actions: {
    /**
     * Rotates; true when it was installed, `ended` when it is not known to have been and what may
     * be the account's now is on screen.
     */
    start: (input: {
      password: string;
      secretKey?: string;
      newSecretKey?: string;
      dropConflicts?: number;
      dropConflictsSeen?: string;
      /** The items under an older key to leave behind. */
      goOnWithout?: string[];
      makeKit: boolean;
      emergencyKeep: Record<string, string>;
      /** Somebody may have a copy: the keys of the spaces this account runs are replaced too. */
      mayBeCopied?: boolean;
    }) => Promise<boolean | 'ended'>;
    /** Mails the one-time code that proves the owner. */
    askProof: () => Promise<boolean>;
    /**
     * Touches the passkey and keeps its unlock again; true when it was kept. `proof` is a fresh
     * proof of the account, which the server asks beside a master password or a second step.
     */
    readdPasskey: (id: string, proof?: UiProof) => Promise<boolean>;
    dismiss: () => void;
    /**
     * Goes on with the install, or tries it again. True when `typed` is one of the new pieces, or
     * there are none to type.
     */
    confirmKit?: (typed: string, proof?: StepProof, dropConflicts?: number) => boolean;
    cancelKit?: () => void;
    /** Asks for one passkey and makes its copy of the new vault key. */
    touchPasskey?: (id: string) => Promise<void>;
    /** Goes on with the passkeys that were used; false stops the replacement. */
    passkeysDone?: (go: boolean) => void;
    /** A new Secret Key, to be written on a sheet before the replacement. */
    newSecretKey?: () => Promise<string | null>;
    /** Finishes the shared spaces' part; true when nothing is left. */
    finishSpaces?: (input: {
      password?: string;
      secretKey?: string;
      proof?: StepProof;
      /** The unsettled spaces the person chose not to wait for. */
      leaveBehind?: string[];
      mayBeCopied?: boolean;
    }) => Promise<boolean>;
  };
}

/** Holds the hidden-tab auto-lock while a kit is on screen: it is shown this once. */
function KitOnScreen() {
  const mark = useUnsavedMark();
  useEffect(() => mark(), [mark]);
  return null;
}

/** The pieces of a new Recovery Kit, to copy or print. */
function KitPieces({ pieces }: { pieces: string[] }) {
  const t = useT();
  return (
    <>
      <KitOnScreen />
      <Notice tone="warn">{t('security.kit.once')}</Notice>
      <ol className="kit-pieces">
        {pieces.map((piece, i) => (
          <li key={piece} className="kit-piece">
            <strong>{t('security.kit.piece', { n: i + 1 })}</strong>
            <QrCode text={piece} label={t('security.kit.qr', { n: i + 1 })} size={132} />
            <code className="mono kit-text" data-testid={`rotated-kit-piece-${i + 1}`}>
              {displayPiece(piece)}
            </code>
            <CopyButton value={piece} label={t('security.kit.copy', { n: i + 1 })} secret />
          </li>
        ))}
      </ol>
      <div className="actions kit-noprint">
        <Button onPress={() => window.print()}>{t('security.kit.print')}</Button>
      </div>
    </>
  );
}

/**
 * An emergency contact who is kept only once their fingerprint was typed. What is remembered is the
 * very bundle whose fingerprint was compared, so one served differently later is not the one kept.
 */
function ContactCompare({
  id,
  email,
  bundle,
  fingerprint,
  kept,
  onCompared,
}: {
  id: string;
  email: string;
  bundle: string;
  fingerprint: string;
  kept: boolean;
  onCompared: (id: string, bundle: string | null) => void;
}) {
  const t = useT();
  const onMatch = useCallback(
    (matched: string) => onCompared(id, matched === '' ? null : bundle),
    [id, bundle, onCompared],
  );
  return (
    <div className="stack" data-testid={`contact-${id}`}>
      <p>{t(kept ? 'security.rotate.contactKept' : 'security.rotate.contact', { email })}</p>
      <CompareGroups
        fingerprint={fingerprint}
        onMatch={onMatch}
        label={t('space.confirm.fingerprintLabel', { name: email })}
        prompt={t('fingerprint.typeGroups')}
        wrong={t('fingerprint.groupsWrong')}
      />
    </div>
  );
}

/** The shared spaces that did not simply move, and what each needs. */
function SpaceList({ moves, finished = false }: { moves: SpaceMove[]; finished?: boolean }) {
  const t = useT();
  const lines = moves.flatMap((move) => {
    const name = move.name ?? t('security.rotate.space.unnamed');
    // Once the previous keys are gone, one that was left only comes back through another member.
    const status = finished && (move.status === 'check' || move.status === 'failed') ? 'waits' : move.status;
    const blocked = move.items ?? [];
    const named = blocked.flatMap((id) => {
      const item = vaultStore.items.get(id);
      return item ? [itemName(item)] : [];
    });
    return [
      ...(status === 'moved' || (finished && status === 'renew')
        ? []
        : [{ key: move.space, text: t(`security.rotate.space.${status}`, { name }) }]),
      ...(blocked.length > 0
        ? [
            {
              key: `${move.space} items`,
              text: `${t('security.rotate.space.items', { name, count: blocked.length })} ${named.join(', ')}`.trim(),
            },
          ]
        : []),
      ...(move.askOwner ? [{ key: `${move.space} owner`, text: t('security.rotate.space.owner', { name }) }] : []),
    ];
  });
  if (lines.length === 0) return null;
  return (
    <ul className="hint">
      {lines.map((line) => (
        <li key={line.key}>{line.text}</li>
      ))}
    </ul>
  );
}

/** Finishes what a replacement left to do in the shared spaces, on this device or another. */
function FinishSpaces({
  moves,
  unlisted,
  hasPassword,
  asksSecretKey,
  keyRequired,
  twoStep,
  keyProof,
  busy,
  askProof,
  finish,
  renewDue,
}: {
  renewDue: boolean;
  moves: SpaceMove[];
  unlisted: boolean;
  hasPassword: boolean;
  asksSecretKey: boolean;
  keyRequired: boolean;
  twoStep: boolean;
  keyProof: KeyProof | undefined;
  busy: boolean;
  askProof: () => Promise<boolean>;
  finish: NonNullable<RotateKeysProps['actions']['finishSpaces']>;
}) {
  const t = useT();
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [proof, setProof] = useState<StepProof>('');
  // The tick is for the spaces that were listed when it was made, and for no other.
  const [leftFor, setLeftFor] = useState('');
  const [renew, setRenew] = useState(renewDue);
  const open = moves.filter(isUnsettled);
  const ids = open.map((move) => move.space).join(' ');
  const lost = open.some((move) => move.lost === true);
  const leavable = !unlisted && !lost && open.length > 0;
  const leave = leavable && leftFor === ids;
  const asksProof = twoStep || !hasPassword;
  return (
    <form
      className="panel-body stack"
      data-testid="finish-spaces"
      onSubmit={(event) => {
        event.preventDefault();
        void finish({
          ...(hasPassword ? { password } : {}),
          ...(asksSecretKey && secretKey.trim() !== '' ? { secretKey } : {}),
          ...(asksProof && !proofBlank(proof) ? { proof: proofValue(proof) } : {}),
          ...(leave ? { leaveBehind: open.map((move) => move.space) } : {}),
          ...(renew || renewDue ? { mayBeCopied: true } : {}),
        }).then((done) => {
          // A code or a key's answer works once.
          setProof('');
          if (done) setPassword('');
        });
      }}
    >
      <Notice tone="warn">
        {t(
          moves.length > 0 && !unsettled(moves) && !unlisted
            ? 'security.rotate.finish.proofOnly'
            : 'security.rotate.finish.what',
        )}
      </Notice>
      <SpaceList moves={moves} />
      {lost ? <p className="hint">{t('security.rotate.finish.kept')}</p> : null}
      {unlisted ? <p className="hint">{t('security.rotate.finish.unlisted')}</p> : null}
      {hasPassword ? (
        <TextInput
          label={t('security.rotate.password')}
          type="password"
          value={password}
          onChange={setPassword}
          required
          placeholder={t('ph.masterPassword')}
        />
      ) : null}
      {asksSecretKey ? (
        <TextInput
          label={t('password.secretKeyLabel')}
          hint={t('password.secretKeyHint')}
          value={secretKey}
          onChange={setSecretKey}
          mono
          required={keyRequired}
          placeholder={t('ph.secretKey')}
        />
      ) : null}
      {asksProof ? (
        <>
          <ProofInput value={proof} onChange={setProof} keyProof={keyProof} busy={busy} keyOnly={!hasPassword && !twoStep} />
          {twoStep ? <ProofAgain busy={busy} onPress={() => void askProof()} /> : null}
        </>
      ) : null}
      <label className="check">
        <input
          type="checkbox"
          checked={renew || renewDue}
          disabled={renewDue}
          onChange={(event) => setRenew(event.target.checked)}
        />{' '}
        {t('security.rotate.finish.renew')}
      </label>
      {/* Only the browser that replaced the key remembers what was ticked then. */}
      {renewDue ? null : <p className="hint">{t('security.rotate.finish.renewHint')}</p>}
      {leavable ? (
        <label className="check">
          <input type="checkbox" checked={leave} onChange={(event) => setLeftFor(event.target.checked ? ids : '')} />{' '}
          {t('security.rotate.finish.leave')}
        </label>
      ) : null}
      <div className="actions">
        <Button
          type="submit"
          variant="primary"
          isDisabled={busy || (hasPassword && password === '') || (asksProof && proofBlank(proof) && !keyProof)}
        >
          {t('security.rotate.finish.submit')}
        </Button>
      </div>
    </form>
  );
}

/** "Replace your vault key": what it does, the password, progress, and the new Recovery Kit. */
export function RotateKeysCard({
  impact,
  blocked,
  twoStep,
  usesSecretKey = false,
  keyProof,
  busy,
  progress,
  done,
  confirming = null,
  passkeyStep = null,
  kitUnused = false,
  keyUnused = false,
  overtaken = false,
  openNow = false,
  email = '',
  toFinish = null,
  unlisted = false,
  finishedSpaces = null,
  keyAdded = false,
  renewDue = false,
  leftBehind = null,
  actions,
}: RotateKeysProps) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [secretKey, setSecretKey] = useState('');
  const [makeKit, setMakeKit] = useState(true);
  const [typed, setTyped] = useState('');
  const [mismatch, setMismatch] = useState(false);
  /** Grant id to the bundle whose fingerprint the person compared. */
  const [compared, setCompared] = useState<Record<string, string>>({});
  const onCompared = useCallback(
    (id: string, bundle: string | null) =>
      setCompared((held) => {
        if ((held[id] ?? null) === bundle) return held;
        const { [id]: _, ...rest } = held;
        return bundle === null ? rest : { ...rest, [id]: bundle };
      }),
    [],
  );
  // With no password, the way in is a passkey or security key: its fresh answer is required.
  const needsKey = impact !== undefined && !impact.hasPassword;
  // The proof is asked right before the install, after the pieces where a kit is made.
  const kitFirst = makeKit || needsKey;
  const [kitProof, setKitProof] = useState<StepProof>('');
  const [readded, setReadded] = useState<Set<string>>(new Set());
  // Storing a passkey's unlock is asked a fresh proof where the account has a master password or a
  // second step: the password while no second step is on, else a code of that step or a key.
  const readdNeedsProof = impact?.hasPassword === true || twoStep;
  const readdPassword = impact?.hasPassword === true && !twoStep;
  const [readdProof, setReaddProof] = useState<UiProof>(readdPassword ? { masterPassword: '' } : '');
  // Whoever has a copy of the old vault key can read the Secret Key kept under it, so a new one
  // goes with the replacement unless the person leaves it out, which they can't once a copy may be
  // out: they say so, they came here to replace the key, or an old passkey copy still exists.
  const mustCopy = openNow || impact?.oldPasskeyCopy === true;
  const [copied, setCopied] = useState(false);
  const mayBeCopied = mustCopy || copied;
  const [wantsKey, setWantsKey] = useState(true);
  const offersKey = impact?.offersNewKey === true && actions.newSecretKey !== undefined;
  const newKeyOn = offersKey && (mayBeCopied || wantsKey);
  // A new Secret Key is written on its sheet before anything is replaced with it.
  const [newKey, setNewKey] = useState<string | null>(null);
  const [sheetSaved, setSheetSaved] = useState(false);
  const sheetUp = newKey !== null && !sheetSaved;
  const conflicts = impact?.conflicts ?? 0;
  // A tick is for the versions that were counted when it was made.
  const [droppedFor, setDroppedFor] = useState<{ n: number; seen?: string }>({ n: 0 });
  const seen = impact?.conflictsSeen;
  const dropConflicts = conflicts > 0 && droppedFor.n >= conflicts && namesNothingNew(seen, droppedFor.seen);
  const [leavingSaid, setLeavingSaid] = useState('');
  const leaving = leftBehind && leavingSaid === leftBehind.join() ? leftBehind : [];
  const [droppedLater, setDroppedLater] = useState(0);
  const laterConflicts = confirming?.conflicts;
  const asksSecretKey = impact?.hasPassword === true && usesSecretKey;

  function dropNewKey() {
    setNewKey(null);
    setSheetSaved(false);
  }

  function close() {
    setOpen(false);
    setPassword('');
    setSecretKey('');
    dropNewKey();
  }

  // Once, and only when everything the form needs has been read.
  const opened = useRef(false);
  const due = openNow && !busy && impact !== undefined && !blocked && !toFinish;
  useEffect(() => {
    if (!due || opened.current) return;
    opened.current = true;
    setOpen(true);
  });

  async function submit(sheetKey: string | null = sheetSaved ? newKey : null) {
    if (newKeyOn && sheetKey === null) {
      const made = await actions.newSecretKey?.();
      if (made) {
        setSheetSaved(false);
        setNewKey(made);
      }
      return;
    }
    setTyped('');
    setKitProof('');
    setDroppedLater(0);
    const emergencyKeep: Record<string, string> = {};
    for (const contact of impact?.contacts ?? []) {
      if (contact.bundle !== null && compared[contact.id] === contact.bundle) emergencyKeep[contact.id] = contact.bundle;
    }
    const ok = await actions.start({
      password,
      ...(asksSecretKey && secretKey.trim() !== '' ? { secretKey } : {}),
      ...(newKeyOn && sheetKey !== null ? { newSecretKey: sheetKey } : {}),
      ...(dropConflicts
        ? { dropConflicts: conflicts, ...(seen !== undefined ? { dropConflictsSeen: seen } : {}) }
        : {}),
      // Only what was named when it was ticked: a longer list is asked again.
      ...(leaving.length > 0 ? { goOnWithout: leaving } : {}),
      makeKit,
      emergencyKeep,
      ...(mayBeCopied ? { mayBeCopied } : {}),
    });
    if (ok !== false) close();
  }

  return (
    <>
      {/* The hidden-tab lock would end a replacement, and drop what was made for it. */}
      {busy || newKey !== null || passkeyStep || confirming ? <KitOnScreen /> : null}
      <div className="row">
        <div className="grow">
          <div>{t('security.rotate.title')}</div>
          <div className="hint">{t('security.rotate.hint')}</div>
        </div>
        {!open && !done && impact && !blocked && !toFinish ? (
          <Button
            size="small"
            isDisabled={busy}
            onPress={() => setOpen(true)}
          >
            {t('security.rotate.start')}
          </Button>
        ) : null}
      </div>
      {blocked ? <Notice tone="warn">{t(`security.rotate.blocked.${blocked}`)}</Notice> : null}

      {toFinish && impact && actions.finishSpaces && !progress ? (
        <FinishSpaces
          moves={toFinish}
          unlisted={unlisted}
          hasPassword={impact.hasPassword}
          asksSecretKey={asksSecretKey}
          keyRequired={impact.holdsKey !== true}
          twoStep={twoStep}
          keyProof={keyProof}
          busy={busy}
          askProof={actions.askProof}
          finish={actions.finishSpaces}
          renewDue={renewDue}
        />
      ) : null}

      {finishedSpaces ? (
        <Notice tone="warn">
          <p>{t('security.rotate.finish.done')}</p>
          <SpaceList moves={finishedSpaces} finished />
        </Notice>
      ) : null}

      {keyAdded && !open && !done && !toFinish ? (
        <Notice tone="warn">
          <p>{t('security.rotate.afterSecretKey')}</p>
          <div>
            <Button size="small" isDisabled={busy || !impact || !!blocked} onPress={() => setOpen(true)}>
              {t('security.rotate.start')}
            </Button>
          </div>
        </Notice>
      ) : null}

      {open && impact && newKey !== null && !sheetSaved ? (
        <div className="panel-body">
          <EmergencySheet
            email={email}
            secretKey={newKey}
            doneLabel={t('security.rotate.newKey.saved')}
            onDone={() => {
              setSheetSaved(true);
              void submit(newKey);
            }}
            onCancel={dropNewKey}
          />
        </div>
      ) : null}

      {open && impact ? (
        // Kept, with what was typed in it, while the new sheet is being written.
        <div hidden={sheetUp}>
        <form
          ref={reveal}
          className="panel-body stack"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <p>{t('security.rotate.what')}</p>
          <ul className="hint">
            <li>{t('security.rotate.others')}</li>
            {impact.passkeys > 0 ? (
              // A passkey's copy is made with a Secret Key: with none, or none taken, nobody is asked.
              <li>
                {t(
                  impact.takesPrfWrap === false || (impact.holdsKey === false && !usesSecretKey && !newKeyOn)
                    ? 'security.rotate.passkeysStop'
                    : 'security.rotate.passkeys',
                  { n: impact.passkeys },
                )}
              </li>
            ) : null}
            {impact.emergency > 0 ? <li>{t('security.rotate.emergency', { n: impact.emergency })}</li> : null}
            {impact.asContact > 0 ? <li>{t('security.rotate.asContact', { n: impact.asContact })}</li> : null}
            {impact.recovery > 0 ? <li>{t('security.rotate.recovery', { n: impact.recovery })}</li> : null}
            <li>{t('security.rotate.files')}</li>
            {(impact.spaces ?? 0) > 0 ? <li>{t('security.rotate.spaces', { n: impact.spaces ?? 0 })}</li> : null}
            {(impact.spaces ?? 0) > 0 ? (
              <li>{t(mayBeCopied ? 'security.rotate.spaceKeysReplaced' : 'security.rotate.spaceKeysStay')}</li>
            ) : null}
            {impact.replicas && impact.replicas.length > 0 ? (
              <li>{t('security.rotate.replicas', {
                servers: impact.replicas.map((address) => address || t('security.rotate.otherServer')).join(', '),
              })}</li>
            ) : null}
            {(impact.notKept ?? []).map((lost) => (
              <li key={lost.serverId}>
                {t('repair.notKept', {
                  count: lost.count,
                  server: lost.address || t('security.rotate.otherServer'),
                })}
              </li>
            ))}
          </ul>
          {leftBehind ? (
            <label className="check">
              <input
                type="checkbox"
                checked={leaving.length > 0}
                onChange={(event) => setLeavingSaid(event.target.checked ? leftBehind.join() : '')}
              />{' '}
              {t('security.rotate.leaveBehind', { count: leftBehind.length })}
            </label>
          ) : null}
          {conflicts > 0 ? (
            <label className="check">
              <input
                type="checkbox"
                checked={dropConflicts}
                onChange={(event) =>
                  setDroppedFor(
                    event.target.checked ? { n: conflicts, ...(seen !== undefined ? { seen } : {}) } : { n: 0 },
                  )
                }
              />{' '}
              {t('security.rotate.conflicts', { n: conflicts })}
            </label>
          ) : null}
          <label className="check">
            <input
              type="checkbox"
              checked={mayBeCopied}
              disabled={busy || mustCopy}
              onChange={(event) => setCopied(event.target.checked)}
            />{' '}
            {t('security.rotate.copied')}
          </label>
          {offersKey ? (
            <>
              <label className="check">
                <input
                  type="checkbox"
                  checked={newKeyOn}
                  disabled={busy || mayBeCopied}
                  onChange={(event) => {
                    setWantsKey(event.target.checked);
                    if (!event.target.checked) dropNewKey();
                  }}
                />{' '}
                {t('security.rotate.newKey')}
              </label>
              <p className="hint">{t('security.rotate.newKey.hint')}</p>
              {newKeyOn ? null : (
                <p className="hint">
                  {t(impact.hasPassword ? 'security.rotate.newKey.off' : 'security.rotate.newKey.offNoPassword')}
                </p>
              )}
            </>
          ) : null}
          {impact.contacts.map((contact) =>
            contact.bundle === null || contact.fingerprint === null ? (
              <label className="check" key={contact.id}>
                <input type="checkbox" disabled checked={false} readOnly />{' '}
                {t('security.rotate.contactUnverified', { email: contact.email })}
              </label>
            ) : (
              <ContactCompare
                key={`${contact.id} ${contact.fingerprint}`}
                id={contact.id}
                email={contact.email}
                bundle={contact.bundle}
                fingerprint={contact.fingerprint}
                kept={compared[contact.id] === contact.bundle}
                onCompared={onCompared}
              />
            ),
          )}
          <label className="check">
            <input
              type="checkbox"
              checked={makeKit || !impact.hasPassword}
              disabled={!impact.hasPassword}
              onChange={(event) => setMakeKit(event.target.checked)}
            />{' '}
            {impact.hasKit ? t('security.rotate.kitReplace') : t('security.rotate.kitMake')}
          </label>
          {impact.hasPassword ? (
            <TextInput
              label={t('security.rotate.password')}
              type="password"
              value={password}
              onChange={setPassword}
              required
              placeholder={t('ph.masterPassword')}
            />
          ) : null}
          {asksSecretKey ? (
            <TextInput
              label={t('password.secretKeyLabel')}
              hint={t('password.secretKeyHint')}
              value={secretKey}
              onChange={setSecretKey}
              mono
              required={impact.holdsKey !== true}
              placeholder={t('ph.secretKey')}
            />
          ) : null}
          {needsKey && !keyProof ? <p className="hint">{t('security.rotate.needPasskey')}</p> : null}
          {needsKey && keyProof ? <p className="hint">{t('security.rotate.passkeyOnly')}</p> : null}
          {twoStep || needsKey ? (
            <p className="hint">{t(kitFirst ? 'security.rotate.proofAfterKit' : 'security.rotate.proofLater')}</p>
          ) : null}
          {progress ? (
            <p role="status" className="hint">
              {t(`security.rotate.phase.${progress.phase}`, { done: progress.done, total: progress.total })}
            </p>
          ) : null}
          <div className="actions">
            <Button
              type="submit"
              variant="danger"
              isDisabled={
                busy ||
                (impact.hasPassword && password === '') ||
                (asksSecretKey && impact.holdsKey !== true && secretKey.trim() === '') ||
                (conflicts > 0 && !dropConflicts) ||
                (needsKey && !keyProof)
              }
            >
              {t('security.rotate.submit')}
            </Button>
            <Button isDisabled={busy} onPress={close}>
              {t('action.cancel')}
            </Button>
          </div>
        </form>
        </div>
      ) : null}

      {kitUnused ? <Notice tone="error">{t('security.rotate.kitUnused')}</Notice> : null}
      {keyUnused ? <Notice tone="error">{t('security.rotate.keyUnused')}</Notice> : null}
      {overtaken ? <Notice tone="error">{t('security.rotate.overtaken')}</Notice> : null}

      {passkeyStep ? (
        <div ref={reveal} className="panel-body stack" data-testid="rewrap-passkeys">
          <p ref={focusStep} tabIndex={-1}>
            {t('security.rotate.rewrap.what')}
          </p>
          {passkeyStep.keyDiffers ? <Notice tone="warn">{t('security.rotate.keyDiffers')}</Notice> : null}
          {passkeyStep.passkeys.map((passkey) => (
            <div className="row" key={passkey.id}>
              <div className="grow">{passkey.name}</div>
              {passkey.used ? (
                <span className="tag ok">{t('security.passkeys.opens')}</span>
              ) : (
                <Button
                  size="small"
                  isDisabled={passkeyStep.busy === true}
                  aria-label={t('security.rotate.rewrap.use', { name: passkey.name })}
                  onPress={() => void actions.touchPasskey?.(passkey.id)}
                >
                  {t('security.rotate.rewrap.button')}
                </Button>
              )}
            </div>
          ))}
          {passkeyStep.error ? (
            <Notice tone="error" live>
              {t(passkeyStep.error.id, passkeyStep.error.values)}
            </Notice>
          ) : null}
          <div className="actions">
            <Button
              variant="primary"
              isDisabled={passkeyStep.busy === true}
              onPress={() => actions.passkeysDone?.(true)}
            >
              {t(
                passkeyStep.passkeys.every((passkey) => passkey.used)
                  ? 'security.rotate.rewrap.continue'
                  : 'security.rotate.rewrap.skip',
              )}
            </Button>
            <Button onPress={() => actions.passkeysDone?.(false)}>{t('action.cancel')}</Button>
          </div>
        </div>
      ) : null}

      {confirming ? (
        <form
          ref={reveal}
          className="panel-body kit-sheet"
          data-testid="confirm-install"
          onSubmit={(event) => {
            event.preventDefault();
            const given = confirming.askProof ? proofValue(kitProof) : undefined;
            const saved =
              (laterConflicts === undefined
                ? actions.confirmKit?.(typed, given)
                : actions.confirmKit?.(typed, given, laterConflicts)) === true;
            setMismatch(!saved);
            // A code or a key's answer works once. The piece typed stays, should another be asked.
            if (saved) setKitProof('');
          }}
        >
          <p className="kit-noprint" ref={focusStep} tabIndex={-1}>
            {t(confirming.pieces.length > 0 ? 'security.rotate.kitFirst' : 'security.rotate.confirmInstall')}
          </p>
          {confirming.refused ? (
            <div className="kit-noprint">
              <Notice tone="error" live>
                {t('security.rotate.refused')} {t(confirming.refused.id, confirming.refused.values)}
              </Notice>
            </div>
          ) : null}
          {confirming.pieces.length > 0 ? <KitPieces pieces={confirming.pieces} /> : null}
          <div className="kit-noprint stack">
            {confirming.pieces.length > 0 ? (
              <TextInput label={t('security.kit.confirm')} value={typed} onChange={setTyped} mono required placeholder={t('ph.kitPiece')} />
            ) : null}
            {mismatch ? (
              <Notice tone="error" live>
                {t('security.kit.mismatch')}
              </Notice>
            ) : null}
            {laterConflicts !== undefined ? (
              <label className="check">
                <input
                  type="checkbox"
                  checked={droppedLater === laterConflicts}
                  onChange={(event) => setDroppedLater(event.target.checked ? laterConflicts : 0)}
                />{' '}
                {t('security.rotate.conflicts', { n: laterConflicts })}
              </label>
            ) : null}
            {confirming.askProof ? (
              <>
                <ProofInput
                  value={kitProof}
                  onChange={setKitProof}
                  keyProof={confirming.keyProof}
                  busy={confirming.busy ?? false}
                  keyOnly={needsKey}
                />
                {confirming.keyError ? (
                  <Notice tone="error" live>
                    {t(confirming.keyError.id, confirming.keyError.values)}
                  </Notice>
                ) : null}
                {twoStep && !needsKey ? (
                  <ProofAgain busy={confirming.busy ?? false} onPress={() => void actions.askProof()} />
                ) : null}
              </>
            ) : null}
            <div className="actions">
              <Button
                type="submit"
                variant="danger"
                isDisabled={
                  (confirming.askProof === true && proofBlank(kitProof)) ||
                  (laterConflicts !== undefined && droppedLater !== laterConflicts)
                }
              >
                {t(confirming.refused ? 'security.rotate.tryAgain' : 'security.rotate.submit')}
              </Button>
              <Button
                onPress={() => {
                  setTyped('');
                  setMismatch(false);
                  actions.cancelKit?.();
                }}
              >
                {t(confirming.refused ? 'security.rotate.drop' : 'action.cancel')}
              </Button>
            </div>
          </div>
        </form>
      ) : null}

      {done ? (
        <div ref={reveal} className="panel-body kit-sheet" data-testid="rotated">
          <div ref={focusStep} tabIndex={-1}>
            {done.failed ? (
              <Notice tone="error">
                {t(
                  done.unknown
                    ? done.kit
                      ? 'security.rotate.unknownAfter'
                      : done.newKey
                        ? 'security.rotate.unknownAfterKey'
                        : 'security.rotate.unknownAfterPlain'
                    : done.kit
                      ? 'security.rotate.failedAfterKit'
                      : 'security.rotate.failedAfter',
                )}
              </Notice>
            ) : (
              <Notice tone="info">{t('security.rotate.done', { fingerprint: done.fingerprint })}</Notice>
            )}
          </div>
          {done.newKey ? (
            <Notice tone="warn">
              {/* Both sheets are kept only while it is not known which keys the server has. */}
              {t(done.unknown ? 'security.rotate.newKey.keepBoth' : 'security.rotate.newKey.done')}
            </Notice>
          ) : null}
          {done.secretKey ? (
            <div className="row">
              <div className="grow">
                <div className="hint">{t('security.rotate.newKey.shown')}</div>
                <code className="mono" data-testid="new-secret-key">
                  {done.secretKey}
                </code>
              </div>
              <CopyButton value={done.secretKey} label={t('security.rotate.newKey.copy')} secret />
            </div>
          ) : null}
          {done.failed && done.fingerprint ? (
            <p className="hint">{t('security.rotate.fingerprint', { fingerprint: done.fingerprint })}</p>
          ) : null}
          {done.oldCopies && done.oldCopies.length > 0 ? (
            <Notice tone="warn">
              {t('security.rotate.oldCopies', {
                servers: done.oldCopies.map((copy) => copy.address || t('security.rotate.otherServer')).join(', '),
              })}
              {done.oldCopies.some((copy) => copy.keepsOldCopies) ? (
                <>
                  {' '}
                  {t('security.rotate.oldCopies.update', {
                    servers: done.oldCopies
                      .filter((copy) => copy.keepsOldCopies)
                      .map((copy) => copy.address || t('security.rotate.otherServer'))
                      .join(', '),
                  })}
                </>
              ) : null}
            </Notice>
          ) : null}
          {done.spaces ? <SpaceList moves={done.spaces.moves} /> : null}
          {done.removed.passkeys.length + done.removed.emergency + done.removed.recovery > 0 ? (
            <Notice tone="warn">
              {t('security.rotate.removed', {
                passkeys: done.removed.passkeys.length,
                emergency: done.removed.emergency,
                recovery: done.removed.recovery,
              })}
            </Notice>
          ) : null}
          {done.passkeys.length > 0 && done.canReadd === false ? (
            <p className="hint">{t('security.rotate.readd.unavailable')}</p>
          ) : null}
          {done.passkeys.length > 0 && done.canReadd !== false && readdNeedsProof ? (
            <div className="stack">
              <p className="hint">{t(readdPassword ? 'security.rotate.readd.proofPassword' : 'security.rotate.readd.proofStep')}</p>
              <ProofInput
                value={readdProof}
                onChange={setReaddProof}
                keyProof={keyProof}
                busy={busy}
                required={false}
                masterPassword={readdPassword}
                passwordOnly
              />
              {readdPassword ? null : <ProofAgain busy={busy} onPress={() => void actions.askProof()} />}
            </div>
          ) : null}
          {(done.canReadd === false ? [] : done.passkeys).map((passkey) => (
            <div className="row" key={passkey.id} data-testid="readd-passkey">
              <div className="grow">
                <div>{passkey.name}</div>
                <div className="hint">{t('security.rotate.readd.hint')}</div>
              </div>
              {readded.has(passkey.id) ? (
                <span className="tag ok">{t('security.passkeys.opens')}</span>
              ) : (
                <Button
                  size="small"
                  isDisabled={busy || (readdNeedsProof && proofBlank(readdProof))}
                  aria-label={t('security.rotate.readd', { name: passkey.name })}
                  onPress={() =>
                    void actions
                      .readdPasskey(passkey.id, readdNeedsProof ? proofValue(readdProof) : undefined)
                      .then((kept) => {
                        // A code or a key's answer works once; the password typed stays for the next one.
                        setReaddProof((held) => (kept && !readdPassword ? '' : keepAfterFailure(held)));
                        if (kept) setReadded((held) => new Set(held).add(passkey.id));
                      })
                  }
                >
                  {t('security.rotate.readd.button')}
                </Button>
              )}
            </div>
          ))}
          {done.kit ? <KitPieces pieces={done.kit.pieces} /> : null}
          <div className="actions kit-noprint">
            <Button onPress={actions.dismiss}>{t('security.rotate.dismiss')}</Button>
          </div>
        </div>
      ) : null}
    </>
  );
}
