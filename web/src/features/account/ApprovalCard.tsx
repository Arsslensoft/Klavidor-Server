// One sign-in request, on a device that can approve it. It never shows the request's words: the
// person reads all five on the new device and types them. So a request the person did not start
// cannot be approved: there is no screen to read the words from.
import { useEffect, useRef, useState } from 'react';
import { useT } from '@/i18n';
import '@/i18n/account';
import { PHRASE_WORDS } from '@/lib/approvalPhrase';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { TextInput } from './controls';
import { type ApprovalRow, deviceKindLabelId, rightWords, triesLeft, wrongTry } from './devicesModel';
import { type KeyProof, ProofInput, type UiProof, keepAfterFailure, proofBlank, proofValue } from './ProofInput';
import { ProofAgain, ProofHint } from './proofMail';

/** Why a request was denied by this page and not by the person. */
export type DeniedHere = 'tries' | 'changed';

export const deniedMessage = (why: DeniedHere) =>
  why === 'changed' ? 'devices.approval.changed' : 'devices.approval.denied';

/** The fresh proof an approval takes; undefined where the server takes none. */
export interface ApprovalProof {
  /** The master password proves only while no second step is on. */
  password: boolean;
  /** No password and no second step: a key's or passkey's answer is all there is. */
  keyOnly: boolean;
  keyProof?: KeyProof | undefined;
  /** Mails the one-time code. */
  onAsk: () => void;
}

export function ApprovalCard({
  row,
  name,
  ago,
  busy,
  cryptoAvailable,
  comparable,
  proof,
  onApprove,
  onDeny,
  onSpent,
}: {
  row: ApprovalRow;
  /** The name the asking device gave itself, where it may be shown (`shownName`). */
  name?: string | undefined;
  ago: string;
  busy: boolean;
  cryptoAvailable: boolean;
  /** Whether this browser can show the fingerprint the new device will ask about. */
  comparable: boolean;
  proof?: ApprovalProof | undefined;
  /** True when it was approved. */
  onApprove: (row: ApprovalRow, proof?: UiProof) => Promise<boolean>;
  onDeny: (id: string) => void;
  /** Told why the request is denied here: the card goes with it. */
  onSpent?: ((id: string, why: DeniedHere) => void) | undefined;
}) {
  const t = useT();
  const [words, setWords] = useState<string[]>(() => Array.from({ length: PHRASE_WORDS }, () => ''));
  const [left, setLeft] = useState(() => triesLeft(row.id));
  const [proving, setProving] = useState(false);
  const [given, setGiven] = useState<UiProof>('');
  const usable = row.phrase !== null && !row.changed && cryptoAvailable && comparable;
  // The card is headed by the kind of app, never by what the asker calls itself.
  const kind = t(deviceKindLabelId(row.deviceKind));

  // Denied at once: a request whose key changed. One that is out of tries and still listed, too:
  // its denial did not arrive, so it goes again.
  const why: DeniedHere | undefined = row.changed ? 'changed' : left === 0 ? 'tries' : undefined;
  const sent = useRef<DeniedHere | undefined>(undefined);
  useEffect(() => {
    if (why === undefined || sent.current !== undefined) return;
    sent.current = why;
    onDeny(row.id);
    onSpent?.(row.id, why);
  }, [why, onDeny, onSpent, row.id]);

  function approve(withProof?: UiProof) {
    void onApprove(row, withProof).then((done) => {
      if (!done) setGiven(keepAfterFailure);
    });
  }

  /** Whether another tab used up the request's tries: the card then denies it as its own would. */
  function outOfTries() {
    if (triesLeft(row.id) !== 0) return false;
    setLeft(0);
    return true;
  }

  function check() {
    if (!rightWords(row, words)) {
      setLeft(wrongTry(row.id));
      setWords((now) => now.map(() => ''));
      setProving(false);
      return;
    }
    if (proof) {
      setProving(true);
      setGiven('');
      proof.onAsk();
    } else approve();
  }

  return (
    <section className="approval" aria-labelledby={`h-req-${row.id}`}>
      <form
        className="body"
        onSubmit={(event) => {
          event.preventDefault();
          if (busy || !usable || why !== undefined || outOfTries()) return;
          if (!proving) check();
          // The words are looked at again: nothing is approved on an answer given for another key.
          else if (proof && !proofBlank(given) && rightWords(row, words)) approve(proofValue(given));
          else setProving(false);
        }}
      >
        <h2 id={`h-req-${row.id}`}>{t('devices.approval.title', { kind })}</h2>
        {name ? <p>{t('devices.approval.calls', { name })}</p> : null}
        <p>{row.ip ? t('devices.approval.from', { ip: row.ip, ago }) : t('devices.approval.asked', { ago })}</p>
        {row.phrase ? (
          <>
            <p>{t('devices.approval.ask')}</p>
            {words.map((word, i) => (
              <TextInput
                // The boxes are the phrase's places: they never move.
                key={i}
                label={t('devices.approval.word', { n: i + 1 })}
                value={word}
                onChange={(next) => {
                  setWords((now) => now.map((old, at) => (at === i ? next : old)));
                  setProving(false);
                }}
                mono
                required
              />
            ))}
          </>
        ) : (
          <Notice tone="warn">
            <p>{t('devices.approval.noKey')}</p>
          </Notice>
        )}
        {why !== undefined ? (
          <Notice tone="error" live>
            <p>{t(deniedMessage(why))}</p>
          </Notice>
        ) : left !== undefined ? (
          <Notice tone="error" live>
            <p>{t('devices.approval.wrong', { left })}</p>
          </Notice>
        ) : null}
        {proving && proof ? (
          <>
            <ProofHint sent="security.kit.proofSent" password={proof.password} />
            <ProofInput
              value={given}
              onChange={setGiven}
              keyProof={proof.keyProof}
              keyOnly={proof.keyOnly}
              masterPassword={proof.password}
              busy={busy}
            />
            {proof.keyOnly ? null : <ProofAgain busy={busy} onPress={proof.onAsk} />}
          </>
        ) : null}
        <p className="hint">{t('devices.approval.what')}</p>
        {!cryptoAvailable ? (
          <Notice tone="warn">
            <p>{t('sharing.unavailable')}</p>
          </Notice>
        ) : null}
        <div className="actions">
          <Button
            isDisabled={busy}
            aria-label={t('devices.approval.denyFor', { name: name ?? kind })}
            onPress={() => onDeny(row.id)}
          >
            {t('devices.approval.deny')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            isDisabled={
              busy || !usable || why !== undefined || words.some((word) => word.trim() === '') || (proving && proofBlank(given))
            }
            aria-label={t('devices.approval.approveFor', { name: name ?? kind })}
          >
            {t('devices.approval.approve')}
          </Button>
        </div>
      </form>
    </section>
  );
}
