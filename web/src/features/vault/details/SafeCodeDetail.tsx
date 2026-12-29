// The page of a safe code (the app's safe_code_sheet.dart): the two words and the six digits to read
// out on a call, the time left, the code before it just after a change, the QR code to share in person
// and a new secret. The secret itself is never written on the page.
import { useEffect, useState } from 'react';
import { useT } from '@/i18n';
import '@/styles/item.css';
import { Button } from '@/ui/Button';
import { ConfirmDialog } from '@/ui/ConfirmDialog';
import { ErrorText } from '@/ui/ErrorText';
import { QrCode } from '@/ui/QrCode';
import { useSpaceShares } from '../exportRule';
import { mediumDate } from '../kinds';
import {
  type SafeCode,
  WORDLIST,
  counterAt,
  digitsAt,
  formatDigits,
  formatRemaining,
  formatWords,
  isCompatibilityMode,
  isValidSecret,
  remainingAt,
  safeCodeOf,
  safeCodeUri,
  showsPrevious,
  wordsAt,
} from '../safeCode';
import { type VaultItem, spaceOf } from '../vault';
import { Card, Row } from './rows';

/** Gives the code a new secret, for a person who may change the item and see its secret. */
export interface Rotate {
  run: () => Promise<unknown>;
  pending: boolean;
}

interface Values {
  digits: string | undefined;
  words: string | undefined;
}

async function valuesAt(code: SafeCode, counter: number): Promise<Values> {
  // A word list that can't be loaded leaves the digits.
  const words = await wordsAt(code, counter).catch(() => undefined);
  return { digits: await digitsAt(code, counter), words: words && formatWords(words) };
}

/** The values of this window and of the one before, and the time, moved on each second. */
function useLive(code: SafeCode) {
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const timer = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);
  const counter = counterAt(code.period, nowSec);
  const key = `${code.secret}:${code.period}:${code.wordlist}:${counter}`;
  const [read, setRead] = useState<{ key: string; now: Values; before: Values }>();
  useEffect(() => {
    let live = true;
    void Promise.all([valuesAt(code, counter), valuesAt(code, counter - 1)]).then(
      ([now, before]) => live && setRead({ key, now, before }),
      () => undefined,
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  // Values of another window or another secret are never shown for this one.
  return { nowSec, values: read?.key === key ? read : undefined };
}

function LiveRows({ code }: { code: SafeCode }) {
  const t = useT();
  const { nowSec, values } = useLive(code);
  const previous = showsPrevious(code.period, nowSec) ? values?.before : undefined;
  const mode = isCompatibilityMode(code.period)
    ? t('detail.safeCode.compat')
    : code.period === 300
      ? t('detail.safeCode.standard')
      : t('detail.safeCode.every', { seconds: code.period });
  const words = values?.now.words;
  const digits = values?.now.digits;
  // Words of a list this app doesn't have, or one that didn't load. Until then the row stays, so it
  // doesn't leave the page at each change of code.
  const noWords = code.wordlist !== WORDLIST || (values !== undefined && !words);
  return (
    <>
      <div className="row">
        <p className="grow muted">{t('detail.safeCode.prompt')}</p>
      </div>
      {noWords ? (
        <div className="row">
          <p className="grow muted">{t('detail.safeCode.noWords')}</p>
        </div>
      ) : (
        <Row
          label={t('detail.safeCode.words')}
          {...(words ? { copy: words } : {})}
          copyLabel={t('detail.copy', { field: t('detail.safeCode.words').toLowerCase() })}
          secret
        >
          <div className="safe-value" data-testid="safe-words">
            {words ?? '…'}
          </div>
        </Row>
      )}
      <Row
        label={t('detail.safeCode.digits')}
        {...(digits ? { copy: digits } : {})}
        copyLabel={t('detail.copy', { field: t('detail.safeCode.digits').toLowerCase() })}
        secret
      >
        <div className="safe-value mono" data-testid="safe-digits">
          {digits ? formatDigits(digits) : '…'}
        </div>
        <div className="muted" role="timer">
          {t('detail.safeCode.renewsIn', { time: formatRemaining(code.period, remainingAt(code.period, nowSec)) })}
          {` · ${mode}`}
        </div>
        {previous?.digits ? (
          <div className="muted" data-testid="safe-previous">
            {previous.words
              ? t('detail.safeCode.previousBoth', { words: previous.words, digits: formatDigits(previous.digits) })
              : t('detail.safeCode.previousDigits', { digits: formatDigits(previous.digits) })}
          </div>
        ) : null}
      </Row>
    </>
  );
}

function Blocked() {
  const t = useT();
  return (
    <div className="row">
      <p className="grow muted">{t('detail.safeCode.blocked')}</p>
    </div>
  );
}

function ShareRows({ code, shown, onShown }: { code: SafeCode; shown: boolean; onShown: (shown: boolean) => void }) {
  const t = useT();
  const uri = shown ? safeCodeUri(code) : undefined;
  return (
    <>
      <div className="row">
        <div className="grow">
          <Button onPress={() => onShown(!shown)}>
            {t(shown ? 'detail.safeCode.shareHide' : 'detail.safeCode.share')}
          </Button>
        </div>
      </div>
      {shown ? (
        <div className="row">
          {uri ? (
            <div className="grow stack">
              <p>{t('detail.safeCode.shareIntro', { name: code.name })}</p>
              <div>
                <QrCode text={uri} label={t('detail.safeCode.qr', { name: code.name })} size={232} />
              </div>
              <p>
                <b>{t('detail.safeCode.shareVerify')}</b>
              </p>
              <p className="muted">
                {t(isCompatibilityMode(code.period) ? 'detail.safeCode.interopCompat' : 'detail.safeCode.interopStandard')}
              </p>
            </div>
          ) : (
            <p className="grow muted">{t('detail.safeCode.noQr')}</p>
          )}
        </div>
      ) : null}
    </>
  );
}

function SpaceShareRows({ space, ...props }: { space: string } & Parameters<typeof ShareRows>[0]) {
  const allowed = useSpaceShares(space);
  if (allowed === undefined) return null;
  return allowed ? <ShareRows {...props} /> : <Blocked />;
}

export function SafeCodeDetail({ item, hidden, rotate }: { item: VaultItem; hidden: boolean; rotate: Rotate | undefined }) {
  const t = useT();
  const code = safeCodeOf(item.data);
  const space = spaceOf(item.owner);
  const usable = isValidSecret(code.secret);
  const [shown, setShown] = useState(false);
  const [asking, setAsking] = useState(false);
  const [rotated, setRotated] = useState(false);
  // Why the last try in this dialog failed; a failure of anything else is not the dialog's to show.
  const [failure, setFailure] = useState<unknown>(undefined);

  function ask(open: boolean) {
    setFailure(undefined);
    setAsking(open);
  }

  async function confirm() {
    if (!rotate) return;
    setFailure(undefined);
    try {
      await rotate.run();
    } catch (error) {
      // The dialog stays open and says why.
      setFailure(error);
      return;
    }
    setAsking(false);
    setRotated(true);
    // Those who scanned the old code need the new one. A space hands it to its members itself.
    if (space === null) setShown(true);
  }

  const share = { code, shown, onShown: setShown };
  return (
    <Card id="h-safe-code" title={t('detail.safeCode.title')}>
      {usable ? (
        <LiveRows code={code} />
      ) : (
        <div className="row">
          <p className="grow muted">{t('detail.safeCode.unreadable')}</p>
        </div>
      )}
      {hidden ? (
        <Blocked />
      ) : !usable ? null : space === null ? (
        <ShareRows {...share} />
      ) : (
        <SpaceShareRows space={space} {...share} />
      )}
      {code.rotatedAt !== undefined && code.rotatedAt > 0 && code.rotatedAt <= 8.64e15 ? (
        <div className="row">
          <p className="grow muted">{t('detail.safeCode.rotatedOn', { date: mediumDate(new Date(code.rotatedAt)) })}</p>
        </div>
      ) : null}
      {rotate && !hidden ? (
        <div className="row">
          <div className="grow">
            <Button onPress={() => ask(true)}>{t('detail.safeCode.rotate')}</Button>
            <p className="muted" role="status">
              {rotated ? t('detail.safeCode.rotated') : ''}
            </p>
          </div>
        </div>
      ) : null}
      {rotate ? (
        <ConfirmDialog
          isOpen={asking}
          onOpenChange={ask}
          title={t('detail.safeCode.rotateTitle')}
          confirmLabel={t('detail.safeCode.rotateConfirm')}
          onConfirm={() => void confirm()}
          pending={rotate.pending}
          {...(failure ? { error: <ErrorText error={failure} /> } : {})}
        >
          <p>{t(space === null ? 'detail.safeCode.rotateLocal' : 'detail.safeCode.rotateSpace', { name: code.name })}</p>
        </ConfirmDialog>
      ) : null}
    </Card>
  );
}
