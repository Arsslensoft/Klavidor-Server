// The server refuses this browser's second device key, or the browser can't use it: the session is
// kept, and the person is told how to make new keys. Said above every page until a request signs.
import { useNavigate } from '@tanstack/react-router';
import { signOut } from '@/app/actions';
import { useProofState } from '@/app/proofState';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Icon } from '@/ui/Icon';
import '@/styles/tools.css';

export function DeviceKeyBanner() {
  const t = useT();
  const navigate = useNavigate();
  const state = useProofState();
  if (state === 'ok') return null;
  return (
    <div className="failover-banner" role="status">
      <Icon name="alert" />
      <p>{t(`deviceKey.${state}`)}</p>
      {/* A passing failure needs no new sign-in. */}
      {state === 'busy' ? null : (
        <Button size="small" onPress={() => void signOut().then(() => navigate({ to: '/sign-in' }))}>
          {t('deviceKey.signIn')}
        </Button>
      )}
    </div>
  );
}
