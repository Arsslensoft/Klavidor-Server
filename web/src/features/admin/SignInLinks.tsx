// An account's single sign-on links, listed and removed by an admin, and the removed ones allowed
// again. Both are writes like any other of the console: they take a fresh step-up.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Dialog, Heading, Modal, ModalOverlay } from 'react-aria-components';
import type { AdminUser } from '@/api/admin';
import { isApiError } from '@/api/errors';
import { mediumDate } from '@/features/vault/kinds';
import { useT } from '@/i18n';
import { Button } from '@/ui/Button';
import { Notice } from '@/ui/Notice';
import { admin } from './client';
import type { useReauth } from './reauth';
import { ErrorNotice } from './ui';

export function SignInLinks({
  user,
  guard,
  onClose,
}: {
  user: AdminUser;
  guard: ReturnType<typeof useReauth>['guard'];
  onClose: () => void;
}) {
  const t = useT();
  const queryClient = useQueryClient();
  const key = ['admin', 'sign-in-links', user.id];
  const links = useQuery({ queryKey: key, queryFn: () => admin.signInLinks(user.id), retry: false });
  const remove = useMutation({
    mutationFn: (linkId: string) => guard((token) => admin.removeSignInLink(user.id, linkId, token)),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: key }),
  });
  const allow = useMutation({
    mutationFn: (linkId: string) => guard((token) => admin.allowSignInLink(user.id, linkId, token)),
    // Read again either way: one allowed elsewhere meanwhile is gone from the list.
    onSettled: () => queryClient.invalidateQueries({ queryKey: key }),
  });
  const busy = remove.isPending || allow.isPending;
  const failure = remove.error ?? allow.error ?? links.error;
  const removed = links.data?.removed ?? [];
  return (
    <ModalOverlay
      isOpen
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      isDismissable={!busy}
      className="overlay"
    >
      <Modal>
        <Dialog className="dialog">
          <Heading slot="title">{t('admin.users.signInLinks.title', { who: user.name ?? user.email })}</Heading>
          {failure ? (
            isApiError(failure, 'last-way-in') ? (
              <Notice tone="error" live>
                <p>{t('admin.users.signInLinks.lastWayIn')}</p>
              </Notice>
            ) : (
              <ErrorNotice error={failure} />
            )
          ) : null}
          {links.isPending ? (
            <p role="status">{t('state.loading')}</p>
          ) : links.data && links.data.links.length === 0 ? (
            <p>{t('admin.users.signInLinks.none')}</p>
          ) : (
            links.data?.links.map((link) => (
              <div className="row" key={link.id}>
                <div className="grow">
                  <div>{t('admin.users.signInLinks.who', { email: link.email, provider: link.provider })}</div>
                  <div className="hint">
                    {t('admin.users.signInLinks.linked', { when: mediumDate(new Date(link.linkedAt)) })}
                  </div>
                </div>
                <Button
                  size="small"
                  variant="danger"
                  isDisabled={busy}
                  aria-label={t('admin.users.signInLinks.removeFor', { email: link.email, provider: link.provider })}
                  onPress={() => {
                    allow.reset();
                    remove.mutate(link.id);
                  }}
                >
                  {t('admin.users.signInLinks.remove')}
                </Button>
              </div>
            ))
          )}
          {removed.length > 0 ? (
            <>
              <p>{t('admin.users.signInLinks.removedTitle')}</p>
              <ul>
                {removed.map((link) => (
                  <li key={link.id}>
                    {t('admin.users.signInLinks.who', { email: link.email, provider: link.provider })}
                    {link.removedAt ? (
                      <span className="hint">
                        {' '}
                        {t('admin.users.signInLinks.removedOn', { when: mediumDate(new Date(link.removedAt)) })}
                      </span>
                    ) : null}{' '}
                    <Button
                      size="small"
                      isDisabled={busy}
                      aria-label={t('admin.users.signInLinks.allowFor', { email: link.email, provider: link.provider })}
                      onPress={() => {
                        remove.reset();
                        allow.mutate(link.id);
                      }}
                    >
                      {t('admin.users.signInLinks.allow')}
                    </Button>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
          <p className="hint">{t('admin.users.signInLinks.note')}</p>
          <div className="actions">
            <Button isDisabled={busy} onPress={onClose}>
              {t('admin.users.signInLinks.close')}
            </Button>
          </div>
        </Dialog>
      </Modal>
    </ModalOverlay>
  );
}
