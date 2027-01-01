// What a member is called where something is given to them or taken from them. Names are chosen by
// their own accounts, and one may choose another's: the address goes with it.
import type { useT } from '@/i18n';
import type { MemberViewDto } from './model';

/**
 * The member with this id: their address and name, or where the server gives no address, the name
 * and the start of the account id. Two members who would still read the same get the id too.
 */
export function memberChoice(t: ReturnType<typeof useT>, members: MemberViewDto[], user: string): string {
  const numbered = (name: string, id: string) => t('space.members.choiceNumbered', { name, id: id.slice(0, 8) });
  const label = (m: MemberViewDto) => {
    if (m.erased) return t('space.members.erased', { id: m.user.slice(0, 8) });
    if (!m.email) return numbered(m.name || t('space.members.unknownAddress'), m.user);
    return m.name && m.name !== m.email ? t('space.members.choice', { email: m.email, name: m.name }) : m.email;
  };
  const member = members.find((m) => m.user === user);
  if (!member) return user;
  const own = label(member);
  const shown = members.some((other) => other.user !== user && label(other) === own) ? numbered(own, user) : own;
  return member.addressWas ? t('space.members.choiceWas', { name: shown, was: member.addressWas }) : shown;
}
