// What a member is called where something is given to them or taken from them. Names are chosen by
// their own accounts, and one may choose another's: the address goes with it.
import type { useT } from '@/i18n';
import '@/i18n/account';
import type { MemberViewDto } from '@/api/spaces';

/**
 * What each member of a list is called, by id: their address and name, or where the server gives no
 * address, the name and the start of the account id. Two members who would still read the same get
 * the id too. The list is read once, since a space may hold thousands; an id it lacks is answered
 * with itself.
 */
export function memberChoices(t: ReturnType<typeof useT>, members: MemberViewDto[]): (user: string) => string {
  const numbered = (name: string, id: string) => t('space.members.choiceNumbered', { name, id: id.slice(0, 8) });
  const label = (m: MemberViewDto) => {
    if (m.erased) return t('space.members.erased', { id: m.user.slice(0, 8) });
    if (!m.email) return numbered(m.name || t('space.members.unknownAddress'), m.user);
    return m.name && m.name !== m.email ? t('space.members.choice', { email: m.email, name: m.name }) : m.email;
  };
  const listed = new Map(members.map((member) => [member.user, { member, own: label(member) }]));
  const alike = new Map<string, number>();
  for (const { own } of listed.values()) alike.set(own, (alike.get(own) ?? 0) + 1);
  return (user) => {
    const found = listed.get(user);
    if (!found) return user;
    const { member, own } = found;
    const shown = (alike.get(own) ?? 0) > 1 ? numbered(own, user) : own;
    if (member.addressWas === undefined) return shown;
    return t('space.members.choiceWas', { name: shown, was: member.addressWas || t('space.members.unknownAddress') });
  };
}
