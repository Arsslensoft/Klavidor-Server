/** IPv4 or IPv6, with a prefix length or without one. */
const ADDRESS =
  /^(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3}))(?:\/\d{1,3})?$/i;

/** The server's word for where a request came from, in plain form; '' where it is no address. */
export function shownNetwork(ip: string): string {
  return ADDRESS.test(ip) ? plainNetwork(ip) : '';
}

/** A network address the server cut to its first parts, in plain form: `203.0.113.0/24` is `203.0.113.x`. */
export function plainNetwork(ip: string): string {
  const v4 = /^(\d+\.\d+\.\d+)\.0\/24$/.exec(ip);
  if (v4) return `${v4[1]}.x`;
  const v6 = /^([0-9a-f:]+?)::\/48$/i.exec(ip);
  return v6 ? `${v6[1]}:x` : ip;
}
