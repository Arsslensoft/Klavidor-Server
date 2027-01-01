// The forms' limits are for what a person types. A value a form opened with may be longer (the apps
// keep such values, such as a large key in a hidden field), and it is saved as it is while the person
// leaves it alone.
import type { FieldValues, Resolver } from 'react-hook-form';
import type { MessageId } from '@/i18n';

const TOO_LONG: MessageId = 'error.tooLong';

type Path = string[];

/** Every text a form opened with. */
function textsOf(value: unknown, into = new Set<string>()): Set<string> {
  if (typeof value === 'string') into.add(value);
  else if (Array.isArray(value)) for (const entry of value) textsOf(entry, into);
  else if (typeof value === 'object' && value !== null) for (const entry of Object.values(value)) textsOf(entry, into);
  return into;
}

/** Where a validation's errors say "too long". */
function tooLongPaths(node: unknown, path: Path = []): Path[] {
  if (typeof node !== 'object' || node === null) return [];
  const out: Path[] = (node as { message?: unknown }).message === TOO_LONG ? [path] : [];
  for (const [key, child] of Object.entries(node)) if (key !== 'ref') out.push(...tooLongPaths(child, [...path, key]));
  return out;
}

const valueAt = (root: unknown, path: Path): unknown =>
  path.reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], root);

/** `root` with `value` at `path`; what is not on the way stays the same object. */
function replaced(root: unknown, path: Path, value: unknown): unknown {
  const [head, ...rest] = path;
  if (head === undefined) return value;
  const copy = (Array.isArray(root) ? [...root] : { ...(root as object) }) as Record<string, unknown>;
  copy[head] = replaced(copy[head], rest, value);
  return copy;
}

/** A form's resolver that lets a text the form opened with be longer than the form takes. */
export function keepingResolver<I extends FieldValues, C, O>(check: Resolver<I, C, O>, opened: unknown): Resolver<I, C, O> {
  const texts = textsOf(opened);
  return async (values, context, options) => {
    const first = await check(values, context, options);
    const kept = tooLongPaths(first.errors).filter((path) => {
      const value = valueAt(values, path);
      return typeof value === 'string' && texts.has(value);
    });
    if (kept.length === 0) return first;
    // The rest is checked, and trimmed, with a short start of each in its place.
    let stood: unknown = values;
    for (const path of kept) stood = replaced(stood, path, (valueAt(values, path) as string).trim().slice(0, 16));
    const second = await check(stood as I, context, options);
    if (Object.keys(second.errors).length > 0) return second;
    let out: unknown = second.values;
    for (const path of kept) out = replaced(out, path, valueAt(values, path));
    return { values: out as O, errors: {} };
  };
}

/** The "too long" a refused Save said at `path` of a list's errors. */
export function tooLongAt(errors: unknown, ...path: Array<string | number>): MessageId | undefined {
  const node = valueAt(errors, path.map(String)) as { message?: unknown } | undefined;
  return node?.message === TOO_LONG ? TOO_LONG : undefined;
}
