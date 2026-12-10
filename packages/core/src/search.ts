import type { Item } from './schemas';

const normalize = (value: string) => value.normalize('NFKC').toLowerCase();

/** Searches only the supplied, already decrypted item. Never reads storage or the network. */
export function matchesItemSearch(item: Item, query: string): boolean {
  const terms = normalize(query).trim().split(/\s+/).filter(Boolean);
  const text = normalize(
    [
      item.title,
      item.notes,
      ...(item.tags ?? []),
      ...item.fields.flatMap((field) =>
        field.type === 'secret' ? [field.label] : [field.label, field.value],
      ),
      ...item.attachments.map((file) => file.name),
      ...(item.passkeys ?? []).flatMap((p) => [p.rpId, p.userName, p.userDisplayName]),
    ].join('\n'),
  );
  return terms.every((term) => text.includes(term));
}
