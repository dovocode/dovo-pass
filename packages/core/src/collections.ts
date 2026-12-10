import { z } from 'zod';
import type { Item } from './schemas';

export const tagsSchema = z
  .array(z.string().trim().min(1).max(50))
  .max(50)
  .refine(
    (tags) => new Set(tags.map((tag) => tag.normalize('NFKC').toLowerCase())).size === tags.length,
    'Tags must be unique.',
  );
export type ItemCollection = 'active' | 'archive' | 'trash';
export function inCollection(item: Item, collection: ItemCollection): boolean {
  if (collection === 'trash') return !!item.trashedAt;
  if (collection === 'archive') return !!item.archivedAt && !item.trashedAt;
  return !item.archivedAt && !item.trashedAt;
}
export const isActiveItem = (item: Item): boolean => inCollection(item, 'active');
export const matchesTag = (item: Item, tag: string): boolean =>
  !tag ||
  (item.tags ?? []).some(
    (value) => value.normalize('NFKC').toLowerCase() === tag.normalize('NFKC').toLowerCase(),
  );
export function parseTags(value: string): string[] {
  const unique = new Map<string, string>();
  for (const tag of value
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean))
    unique.set(tag.normalize('NFKC').toLowerCase(), tag);
  const parsed = tagsSchema.safeParse([...unique.values()]);
  if (!parsed.success) throw new Error('Use at most 50 tags, with 1–50 characters per tag.');
  return parsed.data;
}
