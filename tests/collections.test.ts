import { describe, expect, it } from 'vitest';
import {
  itemSchema,
  inCollection,
  isActiveItem,
  parseTags,
  matchesTag,
  matchesItemSearch,
  type Item,
} from '../packages/core/src/index';
const item: Item = {
  id: '10ed0c15-cc91-4945-a057-1bd01846e8f8',
  kind: 'note',
  title: 'Passport',
  notes: '',
  fields: [],
  attachments: [],
  favorite: false,
  updatedAt: '2026-10-19T00:00:00.000Z',
};
const date = '2026-10-19T01:00:00.000Z';
describe('encrypted item collections and tags', () => {
  it('keeps legacy records valid and gives trash precedence over archive', () => {
    expect(itemSchema.parse(item)).toEqual(item);
    for (const [flags, collection] of [
      [{}, 'active'],
      [{ archivedAt: date }, 'archive'],
      [{ trashedAt: date }, 'trash'],
      [{ archivedAt: date, trashedAt: date }, 'trash'],
    ] as const) {
      const value = itemSchema.parse({ ...item, ...flags });
      expect(isActiveItem(value)).toBe(collection === 'active');
      for (const candidate of ['active', 'archive', 'trash'] as const)
        expect(inCollection(value, candidate)).toBe(candidate === collection);
    }
    expect(itemSchema.safeParse({ ...item, trashedAt: 'yesterday' }).success).toBe(false);
  });
  it('normalizes tag matching without searching secrets, deduplicates input and enforces bounds', () => {
    expect(parseTags(' Travel, Work, work, ,ＴＲＡＶＥＬ, 旅行 ')).toEqual([
      'ＴＲＡＶＥＬ',
      'work',
      '旅行',
    ]);
    const tagged = {
      ...item,
      tags: parseTags('Travel, Work'),
      fields: [{ id: 'p', label: 'Password', type: 'secret' as const, value: 'HIDDEN-PASSWORD' }],
    };
    expect(matchesTag(tagged, 'ＴＲＡＶＥＬ')).toBe(true);
    expect(matchesTag(tagged, 'other')).toBe(false);
    expect(matchesItemSearch(tagged, 'travel work')).toBe(true);
    expect(matchesItemSearch(tagged, 'HIDDEN-PASSWORD')).toBe(false);
    expect(() => parseTags('x'.repeat(51))).toThrow('50');
    expect(() => parseTags(Array.from({ length: 51 }, (_, i) => `tag${i}`).join(','))).toThrow(
      '50',
    );
    expect(itemSchema.safeParse({ ...item, tags: ['Travel', 'ＴＲＡＶＥＬ'] }).success).toBe(false);
  });
});
