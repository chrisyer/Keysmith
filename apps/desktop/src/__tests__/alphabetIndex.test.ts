import { describe, expect, it } from 'vitest';
import type { ItemSummary } from '../types/domain';
import { buildAlphabetIndex, getAlphabetLetter } from '../utils/alphabetIndex';

function makeItem(id: string, title: string): ItemSummary {
  return {
    id,
    vaultId: 'vault-1',
    title,
    subtitle: 'user@example.com',
    category: 'login',
    tags: [],
    favorite: false,
    hasTotp: false,
    hasPasskey: false,
    hasPassword: true,
    updatedAt: '2026-11-29T00:00:00Z',
    issues: [],
  };
}

describe('getAlphabetLetter', () => {
  it('classifies ASCII, accented Latin, Chinese Pinyin, and non-letter titles', () => {
    expect(getAlphabetLetter('Apple')).toBe('A');
    expect(getAlphabetLetter('github')).toBe('G');
    expect(getAlphabetLetter('Éclair')).toBe('E');
    expect(getAlphabetLetter('阿里云')).toBe('A');
    expect(getAlphabetLetter('百度')).toBe('B');
    expect(getAlphabetLetter('豆瓣')).toBe('D');
    expect(getAlphabetLetter('饿了么')).toBe('E');
    expect(getAlphabetLetter('微信')).toBe('W');
    expect(getAlphabetLetter('知乎')).toBe('Z');
    expect(getAlphabetLetter('1Password')).toBe('#');
    expect(getAlphabetLetter('   ')).toBe('#');
    expect(getAlphabetLetter('★ Starred')).toBe('#');
  });
});

describe('buildAlphabetIndex', () => {
  const sampleItems = [
    makeItem('1', '微信'),
    makeItem('2', 'GitHub'),
    makeItem('3', '1Password'),
    makeItem('4', '阿里云'),
    makeItem('5', 'Apple'),
    makeItem('6', '百度'),
    makeItem('7', '豆瓣'),
    makeItem('8', 'Dropbox'),
    makeItem('9', 'Éclair'),
    makeItem('10', 'Linear'),
    makeItem('11', 'Notion'),
    makeItem('12', 'Vercel'),
  ];

  it('groups mixed Chinese and English items with section headers when sorted by title_asc', () => {
    const res = buildAlphabetIndex(sampleItems, 'title_asc', false);

    expect(res.showIndexBar).toBe(true);
    expect(res.letters).toEqual(['A', 'B', 'D', 'E', 'G', 'L', 'N', 'V', 'W', '#']);

    // Header indices point to the corresponding header rows
    expect(res.rows[res.letterToRowIndex.A!]?.kind).toBe('header');
    expect(res.rows[res.letterToRowIndex.W!]?.kind).toBe('header');
    expect(res.rows[res.letterToRowIndex['#']!]?.kind).toBe('header');

    // Total rows = 12 items + 10 headers
    expect(res.rows.length).toBe(22);
    expect(res.orderedItems.map((i) => i.title)).toEqual([
      '阿里云',
      'Apple',
      '百度',
      '豆瓣',
      'Dropbox',
      'Éclair',
      'GitHub',
      'Linear',
      'Notion',
      'Vercel',
      '微信',
      '1Password',
    ]);

    // itemIdToRowIndex resolves to exact item row positions
    expect(res.rows[res.itemIdToRowIndex['1']!]).toMatchObject({
      kind: 'item',
      letter: 'W',
    });
  });

  it('reverses alphabetical letters for title_desc while keeping # at the end', () => {
    const res = buildAlphabetIndex(sampleItems, 'title_desc', false);

    expect(res.showIndexBar).toBe(true);
    expect(res.letters).toEqual(['W', 'V', 'N', 'L', 'G', 'E', 'D', 'B', 'A', '#']);
    expect(res.orderedItems[0]?.title).toBe('微信');
    expect(res.orderedItems[res.orderedItems.length - 1]?.title).toBe('1Password');
  });

  it('hides index bar and headers when fewer than 12 items exist', () => {
    const res = buildAlphabetIndex(sampleItems.slice(0, 11), 'title_asc', false);

    expect(res.showIndexBar).toBe(false);
    expect(res.rows.every((r) => r.kind === 'item')).toBe(true);
    expect(res.rows.length).toBe(11);
  });

  it('hides index bar and headers when all items fall into a single letter bucket', () => {
    const sameBucket = Array.from({ length: 14 }, (_, idx) =>
      makeItem(`a-${idx}`, `Account ${idx}`),
    );
    const res = buildAlphabetIndex(sameBucket, 'title_asc', false);

    expect(res.showIndexBar).toBe(false);
    expect(res.rows.every((r) => r.kind === 'item')).toBe(true);
  });

  it('hides index bar and headers when sorting by updated_desc or created_desc', () => {
    const resUpdated = buildAlphabetIndex(sampleItems, 'updated_desc', false);
    const resCreated = buildAlphabetIndex(sampleItems, 'created_desc', false);

    expect(resUpdated.showIndexBar).toBe(false);
    expect(resUpdated.orderedItems.map((i) => i.id)).toEqual(sampleItems.map((i) => i.id));
    expect(resCreated.showIndexBar).toBe(false);
    expect(resCreated.orderedItems.map((i) => i.id)).toEqual(sampleItems.map((i) => i.id));
  });

  it('hides index bar and headers when actively searching', () => {
    const res = buildAlphabetIndex(sampleItems, 'title_asc', true);

    expect(res.showIndexBar).toBe(false);
    expect(res.rows.every((r) => r.kind === 'item')).toBe(true);
    expect(res.orderedItems.map((i) => i.id)).toEqual(sampleItems.map((i) => i.id));
  });
});
