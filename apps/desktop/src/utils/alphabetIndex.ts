import type { ItemSummary, SortBy } from '../types/domain';

export const MIN_INDEX_BAR_ITEMS = 12;

export const ALPHABET_LETTERS = [
  'A', 'B', 'C', 'D', 'E', 'F', 'G',
  'H', 'I', 'J', 'K', 'L', 'M', 'N',
  'O', 'P', 'Q', 'R', 'S', 'T', 'U',
  'V', 'W', 'X', 'Y', 'Z', '#',
] as const;

export type AlphabetLetter = (typeof ALPHABET_LETTERS)[number];

const PINYIN_BOUNDARIES: ReadonlyArray<readonly [Exclude<AlphabetLetter, '#'>, string]> = [
  ['A', '吖'],
  ['B', '八'],
  ['C', '嚓'],
  ['D', '哒'],
  ['E', '妸'],
  ['F', '发'],
  ['G', '旮'],
  ['H', '哈'],
  ['J', '丌'],
  ['K', '咔'],
  ['L', '垃'],
  ['M', '妈'],
  ['N', '拿'],
  ['O', '噢'],
  ['P', '趴'],
  ['Q', '七'],
  ['R', '然'],
  ['S', '撒'],
  ['T', '他'],
  ['W', '挖'],
  ['X', '夕'],
  ['Y', '丫'],
  ['Z', '匝'],
];

const pinyinCollator = new Intl.Collator('zh-Hans-CN-u-co-pinyin', {
  sensitivity: 'base',
  numeric: true,
});

const HAN_CHAR_RE = /\p{Script=Han}/u;
const ASCII_LETTER_RE = /^[A-Z]$/;

/**
 * Returns the A-Z or '#' index bucket for a title, supporting accented Latin
 * characters and Simplified Chinese Pinyin initials.
 */
export function getAlphabetLetter(title: string): AlphabetLetter {
  const trimmed = title.trim();
  if (!trimmed) return '#';

  const firstChar = Array.from(trimmed)[0];
  if (!firstChar) return '#';

  const asciiBase = firstChar
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toUpperCase();
  if (ASCII_LETTER_RE.test(asciiBase)) {
    return asciiBase as AlphabetLetter;
  }

  if (HAN_CHAR_RE.test(firstChar)) {
    if (pinyinCollator.compare(firstChar, PINYIN_BOUNDARIES[0][1]) < 0) {
      return '#';
    }
    for (let i = PINYIN_BOUNDARIES.length - 1; i >= 0; i -= 1) {
      const [letter, boundary] = PINYIN_BOUNDARIES[i];
      if (pinyinCollator.compare(firstChar, boundary) >= 0) {
        return letter;
      }
    }
  }

  return '#';
}

export function compareTitlesPinyin(a: string, b: string): number {
  const cmp = pinyinCollator.compare(a, b);
  if (cmp !== 0) return cmp;
  return a.localeCompare(b);
}

export type IndexedListRow =
  | {
      kind: 'header';
      letter: AlphabetLetter;
    }
  | {
      kind: 'item';
      item: ItemSummary;
      letter: AlphabetLetter;
      itemIndex: number;
    };

export interface AlphabetIndexResult {
  showIndexBar: boolean;
  letters: AlphabetLetter[];
  rows: IndexedListRow[];
  orderedItems: ItemSummary[];
  letterToRowIndex: Partial<Record<AlphabetLetter, number>>;
  itemIdToRowIndex: Record<string, number>;
}

function buildFlatResult(orderedItems: ItemSummary[]): AlphabetIndexResult {
  const rows: IndexedListRow[] = [];
  const itemIdToRowIndex: Record<string, number> = {};

  orderedItems.forEach((item, index) => {
    itemIdToRowIndex[item.id] = index;
    rows.push({
      kind: 'item',
      item,
      letter: getAlphabetLetter(item.title),
      itemIndex: index,
    });
  });

  return {
    showIndexBar: false,
    letters: [],
    rows,
    orderedItems,
    letterToRowIndex: {},
    itemIdToRowIndex,
  };
}

/**
 * Builds virtualized list rows and A-Z index metadata for the item list.
 * Section headers and the floating index bar are enabled only when sorting by
 * title without an active search query, with >= 12 items across > 1 letter group.
 */
export function buildAlphabetIndex(
  items: ItemSummary[],
  sortBy: SortBy,
  isSearching: boolean,
): AlphabetIndexResult {
  if (isSearching || (sortBy !== 'title_asc' && sortBy !== 'title_desc')) {
    return buildFlatResult(items);
  }

  const descending = sortBy === 'title_desc';
  const buckets = new Map<AlphabetLetter, ItemSummary[]>();

  for (const item of items) {
    const letter = getAlphabetLetter(item.title);
    const group = buckets.get(letter);
    if (group) {
      group.push(item);
    } else {
      buckets.set(letter, [item]);
    }
  }

  const letterOrder: AlphabetLetter[] = descending
    ? [...ALPHABET_LETTERS.slice(0, 26).reverse(), '#']
    : [...ALPHABET_LETTERS];

  const presentLetters = letterOrder.filter((letter) => buckets.has(letter));
  const orderedItems: ItemSummary[] = [];

  for (const letter of presentLetters) {
    const group = buckets.get(letter);
    if (!group) continue;
    group.sort((a, b) => {
      const cmp = descending
        ? compareTitlesPinyin(b.title, a.title)
        : compareTitlesPinyin(a.title, b.title);
      return cmp !== 0 ? cmp : a.id.localeCompare(b.id);
    });
    orderedItems.push(...group);
  }

  if (orderedItems.length < MIN_INDEX_BAR_ITEMS || presentLetters.length <= 1) {
    return buildFlatResult(orderedItems);
  }

  const rows: IndexedListRow[] = [];
  const letterToRowIndex: Partial<Record<AlphabetLetter, number>> = {};
  const itemIdToRowIndex: Record<string, number> = {};
  let itemIndex = 0;

  for (const letter of presentLetters) {
    const group = buckets.get(letter);
    if (!group || group.length === 0) continue;

    letterToRowIndex[letter] = rows.length;
    rows.push({ kind: 'header', letter });

    for (const item of group) {
      itemIdToRowIndex[item.id] = rows.length;
      rows.push({
        kind: 'item',
        item,
        letter,
        itemIndex,
      });
      itemIndex += 1;
    }
  }

  return {
    showIndexBar: true,
    letters: presentLetters,
    rows,
    orderedItems,
    letterToRowIndex,
    itemIdToRowIndex,
  };
}
