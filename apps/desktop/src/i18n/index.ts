import { useEffect, useSyncExternalStore } from 'react';
import { useUiStore } from '../stores/uiStore';
import type { LanguageMode } from '../types/domain';
import { en } from './en';

export type Locale = 'en' | 'zh-CN' | 'zh-TW' | 'ja' | 'ko' | 'de' | 'fr' | 'es';
export type { LanguageMode };

export type DeepString<T> = {
  readonly [K in keyof T]: T[K] extends string ? string : DeepString<T[K]>;
};
export type Dictionary = DeepString<typeof en>;

export const SUPPORTED_LOCALES: Array<{ id: Locale; label: string }> = [
  { id: 'en', label: 'English' },
  { id: 'zh-CN', label: '简体中文' },
  { id: 'zh-TW', label: '繁體中文' },
  { id: 'ja', label: '日本語' },
  { id: 'ko', label: '한국어' },
  { id: 'de', label: 'Deutsch' },
  { id: 'fr', label: 'Français' },
  { id: 'es', label: 'Español' },
];

const LOCALE_SET = new Set<string>(SUPPORTED_LOCALES.map((l) => l.id));

const LOADED_DICTIONARIES: Partial<Record<Locale, Dictionary>> = {
  en,
};

const LOCALE_LOADERS: Record<Exclude<Locale, 'en'>, () => Promise<Dictionary>> = {
  'zh-CN': () => import('./zh-CN').then((m) => m.zhCN),
  'zh-TW': () => import('./zh-TW').then((m) => m.zhTW),
  ja: () => import('./ja').then((m) => m.ja),
  ko: () => import('./ko').then((m) => m.ko),
  de: () => import('./de').then((m) => m.de),
  fr: () => import('./fr').then((m) => m.fr),
  es: () => import('./es').then((m) => m.es),
};

const INFLIGHT_LOADS = new Map<Locale, Promise<Dictionary>>();
const I18N_LISTENERS = new Set<() => void>();
let i18nRevision = 0;

function subscribeI18n(listener: () => void): () => void {
  I18N_LISTENERS.add(listener);
  return () => {
    I18N_LISTENERS.delete(listener);
  };
}

function getI18nRevision(): number {
  return i18nRevision;
}

export async function ensureLocaleLoaded(locale: Locale): Promise<Dictionary> {
  const cached = LOADED_DICTIONARIES[locale];
  if (cached) return cached;
  const inflight = INFLIGHT_LOADS.get(locale);
  if (inflight) return inflight;

  const loader = locale === 'en' ? async () => en : LOCALE_LOADERS[locale];
  const promise = loader()
    .then((dict) => {
      LOADED_DICTIONARIES[locale] = dict;
      INFLIGHT_LOADS.delete(locale);
      i18nRevision += 1;
      for (const listener of I18N_LISTENERS) {
        listener();
      }
      return dict;
    })
    .catch((err) => {
      INFLIGHT_LOADS.delete(locale);
      throw err;
    });

  INFLIGHT_LOADS.set(locale, promise);
  return promise;
}

export async function loadAllLocales(): Promise<void> {
  await Promise.all(SUPPORTED_LOCALES.map((entry) => ensureLocaleLoaded(entry.id)));
}

const LANG_STORAGE_KEY = 'keysmith:language';

export function isValidLanguageMode(value: string | null | undefined): value is LanguageMode {
  return value === 'system' || (typeof value === 'string' && LOCALE_SET.has(value));
}

export function readStoredLanguage(): LanguageMode {
  try {
    const v = localStorage.getItem(LANG_STORAGE_KEY);
    if (isValidLanguageMode(v)) return v;
  } catch {
    // ignore
  }
  return 'en';
}

export function writeStoredLanguage(mode: LanguageMode): void {
  try {
    localStorage.setItem(LANG_STORAGE_KEY, mode);
  } catch {
    // ignore
  }
}

export function resolveLocale(mode: LanguageMode): Locale {
  if (mode !== 'system' && LOCALE_SET.has(mode)) {
    return mode as Locale;
  }
  if (typeof navigator !== 'undefined') {
    const lang = (navigator.language || '').toLowerCase();
    if (lang.startsWith('zh-tw') || lang.startsWith('zh-hk') || lang.startsWith('zh-hant')) {
      return 'zh-TW';
    }
    if (lang.startsWith('zh')) return 'zh-CN';
    if (lang.startsWith('ja')) return 'ja';
    if (lang.startsWith('ko')) return 'ko';
    if (lang.startsWith('de')) return 'de';
    if (lang.startsWith('fr')) return 'fr';
    if (lang.startsWith('es')) return 'es';
  }
  return 'en';
}

export function getDictionary(locale: Locale): Dictionary {
  return LOADED_DICTIONARIES[locale] ?? en;
}

export function getIntlLocale(locale: Locale): string {
  switch (locale) {
    case 'zh-CN':
      return 'zh-CN';
    case 'zh-TW':
      return 'zh-TW';
    case 'ja':
      return 'ja-JP';
    case 'ko':
      return 'ko-KR';
    case 'de':
      return 'de-DE';
    case 'fr':
      return 'fr-FR';
    case 'es':
      return 'es-ES';
    default:
      return 'en-US';
  }
}

export function formatMessage(template: string, vars?: Record<string, string | number>): string {
  if (!vars) return template;
  return template.replace(/\{(\w+)\}/g, (_, k: string) =>
    vars[k] !== undefined ? String(vars[k]) : `{${k}}`,
  );
}

/**
 * Translates canonical built-in field labels produced by Rust core cipher decoding
 * (`crates/keysmith-core/src/domain/codec.rs`) into the active UI language at render time,
 * leaving user-created custom field labels untouched.
 */
export function localizeBuiltinFieldLabel(
  label: string,
  dict: Dictionary,
  purpose?: string,
): string {
  const trimmed = label.trim();
  if (!trimmed) {
    if (purpose === 'username') return dict.templates.fields.username;
    if (purpose === 'password') return dict.templates.fields.password;
    if (purpose === 'totp') return dict.templates.fields.oneTimePassword;
    return label;
  }

  switch (trimmed.toLowerCase()) {
    case '用户名':
    case 'username':
      return dict.templates.fields.username;
    case '密码':
    case 'password':
      return dict.templates.fields.password;
    case '一次性密码':
    case '一次性验证码':
    case 'one-time password':
    case 'totp':
      return dict.templates.fields.oneTimePassword;
    case '持卡人':
    case '持卡人姓名':
    case 'cardholder name':
      return dict.templates.fields.cardholderName;
    case '卡号':
    case 'card number':
      return dict.templates.fields.cardNumber;
    case '有效期':
    case 'expiration':
      return dict.templates.fields.expiration;
    case '安全码 cvv':
    case '安全码':
    case 'security code (cvv)':
      return dict.templates.fields.securityCodeCvv;
    case '卡组织':
    case 'card type':
      return dict.templates.fields.cardType;
    case '名':
    case 'first name':
      return dict.templates.fields.firstName;
    case '姓':
    case 'last name':
      return dict.templates.fields.lastName;
    case '公司':
    case 'company':
    case 'company / title':
      return dict.templates.fields.companyTitle;
    case '邮箱':
    case 'email':
      return dict.templates.fields.email;
    case '电话':
    case 'phone':
      return dict.templates.fields.phone;
    case '地址':
    case 'address':
      return dict.templates.fields.address;
    case '身份证/社保号':
    case 'national id / ssn':
      return dict.templates.fields.nationalIdSsn;
    case '护照号':
    case 'passport number':
      return dict.templates.fields.passportNumber;
    case '驾照号':
    case 'license number':
      return dict.templates.fields.licenseNumber;
    default:
      return label;
  }
}

/**
 * Translates canonical built-in section titles produced by Rust core cipher decoding
 * into the active UI language at render time, leaving custom section titles untouched.
 */
export function localizeBuiltinSectionTitle(title: string, dict: Dictionary): string {
  const trimmed = title.trim();
  switch (trimmed.toLowerCase()) {
    case '自定义字段':
    case 'custom fields':
      return dict.detail.customFields;
    case '联系方式':
    case 'contact information':
      return dict.templates.sections.contactInfo;
    case '证件号码':
    case 'identification':
      return dict.templates.sections.identification;
    case '卡片信息':
    case 'billing & bank':
      return dict.templates.sections.billingBank;
    default:
      return title;
  }
}

export function useI18n() {
  useSyncExternalStore(subscribeI18n, getI18nRevision, getI18nRevision);
  const languageMode = useUiStore((s) => s.languageMode);
  const setLanguageMode = useUiStore((s) => s.setLanguageMode);
  const locale = resolveLocale(languageMode);

  useEffect(() => {
    if (!LOADED_DICTIONARIES[locale]) {
      void ensureLocaleLoaded(locale);
    }
  }, [locale]);

  const dict = getDictionary(locale);
  if (typeof document !== 'undefined' && document.documentElement.lang !== locale) {
    document.documentElement.lang = locale;
  }
  return {
    languageMode,
    setLanguageMode,
    locale,
    dict,
    fmt: formatMessage,
  };
}
