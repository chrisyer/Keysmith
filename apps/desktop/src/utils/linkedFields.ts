import type { ItemCategory, ItemDetail, ItemDraft, ItemField } from '../types/domain';

export type LinkedTargetKey =
  | 'loginUsername'
  | 'loginPassword'
  | 'cardHolder'
  | 'cardExpMonth'
  | 'cardExpYear'
  | 'cardCvv'
  | 'cardBrand'
  | 'cardNumber'
  | 'idTitle'
  | 'idMiddleName'
  | 'idAddress1'
  | 'idAddress2'
  | 'idAddress3'
  | 'idCity'
  | 'idState'
  | 'idPostalCode'
  | 'idCountry'
  | 'idCompany'
  | 'idEmail'
  | 'idPhone'
  | 'idSsn'
  | 'idUsername'
  | 'idPassport'
  | 'idLicense'
  | 'idFirstName'
  | 'idLastName'
  | 'idFullName';

export interface LinkedFieldOption {
  id: number;
  group: 'login' | 'credit_card' | 'identity';
  key: LinkedTargetKey;
  sensitive?: boolean;
}

export const LINKED_FIELD_OPTIONS: readonly LinkedFieldOption[] = [
  { id: 100, group: 'login', key: 'loginUsername' },
  { id: 101, group: 'login', key: 'loginPassword', sensitive: true },
  { id: 300, group: 'credit_card', key: 'cardHolder' },
  { id: 305, group: 'credit_card', key: 'cardNumber', sensitive: true },
  { id: 301, group: 'credit_card', key: 'cardExpMonth' },
  { id: 302, group: 'credit_card', key: 'cardExpYear' },
  { id: 303, group: 'credit_card', key: 'cardCvv', sensitive: true },
  { id: 304, group: 'credit_card', key: 'cardBrand' },
  { id: 400, group: 'identity', key: 'idTitle' },
  { id: 416, group: 'identity', key: 'idFirstName' },
  { id: 401, group: 'identity', key: 'idMiddleName' },
  { id: 417, group: 'identity', key: 'idLastName' },
  { id: 418, group: 'identity', key: 'idFullName' },
  { id: 413, group: 'identity', key: 'idUsername' },
  { id: 409, group: 'identity', key: 'idCompany' },
  { id: 410, group: 'identity', key: 'idEmail' },
  { id: 411, group: 'identity', key: 'idPhone' },
  { id: 402, group: 'identity', key: 'idAddress1' },
  { id: 403, group: 'identity', key: 'idAddress2' },
  { id: 404, group: 'identity', key: 'idAddress3' },
  { id: 405, group: 'identity', key: 'idCity' },
  { id: 406, group: 'identity', key: 'idState' },
  { id: 407, group: 'identity', key: 'idPostalCode' },
  { id: 408, group: 'identity', key: 'idCountry' },
  { id: 412, group: 'identity', key: 'idSsn', sensitive: true },
  { id: 414, group: 'identity', key: 'idPassport', sensitive: true },
  { id: 415, group: 'identity', key: 'idLicense', sensitive: true },
];

export function getLinkedFieldOptionsForCategory(category: ItemCategory): readonly LinkedFieldOption[] {
  if (category === 'login') {
    return LINKED_FIELD_OPTIONS.filter((o) => o.group === 'login');
  }
  if (category === 'credit_card') {
    return LINKED_FIELD_OPTIONS.filter((o) => o.group === 'credit_card');
  }
  if (category === 'identity' || category === 'passport' || category === 'driver_license') {
    return LINKED_FIELD_OPTIONS.filter((o) => o.group === 'identity');
  }
  return LINKED_FIELD_OPTIONS;
}

export function defaultLinkedIdForCategory(category: ItemCategory): number {
  if (category === 'credit_card') return 300;
  if (category === 'identity' || category === 'passport' || category === 'driver_license') return 410;
  return 100;
}

export function findLinkedFieldOption(linkedId?: number): LinkedFieldOption | undefined {
  if (linkedId === undefined) return undefined;
  return LINKED_FIELD_OPTIONS.find((o) => o.id === linkedId);
}

export function resolveLinkedFieldValue(
  item: Pick<ItemDetail | ItemDraft, 'sections'>,
  linkedId?: number,
): string {
  if (linkedId === undefined) return '';
  const allFields: ItemField[] = item.sections
    .flatMap((s) => s.fields)
    .filter((f) => f.fieldType !== 'linked');

  const byPurpose = (purpose: ItemField['purpose']): string =>
    allFields.find((f) => f.purpose === purpose && f.value.length > 0)?.value ?? '';

  const byMatch = (idPrefix: string, labels: string[]): string =>
    allFields.find((f) => {
      if (!f.value) return false;
      if (idPrefix && f.id.startsWith(idPrefix)) return true;
      const lower = f.label.trim().toLowerCase();
      return labels.some((pat) => lower === pat || lower.includes(pat));
    })?.value ?? '';

  switch (linkedId) {
    case 100:
      return byPurpose('username') || byMatch('f-user-', ['username', '用户名']);
    case 101:
      return byPurpose('password') || byMatch('f-pass-', ['password', '密码']);
    case 300:
      return byMatch('f-holder-', ['cardholder', '持卡人']);
    case 301: {
      const exp = byPurpose('card_expiry').trim();
      const parts = exp.includes('-') ? exp.split('-') : exp.includes('/') ? exp.split('/') : [];
      return exp.includes('-') ? (parts[1] ?? '').trim() : (parts[0] ?? '').trim();
    }
    case 302: {
      const exp = byPurpose('card_expiry').trim();
      const parts = exp.includes('-') ? exp.split('-') : exp.includes('/') ? exp.split('/') : [];
      return exp.includes('-') ? (parts[0] ?? '').trim() : (parts[1] ?? '').trim();
    }
    case 303:
      return byPurpose('card_cvv') || byMatch('f-cvv-', ['cvv', 'security code', '安全码']);
    case 304:
      return byMatch('f-brand-', ['brand', '卡组织']);
    case 305:
      return byPurpose('card_number') || byMatch('f-num-', ['card number', 'number', '卡号']);
    case 400:
      return byMatch('', ['称谓', 'title']);
    case 401:
      return byMatch('', ['中间名', 'middle name']);
    case 402:
      return (
        byMatch('f-ad-', ['地址', 'address 1', 'address1', 'address']) ||
        allFields.find((f) => f.fieldType === 'address' && f.value.length > 0)?.value ||
        ''
      );
    case 403:
      return byMatch('', ['地址2', 'address 2', 'address2']);
    case 404:
      return byMatch('', ['地址3', 'address 3', 'address3']);
    case 405:
      return byMatch('', ['城市', 'city']);
    case 406:
      return byMatch('', ['省', '州', 'state', 'province']);
    case 407:
      return byMatch('', ['邮编', '邮政编码', 'postal', 'zip']);
    case 408:
      return byMatch('', ['国家', 'country']);
    case 409:
      return byMatch('f-co-', ['公司', 'company']);
    case 410:
      return (
        byMatch('f-em-', ['邮箱', 'email']) ||
        allFields.find((f) => f.fieldType === 'email' && f.value.length > 0)?.value ||
        ''
      );
    case 411:
      return (
        byMatch('f-ph-', ['电话', '手机', 'phone']) ||
        allFields.find((f) => f.fieldType === 'phone' && f.value.length > 0)?.value ||
        ''
      );
    case 412:
      return byMatch('f-ssn-', ['身份证', '社保', 'ssn']);
    case 413:
      return byPurpose('username') || byMatch('f-user-', ['username', '用户名']);
    case 414:
      return byMatch('f-pp-', ['护照', 'passport']);
    case 415:
      return byMatch('f-lic-', ['驾照', 'license']);
    case 416:
      return byMatch('f-fn-', ['first name', '名']);
    case 417:
      return byMatch('f-ln-', ['last name', '姓']);
    case 418: {
      const explicit = byMatch('', ['姓名', 'full name']);
      if (explicit) return explicit;
      const fn = byMatch('f-fn-', ['first name', '名']).trim();
      const ln = byMatch('f-ln-', ['last name', '姓']).trim();
      return `${fn} ${ln}`.trim();
    }
    default:
      return '';
  }
}
