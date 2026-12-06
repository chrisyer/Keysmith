import {
  Calendar,
  Check,
  Clock,
  Globe,
  KeyRound,
  Link2,
  Lock,
  Mail,
  Phone,
  ShieldAlert,
  Type,
  User,
} from 'lucide-react';
import type { HTMLAttributes, HTMLInputTypeAttribute, MouseEvent, ReactNode } from 'react';
import type { Dictionary } from '../../i18n';
import type { FieldPurpose, FieldType, ItemDraft, ItemField, UrlMatchRule } from '../../types/domain';

export const ICON_COLOR_PRESETS = [
  '#0572EC',
  '#7C3AED',
  '#0D9488',
  '#16A34A',
  '#D97706',
  '#E11D48',
  '#4F46E5',
  '#475569',
];

export const FIELD_TYPE_ORDER: FieldType[] = [
  'text',
  'password',
  'totp',
  'boolean',
  'linked',
  'email',
  'url',
  'date',
  'month_year',
  'phone',
  'number',
  'multiline',
  'ssh_public_key',
  'ssh_private_key',
];

export const URL_RULE_ORDER: UrlMatchRule[] = ['domain', 'host', 'starts_with', 'exact', 'never'];

export interface CommonFieldPreset {
  id: string;
  label: string;
  fieldType: FieldType;
  sensitive: boolean;
  purpose?: FieldPurpose;
  icon: ReactNode;
}

export function defaultLabelForFieldType(ft: FieldType, dict: Dictionary): string {
  if (ft === 'totp') return dict.editor.presetTotp;
  if (ft === 'password') return dict.templates.fields.password;
  if (ft === 'url') return dict.templates.urls.website;
  return dict.editor.fieldTypes[ft as keyof typeof dict.editor.fieldTypes] ?? ft;
}

export function getCommonFieldPresets(dict: Dictionary): CommonFieldPreset[] {
  return [
    {
      id: 'totp',
      label: dict.editor.presetTotp,
      fieldType: 'totp',
      sensitive: true,
      purpose: 'totp',
      icon: <Clock size={13} className="text-[var(--accent-primary)] shrink-0" />,
    },
    {
      id: 'password',
      label: dict.templates.fields.password,
      fieldType: 'password',
      sensitive: true,
      purpose: 'password',
      icon: <KeyRound size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'username',
      label: dict.templates.fields.username,
      fieldType: 'text',
      sensitive: false,
      purpose: 'username',
      icon: <User size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'email',
      label: dict.templates.fields.email,
      fieldType: 'email',
      sensitive: false,
      icon: <Mail size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'phone',
      label: dict.templates.fields.phone,
      fieldType: 'phone',
      sensitive: false,
      icon: <Phone size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'recovery_codes',
      label: dict.editor.presetRecoveryCodes,
      fieldType: 'multiline',
      sensitive: true,
      purpose: 'recovery_codes',
      icon: <ShieldAlert size={13} className="text-[var(--status-warning)] shrink-0" />,
    },
    {
      id: 'pin',
      label: dict.editor.presetPin,
      fieldType: 'password',
      sensitive: true,
      purpose: 'pin',
      icon: <Lock size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'url',
      label: dict.templates.urls.website,
      fieldType: 'url',
      sensitive: false,
      icon: <Globe size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'date',
      label: dict.editor.fieldTypes.date,
      fieldType: 'date',
      sensitive: false,
      icon: <Calendar size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'boolean',
      label: dict.editor.fieldTypes.boolean,
      fieldType: 'boolean',
      sensitive: false,
      icon: <Check size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'linked',
      label: dict.editor.fieldTypes.linked,
      fieldType: 'linked',
      sensitive: false,
      icon: <Link2 size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
    {
      id: 'custom_text',
      label: dict.editor.customFieldOption,
      fieldType: 'text',
      sensitive: false,
      icon: <Type size={13} className="text-[var(--text-secondary)] shrink-0" />,
    },
  ];
}

export const SINGLETON_PRESET_IDS = new Set(['username', 'password', 'totp']);

export function hasExistingSingletonPreset(draft: ItemDraft, presetId: string): boolean {
  if (!SINGLETON_PRESET_IDS.has(presetId)) return false;
  const allFields = draft.sections.flatMap((s) => s.fields);
  if (presetId === 'username') return allFields.some((f) => f.purpose === 'username');
  if (presetId === 'password') {
    return allFields.some((f) => f.purpose === 'password' || f.fieldType === 'password');
  }
  if (presetId === 'totp') {
    return allFields.some((f) => f.purpose === 'totp' || f.fieldType === 'totp');
  }
  return false;
}

export function resolveInputProps(
  field: ItemField,
  isRevealed: boolean,
): { type: HTMLInputTypeAttribute; inputMode?: HTMLAttributes<HTMLInputElement>['inputMode'] } {
  if (field.fieldType === 'password' || (field.sensitive && field.fieldType !== 'totp')) {
    return { type: isRevealed ? 'text' : 'password' };
  }
  switch (field.fieldType) {
    case 'email':
      return { type: 'email', inputMode: 'email' };
    case 'url':
      return { type: 'url', inputMode: 'url' };
    case 'phone':
      return { type: 'tel', inputMode: 'tel' };
    case 'number':
      return { type: 'text', inputMode: 'decimal' };
    case 'date':
      return !field.value || /^\d{4}-\d{2}-\d{2}$/.test(field.value)
        ? { type: 'date' }
        : { type: 'text' };
    default:
      return { type: 'text' };
  }
}

export function focusRowValueInput(e: MouseEvent<HTMLDivElement>): void {
  if (e.target instanceof Element && e.target.closest('input, textarea, select, button, label, a')) {
    return;
  }
  e.currentTarget.querySelector<HTMLElement>('[data-field-value-input="true"]')?.focus();
}
