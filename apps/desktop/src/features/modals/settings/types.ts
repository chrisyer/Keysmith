import type { MutableRefObject } from 'react';
import type { PlatformCapabilities } from '../../../types/domain';

export type SettingsTabId =
  | 'appearance'
  | 'security'
  | 'ssh'
  | 'browser'
  | 'import_export'
  | 'sync'
  | 'shortcuts'
  | 'about';

export interface SettingsPlatformInfo {
  platformCaps: PlatformCapabilities | null;
  isMacOs: boolean;
  isWindowsOs: boolean;
  isLinuxOs: boolean;
  supportsVibrancy: boolean;
}

export type EscapeInterceptorRef = MutableRefObject<(() => boolean) | null>;
