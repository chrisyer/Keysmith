importScripts('i18n.js');

const NMH_HOST = 'dev.keysmith.desktop';
const RPC_TIMEOUT_MS = 18000;
const NEVER_SAVE_KEY = 'neverSaveOrigins';
const TAKEOVER_BROWSER_PM_KEY = 'takeoverBrowserPasswordManager';

function t(key, vars) {
  return self.KeysmithI18n ? self.KeysmithI18n.t(key, vars) : key;
}

if (self.KeysmithI18n && typeof self.KeysmithI18n.onChange === 'function') {
  self.KeysmithI18n.onChange(() => {
    registerContextMenus();
  });
}

let nextRpcId = 1;
const PASSKEY_RELAY_TTL_MS = 120000;
const pendingPasskeyRelays = new Map();

function resolveTrustedSenderOrigin(sender) {
  const candidates = [sender?.origin, sender?.url, sender?.tab?.url];
  for (const candidate of candidates) {
    if (typeof candidate !== 'string' || !candidate.trim()) continue;
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.origin;
      }
    } catch {
      // Ignore malformed candidate URL
    }
  }
  return '';
}

function computeCrossOriginFlag(senderOrigin, tabUrl) {
  if (!senderOrigin || !tabUrl) return false;
  try {
    const tabOrigin = new URL(tabUrl).origin;
    return Boolean(tabOrigin && tabOrigin !== senderOrigin);
  } catch {
    return false;
  }
}

function pruneExpiredPasskeyRelays(now = Date.now()) {
  for (const [token, entry] of pendingPasskeyRelays.entries()) {
    if (!entry || now - entry.createdAt > PASSKEY_RELAY_TTL_MS) {
      pendingPasskeyRelays.delete(token);
    }
  }
}

function rpcRaw(method, params = {}, timeoutMs = RPC_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const id = nextRpcId;
    nextRpcId += 1;

    let port;
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          port?.disconnect();
        } catch {
          // Ignore disconnect errors
        }
        resolve({ connected: false, ok: false, error: t('errNmhTimeout') });
      }
    }, timeoutMs);

    try {
      port = chrome.runtime.connectNative(NMH_HOST);
    } catch (err) {
      clearTimeout(timer);
      resolve({
        connected: false,
        ok: false,
        error: err?.message || t('errNmhConnect')
      });
      return;
    }

    port.onMessage.addListener((msg) => {
      if (settled) return;
      if (!msg || (msg.id !== id && msg.id !== 0)) return;
      settled = true;
      clearTimeout(timer);
      try {
        port.disconnect();
      } catch {
        // Ignore disconnect errors
      }
      resolve({
        connected: true,
        ok: Boolean(msg.ok),
        result: msg.result,
        error: msg.error
      });
    });

    port.onDisconnect.addListener(() => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const lastErr = chrome.runtime.lastError?.message;
      resolve({
        connected: false,
        ok: false,
        error: lastErr || t('errNmhNotRunning')
      });
    });

    try {
      port.postMessage({ id, method, params });
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          connected: false,
          ok: false,
          error: err?.message || t('errNmhSend')
        });
      }
    }
  });
}

function isWebUrl(url) {
  return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
}

function isHostDisabled(rawUrl, disabledList) {
  if (!Array.isArray(disabledList) || disabledList.length === 0) return false;
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    return disabledList.some((entry) => {
      const d = String(entry || '')
        .trim()
        .toLowerCase()
        .replace(/^\.+/, '');
      return Boolean(d) && (host === d || host.endsWith('.' + d));
    });
  } catch {
    return false;
  }
}

async function setBadgeForTab(tabId, text, color) {
  if (!tabId || tabId < 0) return;
  try {
    await chrome.action.setBadgeText({ tabId, text: text || '' });
    if (text && color) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color });
    }
  } catch {
    // Tab might be closed
  }
}

async function refreshTabBadge(tabId, url) {
  if (!tabId || tabId < 0) return;
  if (!isWebUrl(url)) {
    await setBadgeForTab(tabId, '', null);
    try {
      await chrome.storage.session.remove(`tab:${tabId}`);
    } catch {
      // Ignore storage errors
    }
    return;
  }

  const st = await rpcRaw('status', {});
  if (!st.connected) {
    await setBadgeForTab(tabId, '!', '#6B7280');
    await chrome.storage.session.set({
      [`tab:${tabId}`]: { url, connected: false, status: 'Disconnected', count: 0 }
    });
    return;
  }

  const sessionStatus = st.result?.status || 'Locked';
  if (!st.ok || sessionStatus !== 'Unlocked') {
    await setBadgeForTab(tabId, '🔒', '#D97706');
    await chrome.storage.session.set({
      [`tab:${tabId}`]: { url, connected: true, status: sessionStatus, count: 0 }
    });
    return;
  }

  const matched = await rpcRaw('url_match', { url });
  const list = matched.ok && Array.isArray(matched.result) ? matched.result : [];
  const badgeText = list.length > 0 ? String(list.length > 99 ? '99+' : list.length) : '';
  await setBadgeForTab(tabId, badgeText, '#0572EC');
  try {
    await chrome.storage.session.set({
      [`tab:${tabId}`]: {
        url,
        connected: true,
        status: 'Unlocked',
        count: list.length,
        updatedAt: Date.now()
      }
    });
  } catch {
    // Ignore storage quota errors
  }
}

async function refreshActiveTabBadge() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id && tab.url) {
      await refreshTabBadge(tab.id, tab.url);
    }
  } catch {
    // Ignore query failures
  }
}

async function getNeverSaveOrigins() {
  try {
    const data = await chrome.storage.local.get(NEVER_SAVE_KEY);
    return Array.isArray(data[NEVER_SAVE_KEY]) ? data[NEVER_SAVE_KEY] : [];
  } catch {
    return [];
  }
}

async function addNeverSaveOrigin(origin) {
  if (!origin) return;
  const current = await getNeverSaveOrigins();
  if (!current.includes(origin)) {
    current.push(origin);
    await chrome.storage.local.set({ [NEVER_SAVE_KEY]: current });
  }
}

async function removeNeverSaveOrigin(origin) {
  if (!origin) return;
  const current = await getNeverSaveOrigins();
  const next = current.filter((item) => item !== origin);
  await chrome.storage.local.set({ [NEVER_SAVE_KEY]: next });
}

async function getSavedTakeoverPreference() {
  try {
    const data = await chrome.storage.local.get(TAKEOVER_BROWSER_PM_KEY);
    return data[TAKEOVER_BROWSER_PM_KEY] !== false;
  } catch {
    return true;
  }
}

function privacyGet(setting) {
  return new Promise((resolve) => {
    if (!setting) {
      resolve(null);
      return;
    }
    try {
      setting.get({}, (details) => {
        if (chrome.runtime.lastError) {
          resolve(null);
          return;
        }
        resolve(details || null);
      });
    } catch {
      resolve(null);
    }
  });
}

function privacySet(setting, value) {
  return new Promise((resolve) => {
    if (!setting) {
      resolve(false);
      return;
    }
    try {
      setting.set({ value, scope: 'regular' }, () => {
        resolve(!chrome.runtime.lastError);
      });
    } catch {
      resolve(false);
    }
  });
}

function privacyClear(setting) {
  return new Promise((resolve) => {
    if (!setting) {
      resolve(false);
      return;
    }
    try {
      setting.clear({ scope: 'regular' }, () => {
        resolve(!chrome.runtime.lastError);
      });
    } catch {
      resolve(false);
    }
  });
}

function getPrivacyServicesApi() {
  if (typeof browser !== 'undefined' && browser.privacy?.services) {
    return browser.privacy.services;
  }
  return chrome.privacy?.services || null;
}

async function applyBrowserPasswordManagerControl(enabled) {
  const services = getPrivacyServicesApi();
  const pwSetting = services?.passwordSavingEnabled;
  const cardSetting = services?.autofillCreditCardEnabled;
  if (!pwSetting) return;

  if (enabled) {
    await privacySet(pwSetting, false);
    if (cardSetting) {
      await privacySet(cardSetting, false);
    }
  } else {
    await privacyClear(pwSetting);
    if (cardSetting) {
      await privacyClear(cardSetting);
    }
  }
}

async function getBrowserPasswordManagerControlStatus() {
  const prefEnabled = await getSavedTakeoverPreference();
  const hasManifestPrivacy = Boolean(
    chrome.runtime?.getManifest?.()?.permissions?.includes('privacy')
  );
  const pwSetting = getPrivacyServicesApi()?.passwordSavingEnabled;
  if (!pwSetting) {
    return {
      supported: false,
      reason: hasManifestPrivacy ? 'api_unavailable' : 'manifest_needs_reload',
      enabled: false,
      prefEnabled,
      value: null,
      levelOfControl: 'not_controllable'
    };
  }
  const details = await privacyGet(pwSetting);
  const level = details?.levelOfControl || 'controllable_by_this_extension';
  const controlledBySelf = level === 'controlled_by_this_extension' && details?.value === false;
  return {
    supported: true,
    reason: null,
    enabled: controlledBySelf,
    prefEnabled,
    value: details?.value ?? null,
    levelOfControl: level
  };
}

async function syncSavedPrivacyControl() {
  const enabled = await getSavedTakeoverPreference();
  await applyBrowserPasswordManagerControl(enabled);
}

async function sendToTab(tabId, payload) {
  try {
    return await chrome.tabs.sendMessage(tabId, payload);
  } catch (err) {
    return { ok: false, error: err?.message || t('errInjectUnsupported') };
  }
}

async function showToastInTab(tabId, message, kind = 'info') {
  if (!tabId) return;
  await sendToTab(tabId, { type: 'SHOW_TOAST', message, kind });
}

async function autofillBestMatchOnTab(tab) {
  if (!tab?.id || !isWebUrl(tab.url)) {
    return { ok: false, error: t('toastTabUnsupported') };
  }
  const st = await rpcRaw('status', {});
  if (!st.connected) {
    await showToastInTab(tab.id, t('toastConnectDesktopFirst'), 'warn');
    return { ok: false, error: st.error };
  }
  if (!st.ok || st.result?.status !== 'Unlocked') {
    await showToastInTab(tab.id, t('toastUnlockDesktopFirst'), 'warn');
    return { ok: false, error: t('statusLocked') };
  }

  const matched = await rpcRaw('url_match', { url: tab.url });
  const list = matched.ok && Array.isArray(matched.result) ? matched.result : [];
  if (list.length === 0) {
    await showToastInTab(tab.id, t('toastNoSavedForSite'), 'info');
    return { ok: false, error: t('errNoMatchingItem') };
  }

  const item = list[0];
  if (item.reprompt) {
    await showToastInTab(tab.id, t('ddItemRepromptDesktop', { title: item.title || t('ddUnnamed') }), 'warn');
    return { ok: false, error: 'Reprompt protected' };
  }

  let totp = item.totp || '';
  if (!totp && item.hasTotp) {
    const tRes = await rpcRaw('totp', { idOrTitle: item.id });
    if (tRes.ok && tRes.result?.code) {
      totp = tRes.result.code;
    }
  }

  const autoCopyTotp = st.result?.autoCopyTotp !== false;
  const fillRes = await sendToTab(tab.id, {
    type: 'FILL_CREDENTIALS',
    username: item.username || '',
    password: item.password || '',
    totp,
    ssoProvider: item.ssoProvider || ''
  });
  if (fillRes?.ok) {
    if (fillRes.ssoClicked && item.ssoProvider) {
      await showToastInTab(tab.id, t('ddSsoTriggered', { provider: item.ssoProvider }), 'success');
    } else if (totp && autoCopyTotp) {
      await rpcRaw('clipboard_copy', {
        value: totp,
        label: `${item.title || t('ddUnnamed')} 2FA`,
        sensitive: true
      });
      await showToastInTab(tab.id, t('ddFilledWithTotp', { code: totp }), 'success');
    } else {
      await showToastInTab(tab.id, t('ddFilledItem', { title: item.title || t('ddUnnamed') }), 'success');
    }
  } else {
    await showToastInTab(tab.id, fillRes?.error || t('ddCouldNotFill'), 'warn');
  }
  return fillRes;
}

async function generateAndFillOnTab(tab) {
  if (!tab?.id || !isWebUrl(tab.url)) return;
  const gen = await rpcRaw('generate', {
    mode: 'password',
    length: 20,
    includeDigits: true,
    includeSymbols: true,
    excludeAmbiguous: true
  });
  if (!gen.connected || !gen.ok || !gen.result?.value) {
    await showToastInTab(tab.id, gen.error || t('toastGenFailedOpen'), 'warn');
    return;
  }
  const password = gen.result.value;
  await rpcRaw('clipboard_copy', { value: password, label: t('newGenPasswordLabel'), sensitive: true });
  const res = await sendToTab(tab.id, { type: 'FILL_GENERATED_PASSWORD', password });
  if (res?.ok) {
    await showToastInTab(tab.id, t('toastGenCopiedFilled'), 'success');
  } else {
    await showToastInTab(tab.id, t('toastGenCopiedOnly'), 'info');
  }
}

async function copyTotpForTab(tab) {
  if (!tab?.id || !isWebUrl(tab.url)) return;
  const matched = await rpcRaw('url_match', { url: tab.url });
  const list = matched.ok && Array.isArray(matched.result) ? matched.result : [];
  const totpItem = list.find((item) => item.hasTotp && !item.reprompt);
  if (!totpItem) {
    await showToastInTab(tab.id, t('toastNoTotpSite'), 'info');
    return;
  }
  const tRes = await rpcRaw('totp', { idOrTitle: totpItem.id });
  if (!tRes.ok || !tRes.result?.code) {
    await showToastInTab(tab.id, tRes.error || t('toastTotpError'), 'warn');
    return;
  }
  await rpcRaw('clipboard_copy', {
    value: tRes.result.code,
    label: `${totpItem.title} 2FA`,
    sensitive: true
  });
  await showToastInTab(tab.id, t('toastTotpCopied', { code: tRes.result.formattedCode || tRes.result.code }), 'success');
}

async function registerContextMenus() {
  if (!chrome.contextMenus) return;
  if (self.KeysmithI18n && typeof self.KeysmithI18n.ready === 'function') {
    await self.KeysmithI18n.ready();
  }
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'ks-root',
      title: 'Keysmith',
      contexts: ['page', 'editable']
    });
    chrome.contextMenus.create({
      id: 'ks-fill-login',
      parentId: 'ks-root',
      title: t('menuAutofillBest'),
      contexts: ['page', 'editable']
    });
    chrome.contextMenus.create({
      id: 'ks-gen-fill',
      parentId: 'ks-root',
      title: t('menuGenFill'),
      contexts: ['editable', 'page']
    });
    chrome.contextMenus.create({
      id: 'ks-copy-totp',
      parentId: 'ks-root',
      title: t('menuCopyTotp'),
      contexts: ['page', 'editable']
    });
    chrome.contextMenus.create({
      id: 'ks-sep',
      parentId: 'ks-root',
      type: 'separator',
      contexts: ['page', 'editable']
    });
    chrome.contextMenus.create({
      id: 'ks-open-app',
      parentId: 'ks-root',
      title: t('menuOpenDesktop'),
      contexts: ['page', 'editable']
    });
  });
}

chrome.runtime.onInstalled.addListener(() => {
  registerContextMenus();
  syncSavedPrivacyControl();
  refreshActiveTabBadge();
});

chrome.runtime.onStartup.addListener(() => {
  registerContextMenus();
  syncSavedPrivacyControl();
  refreshActiveTabBadge();
});

if (chrome.contextMenus) {
  chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (!tab) return;
    if (info.menuItemId === 'ks-fill-login') {
      autofillBestMatchOnTab(tab);
    } else if (info.menuItemId === 'ks-gen-fill') {
      generateAndFillOnTab(tab);
    } else if (info.menuItemId === 'ks-copy-totp') {
      copyTotpForTab(tab);
    } else if (info.menuItemId === 'ks-open-app') {
      rpcRaw('open_desktop', {});
    }
  });
}

if (chrome.commands) {
  chrome.commands.onCommand.addListener(async (command) => {
    if (command === 'autofill-login') {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab) {
        await autofillBestMatchOnTab(tab);
      }
    }
  });
}

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await refreshTabBadge(tabId, tab.url);
  } catch {
    // Ignore tab lookup failure
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' || changeInfo.url) {
    refreshTabBadge(tabId, changeInfo.url || tab.url);
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  try {
    await chrome.storage.session.remove(`tab:${tabId}`);
  } catch {
    // Ignore errors
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    switch (message?.type) {
      case 'STATUS': {
        const st = await rpcRaw('status', {});
        if (st.ok && st.result?.language && self.KeysmithI18n?.syncFromDesktop) {
          await self.KeysmithI18n.syncFromDesktop(st.result.language);
        }
        sendResponse(st);
        break;
      }
      case 'URL_MATCH': {
        sendResponse(await rpcRaw('url_match', { url: message.url || '' }));
        break;
      }
      case 'GET_PAGE_AUTOFILL_DATA': {
        const targetUrl = message.url || sender?.tab?.url || '';
        const st = await rpcRaw('status', {});
        if (st.ok && st.result?.language && self.KeysmithI18n?.syncFromDesktop) {
          await self.KeysmithI18n.syncFromDesktop(st.result.language);
        }
        if (!st.connected) {
          sendResponse({
            connected: false,
            status: 'Disconnected',
            matches: [],
            autoCopyTotp: true,
            siteAutofillDisabled: false
          });
          break;
        }
        const status = st.result?.status || 'Locked';
        const autoCopyTotp = st.result?.autoCopyTotp !== false;
        const siteAutofillDisabled = isHostDisabled(
          targetUrl,
          st.result?.disabledAutofillDomains
        );
        if (!st.ok || status !== 'Unlocked') {
          sendResponse({
            connected: true,
            status,
            matches: [],
            autoCopyTotp,
            siteAutofillDisabled
          });
          break;
        }
        const m = await rpcRaw('url_match', { url: targetUrl });
        const matches = m.ok && Array.isArray(m.result) ? m.result : [];
        sendResponse({
          connected: true,
          status: 'Unlocked',
          matches,
          autoCopyTotp,
          siteAutofillDisabled:
            siteAutofillDisabled || Boolean(matches[0]?.siteAutofillDisabled)
        });
        break;
      }
      case 'CARDS_AND_IDENTITIES': {
        sendResponse(await rpcRaw('cards_and_identities', {}));
        break;
      }
      case 'SEARCH': {
        sendResponse(await rpcRaw('list', { query: message.query || '' }));
        break;
      }
      case 'ITEM_GET': {
        sendResponse(
          await rpcRaw('get', {
            idOrTitle: message.itemId,
            verifyBiometric: Boolean(message.verifyBiometric)
          })
        );
        break;
      }
      case 'TOTP': {
        sendResponse(
          await rpcRaw('totp', {
            idOrTitle: message.itemId,
            verifyBiometric: Boolean(message.verifyBiometric)
          })
        );
        break;
      }
      case 'ITEM_UPDATE_QUICK': {
        const res = await rpcRaw('item_update_quick', {
          itemId: message.itemId || '',
          title: message.title,
          username: message.username,
          password: message.password,
          url: message.url,
          notes: message.notes,
          verifyBiometric: Boolean(message.verifyBiometric)
        });
        await refreshActiveTabBadge();
        sendResponse(res);
        break;
      }
      case 'ITEM_TRASH': {
        const res = await rpcRaw('item_trash', {
          itemId: message.itemId || '',
          verifyBiometric: Boolean(message.verifyBiometric)
        });
        await refreshActiveTabBadge();
        sendResponse(res);
        break;
      }
      case 'GENERATE': {
        sendResponse(await rpcRaw('generate', message.options || {}));
        break;
      }
      case 'GENERATE_MASKED_EMAIL': {
        sendResponse(
          await rpcRaw('generate_masked_email', {
            domain: message.domain || '',
            url: message.url || ''
          })
        );
        break;
      }
      case 'COPY_SECRET': {
        sendResponse(
          await rpcRaw('clipboard_copy', {
            value: message.value || '',
            label: message.label || t('labelBrowserExt'),
            sensitive: message.sensitive !== false
          })
        );
        break;
      }
      case 'OPEN_DESKTOP': {
        sendResponse(await rpcRaw('open_desktop', {}));
        break;
      }
      case 'UNLOCK_BIOMETRIC': {
        sendResponse(await rpcRaw('unlock_biometric', {}));
        break;
      }
      case 'FOCUS_DESKTOP_ITEM': {
        sendResponse(await rpcRaw('focus_item', { itemId: message.itemId || '' }));
        break;
      }
      case 'GET_PRIVACY_CONTROL': {
        sendResponse({ ok: true, ...(await getBrowserPasswordManagerControlStatus()) });
        break;
      }
      case 'SET_PRIVACY_CONTROL': {
        const enabled = Boolean(message.enabled);
        await chrome.storage.local.set({ [TAKEOVER_BROWSER_PM_KEY]: enabled });
        await applyBrowserPasswordManagerControl(enabled);
        sendResponse({ ok: true, ...(await getBrowserPasswordManagerControlStatus()) });
        break;
      }
      case 'NEVER_SAVE_LIST': {
        sendResponse({ ok: true, origins: await getNeverSaveOrigins() });
        break;
      }
      case 'NEVER_SAVE_REMOVE': {
        await removeNeverSaveOrigin(message.origin || '');
        sendResponse({ ok: true, origins: await getNeverSaveOrigins() });
        break;
      }
      case 'CHECK_LOGIN_SAVE': {
        const origin = message.origin || '';
        const neverList = await getNeverSaveOrigins();
        if (origin && neverList.includes(origin)) {
          sendResponse({ connected: true, ok: true, result: { shouldPrompt: false, reason: 'never_save' } });
          break;
        }
        const checkRes = await rpcRaw('check_login_save', {
          url: message.url || '',
          username: message.username || '',
          password: message.password || ''
        });
        if (checkRes?.ok && checkRes.result?.shouldPrompt && origin && message.password) {
          try {
            await chrome.storage.session.set({
              [`pendingSave:${origin}`]: {
                info: checkRes.result,
                creds: {
                  url: message.url || origin,
                  origin,
                  title: message.title || '',
                  username: message.username || '',
                  password: message.password
                },
                savedAt: Date.now()
              }
            });
          } catch {
            // Ignore session storage errors
          }
        }
        sendResponse(checkRes);
        break;
      }
      case 'SAVE_LOGIN': {
        const res = await rpcRaw('save_or_update_login', {
          url: message.url || '',
          title: message.title || '',
          username: message.username || '',
          password: message.password || '',
          itemId: message.itemId || undefined
        });
        if (res.ok && message.origin) {
          try {
            await chrome.storage.session.remove(`pendingSave:${message.origin}`);
          } catch {
            // Ignore
          }
        }
        await refreshActiveTabBadge();
        sendResponse(res);
        break;
      }
      case 'NEVER_SAVE_ORIGIN': {
        await addNeverSaveOrigin(message.origin || '');
        if (message.origin) {
          try {
            await chrome.storage.session.remove(`pendingSave:${message.origin}`);
            await chrome.storage.session.remove(`pendingSso:${message.origin}`);
          } catch {
            // Ignore
          }
        }
        sendResponse({ ok: true });
        break;
      }
      case 'RECORD_PENDING_SSO': {
        const origin = message.origin || '';
        const provider = (message.provider || '').trim();
        if (origin && provider) {
          const neverList = await getNeverSaveOrigins();
          if (!neverList.includes(origin)) {
            await chrome.storage.session.set({
              [`pendingSso:${origin}`]: {
                origin,
                url: message.url || origin,
                loginPath: message.loginPath || '/',
                provider,
                username: message.username || '',
                savedAt: Date.now()
              }
            });
          }
        }
        sendResponse({ ok: true });
        break;
      }
      case 'CHECK_PENDING_SSO': {
        const origin = message.origin || '';
        if (!origin) {
          sendResponse({ shouldPrompt: false });
          break;
        }
        const key = `pendingSso:${origin}`;
        const data = await chrome.storage.session.get(key);
        const entry = data[key];
        if (!entry || Date.now() - (entry.savedAt || 0) > 300000) {
          if (entry) await chrome.storage.session.remove(key);
          sendResponse({ shouldPrompt: false });
          break;
        }
        if (Date.now() - (entry.savedAt || 0) < 900) {
          sendResponse({ shouldPrompt: false, waiting: true });
          break;
        }
        const neverList = await getNeverSaveOrigins();
        if (neverList.includes(origin)) {
          await chrome.storage.session.remove(key);
          sendResponse({ shouldPrompt: false });
          break;
        }
        const check = await rpcRaw('check_sso_save', {
          url: entry.url || origin,
          provider: entry.provider
        });
        if (!check.ok || !check.result?.shouldPrompt) {
          if (check.ok && check.result?.reason === 'already_saved') {
            await chrome.storage.session.remove(key);
          }
          sendResponse({ shouldPrompt: false, reason: check.result?.reason });
          break;
        }
        sendResponse({
          shouldPrompt: true,
          info: check.result,
          entry
        });
        break;
      }
      case 'CLEAR_PENDING_SSO': {
        if (message.origin) {
          await chrome.storage.session.remove(`pendingSso:${message.origin}`);
        }
        sendResponse({ ok: true });
        break;
      }
      case 'SAVE_SSO_LOGIN': {
        const res = await rpcRaw('save_sso_login', {
          url: message.url || '',
          provider: message.provider || '',
          title: message.title || '',
          username: message.username || '',
          itemId: message.itemId || undefined
        });
        if (res.ok && message.origin) {
          try {
            await chrome.storage.session.remove(`pendingSso:${message.origin}`);
          } catch {
            // Ignore
          }
        }
        await refreshActiveTabBadge();
        sendResponse(res);
        break;
      }
      case 'PENDING_SAVE_SET': {
        if (message.origin && message.payload) {
          await chrome.storage.session.set({
            [`pendingSave:${message.origin}`]: {
              ...message.payload,
              savedAt: Date.now()
            }
          });
        }
        sendResponse({ ok: true });
        break;
      }
      case 'PENDING_SAVE_GET': {
        if (!message.origin) {
          sendResponse({ payload: null });
          break;
        }
        const key = `pendingSave:${message.origin}`;
        const data = await chrome.storage.session.get(key);
        const entry = data[key];
        if (!entry || Date.now() - (entry.savedAt || 0) > 30000) {
          await chrome.storage.session.remove(key);
          sendResponse({ payload: null });
          break;
        }
        sendResponse({ payload: entry });
        break;
      }
      case 'PENDING_SAVE_CLEAR': {
        if (message.origin) {
          await chrome.storage.session.remove(`pendingSave:${message.origin}`);
        }
        sendResponse({ ok: true });
        break;
      }
      case 'PASSKEY_LIST_FOR_RP': {
        const trustedOrigin = resolveTrustedSenderOrigin(sender);
        if (!trustedOrigin) {
          sendResponse({ connected: true, ok: false, error: 'Missing trusted sender origin' });
          break;
        }
        const tabUrl = typeof sender?.tab?.url === 'string' ? sender.tab.url : '';
        const listRes = await rpcRaw('passkey_list_for_rp', {
          rpId: message.rpId || '',
          rpIdExplicit: message.rpIdExplicit !== false,
          origin: trustedOrigin,
          tabUrl,
          allowCredentials: message.allowCredentials || [],
          excludeCredentials: message.excludeCredentials || []
        });
        if (listRes?.ok && listRes.result && typeof listRes.result === 'object') {
          listRes.result.origin = trustedOrigin;
          listRes.result.tabUrl = tabUrl;
        }
        sendResponse(listRes);
        break;
      }
      case 'PASSKEY_SHOW_TOP_MODAL': {
        if (!sender?.tab?.id) {
          sendResponse({ handled: false, fallback: true, _relayFailed: true });
          break;
        }
        const senderOrigin = resolveTrustedSenderOrigin(sender);
        if (!senderOrigin) {
          sendResponse({ handled: false, fallback: true, _relayFailed: true });
          break;
        }
        const tabUrl = typeof sender?.tab?.url === 'string' ? sender.tab.url : '';
        pruneExpiredPasskeyRelays();
        const relayToken = crypto.randomUUID();
        pendingPasskeyRelays.set(relayToken, {
          tabId: sender.tab.id,
          frameId: sender.frameId,
          origin: senderOrigin,
          tabUrl,
          crossOrigin: computeCrossOriginFlag(senderOrigin, tabUrl),
          createdAt: Date.now()
        });
        try {
          const reply = await new Promise((resolve) => {
            chrome.tabs.sendMessage(
              sender.tab.id,
              {
                type: 'PASSKEY_RENDER_MODAL',
                modalKind: message.modalKind,
                options: message.options,
                origin: senderOrigin,
                tabUrl,
                relayToken,
                info: message.info,
                passkeys: message.passkeys,
                listPayload: message.listPayload
              },
              { frameId: 0 },
              (resp) => {
                if (chrome.runtime.lastError) {
                  resolve({ handled: false, fallback: true, _relayFailed: true });
                  return;
                }
                resolve(resp || { handled: false, fallback: true, _relayFailed: true });
              }
            );
          });
          if (!reply || reply._relayFailed) {
            pendingPasskeyRelays.delete(relayToken);
          }
          sendResponse(reply);
        } catch {
          pendingPasskeyRelays.delete(relayToken);
          sendResponse({ handled: false, fallback: true, _relayFailed: true });
        }
        break;
      }
      case 'PASSKEY_CREATE': {
        let trustedOrigin = '';
        let tabUrl = '';
        let crossOrigin = false;
        if (message.relayToken) {
          pruneExpiredPasskeyRelays();
          const relay = pendingPasskeyRelays.get(message.relayToken);
          if (!relay || relay.tabId !== sender?.tab?.id || sender?.frameId !== 0) {
            sendResponse({ connected: true, ok: false, error: 'Invalid or expired Passkey relay token' });
            break;
          }
          pendingPasskeyRelays.delete(message.relayToken);
          trustedOrigin = relay.origin;
          tabUrl = relay.tabUrl;
          crossOrigin = relay.crossOrigin;
        } else {
          trustedOrigin = resolveTrustedSenderOrigin(sender);
          if (!trustedOrigin) {
            sendResponse({ connected: true, ok: false, error: 'Missing trusted sender origin' });
            break;
          }
          tabUrl = typeof sender?.tab?.url === 'string' ? sender.tab.url : '';
          crossOrigin = computeCrossOriginFlag(trustedOrigin, tabUrl);
        }
        const rawOptions =
          message.options && typeof message.options === 'object' ? message.options : {};
        const res = await rpcRaw(
          'passkey_create',
          {
            origin: trustedOrigin,
            tabUrl,
            crossOrigin,
            itemId: message.itemId || undefined,
            title: message.title || undefined,
            options: { ...rawOptions, crossOrigin }
          },
          35000
        );
        refreshActiveTabBadge();
        sendResponse(res);
        break;
      }
      case 'PASSKEY_ASSERT': {
        let trustedOrigin = '';
        let tabUrl = '';
        let crossOrigin = false;
        if (message.relayToken) {
          pruneExpiredPasskeyRelays();
          const relay = pendingPasskeyRelays.get(message.relayToken);
          if (!relay || relay.tabId !== sender?.tab?.id || sender?.frameId !== 0) {
            sendResponse({ connected: true, ok: false, error: 'Invalid or expired Passkey relay token' });
            break;
          }
          pendingPasskeyRelays.delete(message.relayToken);
          trustedOrigin = relay.origin;
          tabUrl = relay.tabUrl;
          crossOrigin = relay.crossOrigin;
        } else {
          trustedOrigin = resolveTrustedSenderOrigin(sender);
          if (!trustedOrigin) {
            sendResponse({ connected: true, ok: false, error: 'Missing trusted sender origin' });
            break;
          }
          tabUrl = typeof sender?.tab?.url === 'string' ? sender.tab.url : '';
          crossOrigin = computeCrossOriginFlag(trustedOrigin, tabUrl);
        }
        const rawOptions =
          message.options && typeof message.options === 'object' ? message.options : {};
        sendResponse(
          await rpcRaw(
            'passkey_assert',
            {
              origin: trustedOrigin,
              tabUrl,
              crossOrigin,
              itemId: message.itemId || '',
              credentialId: message.credentialId || '',
              verifyBiometric: Boolean(message.verifyBiometric),
              options: { ...rawOptions, crossOrigin }
            },
            35000
          )
        );
        break;
      }
      case 'FILL_ACTIVE_TAB': {
        if (!message.tabId) {
          sendResponse({ ok: false, error: t('errNoTargetTab') });
          break;
        }
        const fillRes = await sendToTab(message.tabId, {
          type: 'FILL_CREDENTIALS',
          username: message.username || '',
          password: message.password || '',
          totp: message.totp || '',
          ssoProvider: message.ssoProvider || ''
        });
        if (fillRes?.ok && message.totp) {
          const st = await rpcRaw('status', {});
          if (st.result?.autoCopyTotp !== false) {
            await rpcRaw('clipboard_copy', {
              value: message.totp,
              label: '2FA',
              sensitive: true
            });
          }
        }
        sendResponse(fillRes);
        break;
      }
      case 'FILL_GENERATED_ACTIVE_TAB': {
        if (!message.tabId) {
          sendResponse({ ok: false, error: t('errNoTargetTab') });
          break;
        }
        sendResponse(
          await sendToTab(message.tabId, {
            type: 'FILL_GENERATED_PASSWORD',
            password: message.password || ''
          })
        );
        break;
      }
      case 'FILL_USERNAME_ACTIVE_TAB': {
        if (!message.tabId) {
          sendResponse({ ok: false, error: t('errNoTargetTab') });
          break;
        }
        sendResponse(
          await sendToTab(message.tabId, {
            type: 'FILL_GENERATED_USERNAME',
            username: message.username || ''
          })
        );
        break;
      }
      case 'FILL_CARD_ACTIVE_TAB': {
        if (!message.tabId) {
          sendResponse({ ok: false, error: t('errNoTargetTab') });
          break;
        }
        sendResponse(
          await sendToTab(message.tabId, {
            type: 'FILL_CARD',
            card: message.card || {}
          })
        );
        break;
      }
      case 'FILL_IDENTITY_ACTIVE_TAB': {
        if (!message.tabId) {
          sendResponse({ ok: false, error: t('errNoTargetTab') });
          break;
        }
        sendResponse(
          await sendToTab(message.tabId, {
            type: 'FILL_IDENTITY',
            identity: message.identity || {}
          })
        );
        break;
      }
      case 'REFRESH_TAB_BADGE': {
        await refreshActiveTabBadge();
        sendResponse({ ok: true });
        break;
      }
      default:
        sendResponse({ ok: false, error: 'Unknown message type' });
    }
  })();
  return true;
});
