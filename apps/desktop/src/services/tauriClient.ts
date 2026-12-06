export * from './client/types';
import {
  isTauriRuntime,
  type EventListener,
  type KeysmithClient,
  type TauriEventMap,
} from './client/types';
import { KeysmithTauriClient } from './client/tauriInvokeClient';

function createLazyPrototypeClient(): KeysmithClient {
  let instancePromise: Promise<KeysmithClient> | null = null;
  const load = (): Promise<KeysmithClient> => {
    if (!instancePromise) {
      instancePromise = import('./client/prototypeClient').then(
        (m) => new m.KeysmithPrototypeClient(),
      );
    }
    return instancePromise;
  };

  return new Proxy({} as KeysmithClient, {
    get(_target, prop) {
      if (prop === 'then') return undefined;
      if (prop === 'onEvent') {
        return <K extends keyof TauriEventMap>(event: K, listener: EventListener<K>) => {
          let disposed = false;
          let unlisten: (() => void) | null = null;
          void load().then((client) => {
            if (disposed) return;
            unlisten = client.onEvent(event, listener);
          });
          return () => {
            disposed = true;
            if (unlisten) {
              unlisten();
              unlisten = null;
            }
          };
        };
      }
      return async (...args: unknown[]) => {
        const client = await load();
        const fn = client[prop as keyof KeysmithClient] as (...a: unknown[]) => Promise<unknown>;
        return fn.apply(client, args);
      };
    },
  });
}

export const tauriClient: KeysmithClient = isTauriRuntime()
  ? new KeysmithTauriClient()
  : createLazyPrototypeClient();
