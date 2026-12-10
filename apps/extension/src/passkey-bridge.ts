// Isolated world. Chrome supplies the trusted sender URL and document ID to the worker.
(() => {
  if (window.top !== window || Reflect.get(globalThis, '__dovoPassBridge')) return;
  Reflect.set(globalThis, '__dovoPassBridge', true);
  window.addEventListener('message', (event: MessageEvent<unknown>) => {
    if (
      event.source !== window ||
      event.origin !== location.origin ||
      !event.data ||
      typeof event.data !== 'object'
    )
      return;
    const value = event.data;
    if (
      !('source' in value) ||
      value.source !== 'dovo-pass:request:v1' ||
      !('id' in value) ||
      typeof value.id !== 'string' ||
      value.id.length > 100
    )
      return;
    if (!('action' in value)) return;
    if (value.action === 'cancel') {
      void chrome.runtime
        .sendMessage({ type: 'passkey-cancel', requestId: value.id })
        .catch(() => undefined);
    } else if (value.action === 'start' && 'operation' in value && 'options' in value) {
      void chrome.runtime
        .sendMessage({
          type: 'passkey-start',
          requestId: value.id,
          operation: value.operation,
          options: value.options,
        })
        .then((response: unknown) =>
          window.postMessage(
            {
              source: 'dovo-pass:response:v1',
              id: value.id,
              ...(response && typeof response === 'object'
                ? response
                : { error: 'Invalid extension response.' }),
            },
            location.origin,
          ),
        )
        .catch(() =>
          window.postMessage(
            {
              source: 'dovo-pass:response:v1',
              id: value.id,
              error: 'Dovo Pass disconnected. Try again.',
            },
            location.origin,
          ),
        );
    }
  });
})();
