import { credentialSchema, type CredentialJson } from '@dovo/passkeys/protocol';
// Runs in the website's MAIN world. It receives public WebAuthn responses only.
(() => {
  if (window.top !== window) return;
  const marker = Symbol.for('dovo-pass:webauthn:v1');
  if (Reflect.get(navigator.credentials, marker)) return;
  Reflect.set(navigator.credentials, marker, true);
  const encode = (source: BufferSource): string => {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    return btoa(String.fromCharCode(...bytes))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  };
  const decode = (value: string): ArrayBuffer =>
    Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
      .buffer;
  const descriptor = (value: PublicKeyCredentialDescriptor) => ({ ...value, id: encode(value.id) });
  const object = (prototype: object, values: object) =>
    Object.defineProperties(
      Object.create(prototype),
      Object.fromEntries(
        Object.entries(values).map(([key, value]) => [
          key,
          { value, enumerable: true, configurable: true },
        ]),
      ),
    );
  function restore(json: CredentialJson): PublicKeyCredential {
    const raw = json.response;
    const attestation = 'attestationObject' in raw;
    const response = object(
      attestation
        ? AuthenticatorAttestationResponse.prototype
        : AuthenticatorAssertionResponse.prototype,
      {
        clientDataJSON: decode(raw.clientDataJSON),
        ...(attestation
          ? {
              attestationObject: decode(raw.attestationObject),
              getTransports: () => raw.transports ?? ['internal'],
              getAuthenticatorData: () =>
                raw.authenticatorData ? decode(raw.authenticatorData) : new ArrayBuffer(0),
              getPublicKey: () => (raw.publicKey ? decode(raw.publicKey) : null),
              getPublicKeyAlgorithm: () => raw.publicKeyAlgorithm ?? -7,
            }
          : {
              authenticatorData: decode(raw.authenticatorData),
              signature: decode(raw.signature),
              userHandle: raw.userHandle ? decode(raw.userHandle) : null,
            }),
      },
    );
    return object(PublicKeyCredential.prototype, {
      id: json.id,
      rawId: decode(json.rawId),
      type: 'public-key',
      response,
      authenticatorAttachment: json.authenticatorAttachment ?? 'platform',
      getClientExtensionResults: () => structuredClone(json.clientExtensionResults),
      toJSON: () => structuredClone(json),
    });
  }
  async function request(
    operation: 'create' | 'get',
    options: CredentialCreationOptions | CredentialRequestOptions,
  ): Promise<PublicKeyCredential> {
    if (options.signal?.aborted) throw new DOMException('The operation was aborted.', 'AbortError');
    if ('mediation' in options && options.mediation === 'conditional')
      throw new DOMException(
        'Dovo Pass currently requires an explicit passkey sign-in.',
        'NotSupportedError',
      );
    const pk = options.publicKey;
    if (!pk) throw new DOMException('Missing public-key options.', 'TypeError');
    // Copy only WebAuthn options; secrets never enter this world from the extension.
    const serialized =
      'user' in pk
        ? {
            ...pk,
            challenge: encode(pk.challenge),
            user: { ...pk.user, id: encode(pk.user.id) },
            ...(pk.excludeCredentials
              ? { excludeCredentials: pk.excludeCredentials.map(descriptor) }
              : {}),
          }
        : {
            ...pk,
            challenge: encode(pk.challenge),
            ...(pk.allowCredentials
              ? { allowCredentials: pk.allowCredentials.map(descriptor) }
              : {}),
          };
    const id = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      const cancel = () => {
        window.postMessage(
          { source: 'dovo-pass:request:v1', id, action: 'cancel' },
          location.origin,
        );
        finish(
          new DOMException(
            'The operation was aborted or expired.',
            options.signal?.aborted ? 'AbortError' : 'NotAllowedError',
          ),
        );
      };
      const timer = setTimeout(cancel, Math.min(120000, Math.max(1000, pk.timeout ?? 120000)));
      const receive = (event: MessageEvent<unknown>) => {
        if (
          event.source !== window ||
          event.origin !== location.origin ||
          !event.data ||
          typeof event.data !== 'object'
        )
          return;
        const data = event.data;
        if (
          !('source' in data) ||
          data.source !== 'dovo-pass:response:v1' ||
          !('id' in data) ||
          data.id !== id
        )
          return;
        if ('error' in data && typeof data.error === 'string')
          finish(new DOMException(data.error, 'NotAllowedError'));
        else if ('credential' in data) {
          try {
            // The page is not a security boundary. The extension validates this object before delivery.
            const json = credentialSchema.parse(data.credential);
            const value = restore(json);
            cleanup();
            resolve(value);
          } catch {
            finish(new DOMException('Invalid passkey response.', 'UnknownError'));
          }
        }
      };
      const cleanup = () => {
        clearTimeout(timer);
        window.removeEventListener('message', receive);
        options.signal?.removeEventListener('abort', cancel);
      };
      const finish = (error: Error) => {
        cleanup();
        reject(error);
      };
      window.addEventListener('message', receive);
      options.signal?.addEventListener('abort', cancel, { once: true });
      window.postMessage(
        { source: 'dovo-pass:request:v1', action: 'start', id, operation, options: serialized },
        location.origin,
      );
    });
  }
  const create = navigator.credentials.create.bind(navigator.credentials),
    get = navigator.credentials.get.bind(navigator.credentials);
  navigator.credentials.create = (options) =>
    options?.publicKey ? request('create', options) : create(options);
  navigator.credentials.get = (options) =>
    options?.publicKey ? request('get', options) : get(options);
})();
