// Offers a page's passkey requests to locket before the browser handles them.
//
// Runs in the page's own world, because `navigator.credentials` can only be
// replaced there. That makes this code the page's to read and to tamper with,
// so it holds no authority: it passes on what the page asked for and hands
// back a finished answer. The page's origin is added in the background script,
// from the browser, and a page that skips all this and posts the messages
// itself can ask for nothing it could not ask for here.
//
// Everything locket does not answer — no passkey for the site, a locked
// vault, a refusal, a security key asked for by name — goes to the browser's
// own implementation, as if this script were not here.

(() => {
  const container = navigator.credentials;
  if (!container || !window.PublicKeyCredential) return;
  const native = {
    create: container.create.bind(container),
    get: container.get.bind(container),
  };

  const encode = (source) => {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const decode = (text) =>
    Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))
      .buffer;

  let last = 0;
  const waiting = new Map();
  window.addEventListener("message", (event) => {
    if (event.source !== window || event.data?.locketPasskey !== "answer") return;
    waiting.get(event.data.id)?.(event.data.result);
    waiting.delete(event.data.id);
  });
  const ask = (kind, request) =>
    new Promise((resolve) => {
      const id = ++last;
      waiting.set(id, resolve);
      window.postMessage({ locketPasskey: "ask", id, kind, request }, location.origin);
    });

  // Like `ask`, but gives up when the page does.
  const askUnlessAborted = (kind, request, signal) => {
    signal?.throwIfAborted();
    if (!signal) return ask(kind, request);
    return new Promise((resolve, reject) => {
      const abort = () => reject(signal.reason);
      signal.addEventListener("abort", abort, { once: true });
      ask(kind, request).then((result) => {
        signal.removeEventListener("abort", abort);
        resolve(result);
      });
    });
  };

  // An object the page cannot tell from the browser's by `instanceof`, with
  // its own values in front of the prototype's getters, which would throw.
  const make = (type, values) =>
    Object.create(
      type.prototype,
      Object.fromEntries(
        Object.entries(values).map(([name, value]) => [name, { value, enumerable: true }])
      )
    );

  const credential = (answer, response, responseJSON, extensions) =>
    make(PublicKeyCredential, {
      id: answer.credential_id,
      rawId: decode(answer.credential_id),
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({ ...extensions }),
      toJSON: () => ({
        id: answer.credential_id,
        rawId: answer.credential_id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: responseJSON,
        clientExtensionResults: { ...extensions },
      }),
    });

  const ES256 = -7;
  const created = (answer, extensions) =>
    credential(
      answer,
      make(AuthenticatorAttestationResponse, {
        clientDataJSON: decode(answer.client_data),
        attestationObject: decode(answer.attestation_object),
        getAuthenticatorData: () => decode(answer.authenticator_data),
        getPublicKey: () => decode(answer.public_key),
        getPublicKeyAlgorithm: () => ES256,
        getTransports: () => ["internal"],
      }),
      {
        clientDataJSON: answer.client_data,
        attestationObject: answer.attestation_object,
        authenticatorData: answer.authenticator_data,
        publicKey: answer.public_key,
        publicKeyAlgorithm: ES256,
        transports: ["internal"],
      },
      extensions
    );

  const asserted = (answer) =>
    credential(
      answer,
      make(AuthenticatorAssertionResponse, {
        clientDataJSON: decode(answer.client_data),
        authenticatorData: decode(answer.authenticator_data),
        signature: decode(answer.signature),
        userHandle: decode(answer.user_handle),
      }),
      {
        clientDataJSON: answer.client_data,
        authenticatorData: answer.authenticator_data,
        signature: answer.signature,
        userHandle: answer.user_handle,
      },
      {}
    );

  // Requests made without the person having asked for anything are the
  // browser's: "conditional" ones fire on page load to fill an autofill menu,
  // and a dialog there would be one nobody expected.
  const interactive = (options) =>
    options?.publicKey && !["conditional", "silent"].includes(options.mediation);

  const ids = (list) => (list ?? []).map((entry) => encode(entry.id));

  // A request that cannot be read is the browser's to reject, with the error
  // the page expects.
  const read = (build) => {
    try {
      return build();
    } catch {
      return null;
    }
  };

  container.create = async function (options) {
    const wanted = options?.publicKey;
    const request =
      interactive(options) &&
      wanted.authenticatorSelection?.authenticatorAttachment !== "cross-platform" &&
      read(() => ({
        rp_id: wanted.rp.id ?? null,
        rp_name: String(wanted.rp.name ?? ""),
        user_id: encode(wanted.user.id),
        user_name: String(wanted.user.name ?? ""),
        challenge: encode(wanted.challenge),
        algorithms: Array.from(wanted.pubKeyCredParams ?? [], (p) => p.alg),
        exclude: ids(wanted.excludeCredentials),
      }));
    if (request) {
      const answer = await askUnlessAborted("create", request, options.signal);
      if (answer?.outcome === "created") {
        return created(answer, wanted.extensions?.credProps ? { credProps: { rk: true } } : {});
      }
      if (answer?.outcome === "excluded") {
        throw new DOMException("A passkey for this account already exists.", "InvalidStateError");
      }
    }
    return native.create(options);
  };

  container.get = async function (options) {
    const wanted = options?.publicKey;
    const request =
      interactive(options) &&
      read(() => ({
        rp_id: wanted.rpId ?? null,
        challenge: encode(wanted.challenge),
        allow: ids(wanted.allowCredentials),
      }));
    if (request) {
      const answer = await askUnlessAborted("get", request, options.signal);
      if (answer?.outcome === "asserted") return asserted(answer);
    }
    return native.get(options);
  };

  // Browsers on Linux mostly answer no here, and sites then hide the button.
  const platform = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async function () {
    return (await ask("available", null)) === true || platform.call(PublicKeyCredential);
  };
})();
