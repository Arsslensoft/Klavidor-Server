// The /kem/v1/webauthn connector page's script. A Klavidor client that isn't a page of this server
// (the browser extension) opens the page with the request in the URL fragment, which never goes to
// a server; the page asks the person's passkey or security key for an answer, for this server's
// relying party, and hands the answer back to the extension, never anywhere else:
//
//   #options=<base64url JSON of the server's PublicKeyCredentialRequestOptions>
//   &state=<what the caller wants echoed, up to 256 URL-safe characters>
//   &redirect=<the extension's own redirect address, on the server's allowlist, or the Klavidor app's
//              own callback, exactly `kemlock://sso`: the app is not a page and opens this page in the
//              system's auth session (ASWebAuthenticationSession on iOS, a Custom Tab on Android).
//              That callback only ever carries the result of `mode=create`: on Android any app
//              can claim the `kemlock` scheme, so an assertion (and the PRF output that opens the
//              vault) is never sent there, and `get` for it is refused as `invalid` before any
//              prompt>
//   &extension=<a Chromium extension id on the allowlist, when the caller opened this page and
//               wants window.postMessage instead of a redirect>
//   &rk=<the app's own one-time public key, base64url of the 65 bytes of an uncompressed P-256 point,
//        which the app makes for this request and keeps the private half of. REQUIRED for the app's
//        callback, and used for nothing else: without it the page does nothing. See "The app's
//        answer is sealed" below>
//   &v=2&rs=<base64url of 32 random bytes the app makes for this request: the second seal, below.
//        Both or neither, for the app's callback only. Any other `v`, `rs` without `v=2`, or `v=2`
//        without a 32-byte `rs` does nothing at all>
//   &prf=0  (leave it out to also ask for the PRF output that opens the vault)
//   &mode=create  (leave it out, or `get`, to ask for an assertion as above; `create` makes a
//                  credential instead: `options` is then the server's
//                  PublicKeyCredentialCreationOptions, every binary value base64url, and its
//                  rp.id, when it has one, must be this page's own host; with prf left out the
//                  page makes a passkey that can open the vault, with `prf=0` a security key)
//   &sig=<base64url>  (with mode=create only, and required there: the server's signature of the
//                  `options` bytes, which the server hands out beside them as `connector`. The
//                  page makes a credential only from options this server signed, and only until
//                  their `expiresAt`)
//
// The answer is a base64url JSON in `#result=...&state=...` of the extension's redirect address, or
// in a message to the opener. The app's callback gets it in the query instead, sealed (below):
// the app's native sheets read the callback's `state` from the query (as they do for single sign-on),
// so the fragment would not reach them. The body is: { state, credential, prf? } or { state, error } where error is
// "cancelled", "unavailable", "invalid" or, in create mode, "exists" (the authenticator already holds
// a credential the options listed in excludeCredentials). In create mode `credential` is the new credential as
// PublicKeyCredential.toJSON() writes it (attestationObject, clientDataJSON, transports), with the
// PRF output taken out of its extension results and sent as `prf` only. A person who dismisses the prompt can try again in the
// page; nothing is sent until there is an answer or a failure that retrying won't fix.
//
// The app's answer is sealed. On Android any app can claim the app's callback scheme, and the
// answer of creating a credential holds the attestation and the PRF output that opens the vault, so
// a plain answer there could be read by another app. The page therefore encrypts the whole body
// (the JSON above, errors included) to the `rk` the app put in the request, and sends only:
//   ?state=<state>&epk=<base64url, the page's one-time public key, 65 bytes>&result=<base64url of
//   the 12-byte nonce followed by the AES-GCM ciphertext and tag>
// ECDH P-256 of the page's one-time private key and `rk` gives the shared secret (the x
// coordinate); HKDF-SHA-256 with salt = epk || rk (the two 65-byte points) and info =
// "kemlock-webauthn-result-v1" gives the 256-bit AES-GCM key; the additional data is the state's
// UTF-8 bytes. Only the app, which holds the private half of `rk`, can open it.
//
// The second seal (`v=2`). P-256 alone would let someone who kept the callback open it once a quantum
// computer can work out the private half of `rk`, so the app also names `rs`, which only the request
// holds. The HKDF input is then the ECDH secret followed by the 32 bytes of `rs`, the info is
// "kemlock-webauthn-result-v2", the rest is as above, and the answer says `v=2` beside `epk` and
// `result`. A request for it is never answered under the first seal. The server lists
// `webauthn-seal-2` among its features.
// No inline script: this file is the only script, and the page's CSP allows nothing else.
'use strict';

(function () {
  // The request, which may hold the app's one-time secret, is only for this page: before anything
  // else it is read and taken out of the address and the history.
  var params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  window.history.replaceState(null, '', window.location.pathname);

  var CHROMIUM_HOST = '.chromiumapp.org';
  var FIREFOX_HOST = '.extensions.allizom.org';
  var REDIRECT_PATHS = ['/', '/sso'];
  // The Klavidor app's callback. It is compared as text, never parsed: only these exact characters.
  var APP_REDIRECT = 'kemlock://sso';
  var PRF_SALT = 'kemlock/v1/prf-salt';
  var SEAL_INFO = 'kemlock-webauthn-result-v1';
  var SEAL_INFO_2 = 'kemlock-webauthn-result-v2';
  var OPTIONS_CONTEXT = 'kemlock/v1/webauthn-create-options\n';
  // How far fast this device's clock may run before options that just came look run out.
  var CLOCK_ALLOWANCE_SECONDS = 600;
  var STATE_PATTERN = /^[A-Za-z0-9._~-]{0,256}$/;
  var ID_PATTERN = /^[a-z0-9]{1,64}$/;

  var statusLine = document.getElementById('status');
  var retry = document.getElementById('retry');
  var meta = document.querySelector('meta[name="kemlock-extension-ids"]');
  var allowed = (meta ? meta.getAttribute('content') || '' : '')
    .split(',')
    .map(function (id) {
      return id.trim().toLowerCase();
    })
    .filter(function (id) {
      return ID_PATTERN.test(id);
    });

  function say(text) {
    statusLine.textContent = text;
  }

  function encode(bytes) {
    var text = '';
    for (var i = 0; i < bytes.length; i += 1) text += String.fromCharCode(bytes[i]);
    return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function decode(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('invalid');
    var padded = text.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4 !== 0) padded += '=';
    var raw = atob(padded);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) out[i] = raw.charCodeAt(i);
    return out;
  }

  // Whether `text` is exactly the Klavidor app's callback, or an extension's redirect address that the admin named: https, the
  // Chromium or Firefox host of an id on the list, the path / or /sso, and nothing else. Anything
  // else, an unlisted id included, gets no answer, so another extension can't read it.
  // The address is rebuilt from the list's own id, host and path, never the caller's text, so
  // nothing the caller wrote reaches the redirect. `null` for anything else.
  function redirectTarget(text) {
    if (text === APP_REDIRECT) return APP_REDIRECT;
    var url;
    try {
      url = new URL(text);
    } catch (e) {
      return null;
    }
    if (url.href !== text || url.protocol !== 'https:') return null;
    if (url.username || url.password || url.port || url.search || url.hash) return null;
    var path = REDIRECT_PATHS[REDIRECT_PATHS.indexOf(url.pathname)];
    if (path === undefined) return null;
    var host = url.hostname;
    var suffix = null;
    if (host.endsWith(CHROMIUM_HOST)) suffix = CHROMIUM_HOST;
    else if (host.endsWith(FIREFOX_HOST)) suffix = FIREFOX_HOST;
    if (suffix === null) return null;
    var id = allowed[allowed.indexOf(host.slice(0, -suffix.length))];
    if (id === undefined) return null;
    return 'https://' + id + suffix + path;
  }

  // The app's one-time public key: base64url of an uncompressed P-256 point (0x04, x, y). Whether it is a point of the curve
  // is for the key import to say; `null` for anything of another shape.
  function recipientKey(text) {
    if (text === null) return null;
    try {
      var key = decode(text);
      return key.length === 65 && key[0] === 4 ? key : null;
    } catch (e) {
      return null;
    }
  }

  function join(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  // Which seal the request asks for: `{ secret: null }` for the first, `{ secret }` for the second
  // (`v=2` with the 32 bytes of `rs`). `null` for anything else, which gets no answer: a request
  // that names the second seal is never answered under the first.
  function sealOf(params) {
    var version = params.get('v');
    var text = params.get('rs');
    if (version === null) return text === null ? { secret: null } : null;
    if (version !== '2' || text === null) return null;
    try {
      var secret = decode(text);
      return secret.length === 32 ? { secret: secret } : null;
    } catch (e) {
      return null;
    }
  }

  // `text` sealed to the app's one-time key, and to its one-time secret when it named one (see the top
  // of this file): `{ epk, sealed }`, sealed being nonce then ciphertext.
  async function seal(key, secret, state, text) {
    var curve = { name: 'ECDH', namedCurve: 'P-256' };
    var peer = await crypto.subtle.importKey('raw', key, curve, false, []);
    var pair = await crypto.subtle.generateKey(curve, false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256);
    var epk = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    var material = new Uint8Array(bits);
    var info = SEAL_INFO;
    if (secret !== null) {
      material = join(material, secret);
      info = SEAL_INFO_2;
    }
    var base = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey']);
    var aes = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: join(epk, key), info: new TextEncoder().encode(info) },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    var nonce = crypto.getRandomValues(new Uint8Array(12));
    var ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(state) },
        aes,
        new TextEncoder().encode(text),
      ),
    );
    return { epk: epk, sealed: join(nonce, ct) };
  }

  // Where the answer goes: a redirect on the allowlist, else the opener when it is an allowlisted
  // Chromium extension. `null` when the caller named neither, or one that isn't allowed.
  function deliveryOf(params) {
    var asked = sealOf(params);
    if (asked === null) return null;
    var redirect = params.get('redirect');
    if (redirect !== null) {
      var target = redirectTarget(redirect);
      if (target === null) return null;
      // Only the app's answer is sealed: a request for the second seal gets nothing in the clear
      if (target !== APP_REDIRECT) return asked.secret === null ? { redirect: target } : null;
      // The app's callback is open to any Android app: nothing goes there that is not sealed to the key the app named
      var key = recipientKey(params.get('rk'));
      return key === null ? null : { redirect: target, key: key, secret: asked.secret };
    }
    var id = params.get('extension');
    if (asked.secret === null && id && allowed.indexOf(id) >= 0 && window.opener) return { origin: 'chrome-extension://' + id };
    return null;
  }

  // The options of a new credential are taken only as this server signed them, so no other page
  // chooses what is made here. The server's public key is in a <meta> tag of this page. Answers
  // the parsed options; anything unsigned, changed or run out is `invalid`.
  async function signedOptions(bytes, signature) {
    var holder = document.querySelector('meta[name="kemlock-options-key"]');
    if (!holder || signature === null) throw new Error('invalid');
    var good = false;
    try {
      var algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
      var key = await crypto.subtle.importKey('raw', decode(holder.getAttribute('content') || ''), algorithm, false, ['verify']);
      good = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        decode(signature),
        join(new TextEncoder().encode(OPTIONS_CONTEXT), bytes),
      );
    } catch (e) {
      good = false;
    }
    if (!good) throw new Error('invalid');
    var options = JSON.parse(new TextDecoder().decode(bytes));
    if (!options || typeof options.expiresAt !== 'number') throw new Error('invalid');
    if (Date.now() / 1000 > options.expiresAt + CLOCK_ALLOWANCE_SECONDS) throw new Error('invalid');
    delete options.expiresAt;
    return options;
  }

  // The server sends options as `{ publicKey: {...} }` or bare, with every binary value base64url;
  // credentials.get wants buffers.
  function requestOptions(options) {
    var inner = options && typeof options.publicKey === 'object' && options.publicKey ? options.publicKey : options;
    if (!inner || typeof inner !== 'object') throw new Error('invalid');
    var result = Object.assign({}, inner);
    result.challenge = decode(inner.challenge);
    var list = Array.isArray(inner.allowCredentials) ? inner.allowCredentials : [];
    result.allowCredentials = list.map(function (entry) {
      return Object.assign({}, entry, { id: decode(entry.id) });
    });
    return result;
  }

  // The extension results as they may leave the page: of PRF, only whether it is on. The output
  // itself goes in `prf`, which the client keeps to itself; the server refuses a credential that
  // still carries it.
  function withoutPrfResults(results) {
    var out = Object.assign({}, results);
    if (out.prf && typeof out.prf === 'object') {
      out.prf = out.prf.enabled === undefined ? {} : { enabled: out.prf.enabled === true };
    }
    return out;
  }

  function encodeCredential(credential) {
    var response = credential.response;
    var out = {
      id: credential.id,
      rawId: encode(new Uint8Array(credential.rawId)),
      type: credential.type,
      response: {
        authenticatorData: encode(new Uint8Array(response.authenticatorData)),
        clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
        signature: encode(new Uint8Array(response.signature)),
      },
      clientExtensionResults: withoutPrfResults(credential.getClientExtensionResults()),
    };
    if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    if (response.userHandle) out.response.userHandle = encode(new Uint8Array(response.userHandle));
    return out;
  }

  // The creation options of the server, as `{ publicKey: {...} }` or bare, with every binary value
  // base64url; credentials.create wants buffers. The relying party is this page's own host and
  // nothing else: options that name another rp id are refused, never rewritten.
  function creationOptions(options) {
    var inner = options && typeof options.publicKey === 'object' && options.publicKey ? options.publicKey : options;
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) throw new Error('invalid');
    var rp = inner.rp;
    if (!rp || typeof rp !== 'object' || typeof rp.name !== 'string') throw new Error('invalid');
    if (rp.id !== undefined && rp.id !== window.location.hostname) throw new Error('invalid');
    var user = inner.user;
    if (!user || typeof user !== 'object' || typeof user.name !== 'string') throw new Error('invalid');
    if (user.displayName !== undefined && typeof user.displayName !== 'string') throw new Error('invalid');
    var result = Object.assign({}, inner);
    result.rp = Object.assign({}, rp, { id: window.location.hostname });
    result.challenge = decode(inner.challenge);
    result.user = Object.assign({}, user, { id: decode(user.id) });
    var excluded = Array.isArray(inner.excludeCredentials) ? inner.excludeCredentials : [];
    result.excludeCredentials = excluded.map(function (entry) {
      return Object.assign({}, entry, { id: decode(entry.id) });
    });
    // Whatever extensions the server asked for stay, except PRF, which only this page decides.
    var extensions = Object.assign({}, inner.extensions);
    delete extensions.prf;
    result.extensions = extensions;
    return result;
  }

  // The new credential as PublicKeyCredential.toJSON() writes it, or the same by hand for a
  // browser that has no toJSON. The PRF output is not part of it: it goes in `prf`, once.
  function encodeNewCredential(credential) {
    var out;
    if (typeof credential.toJSON === 'function') {
      out = credential.toJSON();
    } else {
      var response = credential.response;
      out = {
        id: credential.id,
        rawId: encode(new Uint8Array(credential.rawId)),
        type: credential.type,
        response: {
          attestationObject: encode(new Uint8Array(response.attestationObject)),
          clientDataJSON: encode(new Uint8Array(response.clientDataJSON)),
          transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
        },
        clientExtensionResults: {},
      };
      if (credential.authenticatorAttachment) out.authenticatorAttachment = credential.authenticatorAttachment;
    }
    var results = out.clientExtensionResults;
    if (results && typeof results === 'object') out.clientExtensionResults = withoutPrfResults(results);
    return out;
  }

  async function prfSaltHash() {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(PRF_SALT)));
  }

  // Makes a credential for this page's host. An authenticator that supports PRF but doesn't
  // evaluate it when it makes a credential is asked once more, with a challenge that goes nowhere,
  // for the output; if that is dismissed the credential is still made, it just won't open a vault.
  async function make(options, withPrf) {
    var publicKey = creationOptions(options);
    var first = null;
    if (withPrf) {
      first = await prfSaltHash();
      publicKey.extensions.prf = { eval: { first: first } };
    }
    var credential = await navigator.credentials.create({ publicKey: publicKey });
    if (!credential) throw new DOMException('no answer', 'NotAllowedError');
    var answer = { credential: encodeNewCredential(credential) };
    if (!withPrf) return answer;
    var results = credential.getClientExtensionResults();
    var prf = results.prf || {};
    if (prf.results && prf.results.first) {
      answer.prf = encode(new Uint8Array(prf.results.first));
    } else if (prf.enabled) {
      say('Touch your passkey once more to finish setting it up.');
      try {
        var again = await navigator.credentials.get({
          publicKey: {
            challenge: crypto.getRandomValues(new Uint8Array(32)),
            rpId: window.location.hostname,
            userVerification: 'required',
            allowCredentials: [{ type: 'public-key', id: credential.rawId }],
            extensions: { prf: { eval: { first: first } } },
          },
        });
        var got = again ? again.getClientExtensionResults() : {};
        if (got.prf && got.prf.results && got.prf.results.first) {
          answer.prf = encode(new Uint8Array(got.prf.results.first));
        }
      } catch (e) {
        // The credential is made; it just won't open the vault.
      }
    }
    return answer;
  }

  async function ask(options, withPrf) {
    var publicKey = requestOptions(options);
    if (withPrf) {
      var salt = new TextEncoder().encode(PRF_SALT);
      var first = new Uint8Array(await crypto.subtle.digest('SHA-256', salt));
      publicKey.extensions = Object.assign({}, publicKey.extensions, { prf: { eval: { first: first } } });
    }
    var credential = await navigator.credentials.get({ publicKey: publicKey });
    if (!credential) throw new DOMException('no answer', 'NotAllowedError');
    var answer = { credential: encodeCredential(credential) };
    var results = credential.getClientExtensionResults();
    if (withPrf && results.prf && results.prf.results && results.prf.results.first) {
      answer.prf = encode(new Uint8Array(results.prf.results.first));
    }
    return answer;
  }

  function reason(error) {
    if (error && (error.name === 'NotAllowedError' || error.name === 'AbortError')) return 'cancelled';
    // Creating: the authenticator already holds a credential from excludeCredentials
    if (error && error.name === 'InvalidStateError') return 'exists';
    if (error && error.message === 'invalid') return 'invalid';
    return 'unavailable';
  }

  // Whether a payload holds an assertion (a sign-in answer) rather than a new credential. Only an
  // assertion is signed and only a new credential has an attestation object: both carry
  // authenticatorData, as `toJSON()` writes a new credential. Anything that isn't plainly a new
  // credential counts as an assertion.
  function carriesAssertion(payload) {
    var response = payload && payload.credential && payload.credential.response;
    return !!response && (response.signature !== undefined || response.attestationObject === undefined);
  }

  async function deliver(delivery, state, payload) {
    // The app's callback is a scheme any Android app can claim: only a new credential goes there,
    // never an assertion, whatever got this far.
    if (delivery.redirect === APP_REDIRECT && carriesAssertion(payload)) payload = { error: 'invalid' };
    var body = Object.assign({ state: state }, payload);
    if (delivery.redirect) {
      var text = JSON.stringify(body);
      var tail;
      if (delivery.redirect === APP_REDIRECT) {
        // Sealed to the app's one-time key; if that can't be done, nothing at all leaves the page
        try {
          var box = await seal(delivery.key, delivery.secret, state, text);
          var version = delivery.secret === null ? '' : '&v=2';
          tail = 'epk=' + encode(box.epk) + '&result=' + encode(box.sealed) + version + (state ? '&state=' + encodeURIComponent(state) : '');
        } catch (e) {
          say('The result could not be sealed for Klavidor, so it was not sent. Close this window and try again.');
          return;
        }
      } else {
        tail = 'result=' + encode(new TextEncoder().encode(text)) + (state ? '&state=' + encodeURIComponent(state) : '');
      }
      // The app's callback reads a query; an extension's address a fragment
      var address = delivery.redirect + (delivery.redirect === APP_REDIRECT ? '?' : '#') + tail;
      if (delivery.redirect === APP_REDIRECT) {
        // A browser may refuse to open an app by script once the person's touch is old: a link they tap is theirs
        var back = document.createElement('a');
        back.href = address;
        back.textContent = 'Return to Klavidor';
        document.body.appendChild(back);
        // A refusal is sent back too, so the app can say so: it is not "Done".
        var done = body.error ? 'That did not work.' : 'Done.';
        say(done + ' If Klavidor does not open by itself, tap the link below.');
        // The result is in the link: it does not stay there once the page is left or a minute has passed
        var clearBack = function () {
          back.removeAttribute('href');
          if (back.parentNode) back.parentNode.removeChild(back);
          say(done + ' You can close this window.');
        };
        window.setTimeout(clearBack, 60000);
        window.addEventListener('pagehide', clearBack);
      }
      window.location.replace(address);
      return;
    }
    window.opener.postMessage({ type: 'kemlock-webauthn', body: body }, delivery.origin);
    say(body.error ? 'That did not work. You can close this tab.' : 'Done. You can close this tab.');
    window.close();
  }

  // What the page says it is doing, so the person knows what the prompt is for.
  function creatingText(withPrf) {
    var host = window.location.hostname;
    return withPrf
      ? 'Creating a passkey for ' + host + ' in your Klavidor account. Follow your browser\'s prompt.'
      : 'Adding a security key to your Klavidor account on ' + host + '. Follow your browser\'s prompt.';
  }

  async function attempt(params, delivery, state) {
    retry.hidden = true;
    var mode = params.get('mode');
    var withPrf = params.get('prf') !== '0';
    var creating = mode === 'create';
    say(creating ? creatingText(withPrf) : 'Waiting for your passkey or security key.');
    var payload;
    try {
      if (mode !== null && mode !== 'get' && !creating) throw new Error('invalid');
      // The app's callback gets a new credential and never an assertion or a PRF evaluation of one
      if (delivery.redirect === APP_REDIRECT && !creating) throw new Error('invalid');
      var bytes = decode(params.get('options') || '');
      var options = creating ? await signedOptions(bytes, params.get('sig')) : JSON.parse(new TextDecoder().decode(bytes));
      payload = creating ? await make(options, withPrf) : await ask(options, withPrf);
    } catch (error) {
      payload = { error: reason(error) };
    }
    if (payload.error === 'cancelled') {
      say(creating ? (withPrf ? 'The passkey was not created.' : 'The security key was not added.') : 'The passkey was not used.');
      retry.hidden = false;
      retry.onclick = function () {
        attempt(params, delivery, state);
      };
      return;
    }
    await deliver(delivery, state, payload);
  }

  var state = params.get('state') || '';
  var delivery = deliveryOf(params);
  if (!delivery || !STATE_PATTERN.test(state)) {
    say('This page works only when the Klavidor app or browser extension opens it. Go back to Klavidor and try again. If you came from the extension and see this each time, the server does not know your extension yet: ask whoever runs it to add its id (KEMLOCK_BROWSER_EXTENSION_IDS).');
  } else {
    attempt(params, delivery, state);
  }
})();
