export function isWebAuthnSupported() {
  return Boolean(
    typeof window !== 'undefined' &&
      window.isSecureContext &&
      typeof window.PublicKeyCredential === 'function' &&
      navigator.credentials &&
      typeof navigator.credentials.create === 'function' &&
      typeof navigator.credentials.get === 'function'
  );
}

export async function isPlatformAuthenticatorAvailable() {
  if (!isWebAuthnSupported()) return false;
  if (typeof window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable !== 'function') {
    return false;
  }
  try {
    return await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function base64UrlToUint8Array(base64url) {
  const padded = String(base64url || '')
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(String(base64url || '').length / 4) * 4, '=');
  const binary = window.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bufferToBase64Url(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function formatCreationOptions(optionsJSON) {
  if (typeof window.PublicKeyCredential?.parseCreationOptionsFromJSON === 'function') {
    return window.PublicKeyCredential.parseCreationOptionsFromJSON(optionsJSON);
  }
  return {
    ...optionsJSON,
    challenge: base64UrlToUint8Array(optionsJSON.challenge),
    user: {
      ...optionsJSON.user,
      id: base64UrlToUint8Array(optionsJSON.user.id),
    },
    excludeCredentials: (optionsJSON.excludeCredentials || []).map((cred) => ({
      ...cred,
      id: base64UrlToUint8Array(cred.id),
    })),
  };
}

function formatRequestOptions(optionsJSON) {
  if (typeof window.PublicKeyCredential?.parseRequestOptionsFromJSON === 'function') {
    return window.PublicKeyCredential.parseRequestOptionsFromJSON(optionsJSON);
  }
  const formatted = {
    ...optionsJSON,
    challenge: base64UrlToUint8Array(optionsJSON.challenge),
  };
  if (Array.isArray(optionsJSON.allowCredentials)) {
    formatted.allowCredentials = optionsJSON.allowCredentials.map((cred) => ({
      ...cred,
      id: base64UrlToUint8Array(cred.id),
    }));
  }
  return formatted;
}

function serializeRegistrationCredential(credential) {
  if (typeof credential.toJSON === 'function') {
    return credential.toJSON();
  }
  const response = credential.response;
  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults?.() || {},
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      attestationObject: bufferToBase64Url(response.attestationObject),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
    },
  };
}

function serializeAuthenticationCredential(credential) {
  if (typeof credential.toJSON === 'function') {
    return credential.toJSON();
  }
  const response = credential.response;
  return {
    id: credential.id,
    rawId: bufferToBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults?.() || {},
    response: {
      clientDataJSON: bufferToBase64Url(response.clientDataJSON),
      authenticatorData: bufferToBase64Url(response.authenticatorData),
      signature: bufferToBase64Url(response.signature),
      userHandle: response.userHandle ? bufferToBase64Url(response.userHandle) : undefined,
    },
  };
}

function normalizeWebAuthnError(err, mode) {
  if (err?.name === 'NotAllowedError') {
    return new Error(
      mode === 'register'
        ? 'Passkey registration was cancelled or timed out. Please try again.'
        : 'Passkey sign-in was cancelled or timed out.'
    );
  }
  if (err?.name === 'InvalidStateError') {
    return new Error('This device already has a passkey registered for your account.');
  }
  if (err?.name === 'SecurityError') {
    return new Error(
      'WebAuthn is restricted in this frame or origin. Open the app directly over HTTPS or localhost.'
    );
  }
  if (err?.name === 'NotSupportedError') {
    return new Error('Your browser or device does not support passkeys for this configuration.');
  }
  return err instanceof Error ? err : new Error('Passkey operation failed.');
}

export async function createPasskeyCredential(optionsJSON) {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys require a modern browser on HTTPS or localhost.');
  }
  try {
    const publicKey = formatCreationOptions(optionsJSON);
    const credential = await navigator.credentials.create({ publicKey });
    if (!credential) {
      throw new Error('No passkey credential was returned by your device.');
    }
    return serializeRegistrationCredential(credential);
  } catch (err) {
    throw normalizeWebAuthnError(err, 'register');
  }
}

export async function getPasskeyAssertion(optionsJSON) {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys require a modern browser on HTTPS or localhost.');
  }
  try {
    const publicKey = formatRequestOptions(optionsJSON);
    const credential = await navigator.credentials.get({ publicKey });
    if (!credential) {
      throw new Error('No passkey assertion was returned by your device.');
    }
    return serializeAuthenticationCredential(credential);
  } catch (err) {
    throw normalizeWebAuthnError(err, 'authenticate');
  }
}
