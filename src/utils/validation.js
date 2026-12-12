const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

export const AVATAR_PRESETS = ['violet', 'cyan', 'emerald', 'slate', 'amber'];

export function sanitizeString(value, maxLength = 255) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLength);
}

export function normalizeEmail(email) {
  return sanitizeString(email, 254).toLowerCase();
}

export function isValidEmail(email) {
  const normalized = normalizeEmail(email);
  return normalized.length >= 5 && normalized.length <= 254 && EMAIL_REGEX.test(normalized);
}

export function validateFullName(name) {
  const cleaned = sanitizeString(name, 100);
  if (cleaned.length < 2) {
    return { valid: false, message: 'Full name must be at least 2 characters.' };
  }
  if (cleaned.length > 80) {
    return { valid: false, message: 'Full name cannot exceed 80 characters.' };
  }
  if (/[<>]/.test(cleaned)) {
    return { valid: false, message: 'Full name contains invalid characters.' };
  }
  return { valid: true, value: cleaned };
}

export function evaluatePasswordStrength(password) {
  const pw = typeof password === 'string' ? password : '';
  const checks = {
    minLength: pw.length >= 8,
    hasUpper: /[A-Z]/.test(pw),
    hasLower: /[a-z]/.test(pw),
    hasNumber: /\d/.test(pw),
    hasSpecial: /[^A-Za-z0-9]/.test(pw),
  };

  const passedCount = Object.values(checks).filter(Boolean).length;
  let score = 0;
  if (checks.minLength) {
    score = Math.min(4, Math.max(1, passedCount - 1));
    if (pw.length >= 12 && passedCount === 5) score = 4;
  } else if (pw.length > 0) {
    score = 1;
  }

  const labels = ['Too Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  return {
    checks,
    score,
    label: labels[score] || 'Weak',
    isAcceptable:
      checks.minLength &&
      checks.hasUpper &&
      checks.hasLower &&
      checks.hasNumber &&
      checks.hasSpecial &&
      pw.length <= 128,
  };
}

export function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { valid: false, message: 'Password is required.' };
  }
  if (password.length > 128) {
    return { valid: false, message: 'Password cannot exceed 128 characters.' };
  }
  const strength = evaluatePasswordStrength(password);
  if (!strength.isAcceptable) {
    return {
      valid: false,
      message:
        'Password must be at least 8 characters and include uppercase, lowercase, number, and special character.',
      strength,
    };
  }
  return { valid: true, strength };
}

export function validateAvatarPayload(avatarType, avatarValue) {
  if (avatarType === 'monogram') {
    const preset = sanitizeString(avatarValue, 20).toLowerCase();
    if (!AVATAR_PRESETS.includes(preset)) {
      return { valid: false, message: 'Invalid avatar preset selected.' };
    }
    return { valid: true, avatarType: 'monogram', avatarValue: preset };
  }

  if (avatarType === 'image') {
    if (typeof avatarValue !== 'string') {
      return { valid: false, message: 'Invalid image avatar payload.' };
    }
    const allowedPrefix = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;
    if (!allowedPrefix.test(avatarValue) || avatarValue.length > 700_000) {
      return {
        valid: false,
        message: 'Uploaded avatar must be a PNG, JPEG, or WebP image under 500 KB.',
      };
    }
    return { valid: true, avatarType: 'image', avatarValue };
  }

  return { valid: false, message: 'Unsupported avatar type.' };
}
