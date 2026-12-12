const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

export function validateEmail(email) {
  const value = String(email || '').trim().toLowerCase();
  if (!value) {
    return { valid: false, message: 'Email address is required.' };
  }
  if (!EMAIL_REGEX.test(value) || value.length > 254) {
    return { valid: false, message: 'Enter a valid email address (e.g. name@company.com).' };
  }
  return { valid: true, value };
}

export function validateFullName(name) {
  const value = String(name || '').trim();
  if (!value) {
    return { valid: false, message: 'Full name is required.' };
  }
  if (value.length < 2) {
    return { valid: false, message: 'Full name must be at least 2 characters.' };
  }
  if (value.length > 80) {
    return { valid: false, message: 'Full name cannot exceed 80 characters.' };
  }
  if (/[<>]/.test(value)) {
    return { valid: false, message: 'Full name contains invalid characters.' };
  }
  return { valid: true, value };
}

export function evaluatePassword(password) {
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

  const labels = ['Empty', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  return {
    checks,
    score,
    label: pw.length === 0 ? 'Not set' : labels[score] || 'Weak',
    isAcceptable:
      checks.minLength &&
      checks.hasUpper &&
      checks.hasLower &&
      checks.hasNumber &&
      checks.hasSpecial &&
      pw.length <= 128,
  };
}

export function formatDateTime(isoString) {
  if (!isoString) return 'Never';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatDateOnly(isoString) {
  if (!isoString) return 'Unknown';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(date);
}
