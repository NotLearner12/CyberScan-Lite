const HEX_PATTERN = /^[0-9a-fA-F]+$/;
const SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;
const SHA256_TOKEN_PATTERN = /(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])/g;

function hasMultipleSha256Values(value) {
  const matches = value.match(SHA256_TOKEN_PATTERN) || [];
  return matches.length > 1;
}

export function validateQuickScanSha256(value) {
  const rawValue = typeof value === 'string' ? value : '';
  const normalizedValue = rawValue.trim();

  if (!normalizedValue) {
    return {
      error: 'Enter a SHA-256 hash.',
      isValid: false,
      normalizedValue,
    };
  }

  if (hasMultipleSha256Values(normalizedValue)) {
    return {
      error: 'Only one SHA-256 hash can be checked at a time.',
      isValid: false,
      normalizedValue,
    };
  }

  if (!HEX_PATTERN.test(normalizedValue)) {
    return {
      error: 'SHA-256 hashes may contain only 0-9 and A-F characters.',
      isValid: false,
      normalizedValue,
    };
  }

  if (normalizedValue.length === 32) {
    return {
      error: 'MD5 hashes are not supported here. Enter a SHA-256 hash.',
      isValid: false,
      normalizedValue,
    };
  }

  if (normalizedValue.length === 40) {
    return {
      error: 'SHA-1 hashes are not supported here. Enter a SHA-256 hash.',
      isValid: false,
      normalizedValue,
    };
  }

  if (normalizedValue.length === 128) {
    return {
      error: 'SHA-512 hashes are not supported here. Enter a SHA-256 hash.',
      isValid: false,
      normalizedValue,
    };
  }

  if (!SHA256_PATTERN.test(normalizedValue)) {
    return {
      error: 'SHA-256 hashes must contain exactly 64 hexadecimal characters.',
      isValid: false,
      normalizedValue,
    };
  }

  return {
    error: null,
    isValid: true,
    normalizedValue: normalizedValue.toLowerCase(),
  };
}
