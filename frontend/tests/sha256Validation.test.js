import assert from 'node:assert/strict';
import test from 'node:test';

import { validateQuickScanSha256 } from '../src/utils/sha256Validation.js';

test('accepts one SHA-256 in any hexadecimal case and normalizes it', () => {
  const cases = [
    ['a'.repeat(64), 'a'.repeat(64)],
    ['B'.repeat(64), 'b'.repeat(64)],
    ['Ab'.repeat(32), 'ab'.repeat(32)],
    [`  ${'C'.repeat(64)}\t`, 'c'.repeat(64)],
  ];

  cases.forEach(([value, normalizedValue]) => {
    assert.deepEqual(validateQuickScanSha256(value), {
      error: null,
      isValid: true,
      normalizedValue,
    });
  });
});

test('rejects unsupported, malformed, and multi-hash input without extraction', () => {
  const cases = [
    ['', 'Enter a SHA-256 hash.'],
    ['a', 'SHA-256 hashes must contain exactly 64 hexadecimal characters.'],
    ['a'.repeat(63), 'SHA-256 hashes must contain exactly 64 hexadecimal characters.'],
    ['a'.repeat(65), 'SHA-256 hashes must contain exactly 64 hexadecimal characters.'],
    ['a'.repeat(32), 'MD5 hashes are not supported here. Enter a SHA-256 hash.'],
    ['a'.repeat(40), 'SHA-1 hashes are not supported here. Enter a SHA-256 hash.'],
    ['a'.repeat(128), 'SHA-512 hashes are not supported here. Enter a SHA-256 hash.'],
    ['g'.repeat(64), 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    ['a'.repeat(31) + ' ' + 'b'.repeat(32), 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    ['a'.repeat(31) + '\t' + 'b'.repeat(32), 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    [`SHA256: ${'a'.repeat(64)}`, 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    ['https://example.test/hash', 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    ['sample.exe', 'SHA-256 hashes may contain only 0-9 and A-F characters.'],
    [`${'a'.repeat(64)},${'b'.repeat(64)}`, 'Only one SHA-256 hash can be checked at a time.'],
    [`${'a'.repeat(64)} ${'b'.repeat(64)}`, 'Only one SHA-256 hash can be checked at a time.'],
    [`${'a'.repeat(64)}\n${'b'.repeat(64)}`, 'Only one SHA-256 hash can be checked at a time.'],
  ];

  cases.forEach(([value, error]) => {
    const result = validateQuickScanSha256(value);

    assert.equal(result.isValid, false);
    assert.equal(result.error, error);
  });
});
