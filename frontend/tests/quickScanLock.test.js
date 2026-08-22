import assert from 'node:assert/strict';
import test from 'node:test';

import {
  acquireQuickScanLock,
  isQuickScanLocked,
  releaseQuickScanLock,
} from '../src/utils/sectionCache.js';

test('quick scan session lock admits one active request only', () => {
  releaseQuickScanLock();

  assert.equal(acquireQuickScanLock(), true);
  assert.equal(isQuickScanLocked(), true);
  assert.equal(acquireQuickScanLock(), false);

  releaseQuickScanLock();
  assert.equal(isQuickScanLocked(), false);
  assert.equal(acquireQuickScanLock(), true);
  releaseQuickScanLock();
});
