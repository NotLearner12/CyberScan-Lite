const cache = {
  dashboardStats: null,
  providerUsage: null,
  systemHealth: null,
  history: null,
  reports: null,
  quickScanMode: null,
  quickFileResult: null,
  quickHashResult: null,
};

let quickScanLocked = false;
const quickScanLockListeners = new Set();

function notifyQuickScanLockListeners() {
  quickScanLockListeners.forEach((listener) => listener());
}

export function getSectionCache(key) {
  return cache[key] ?? null;
}

export function setSectionCache(key, value) {
  cache[key] = value;
  return value;
}

export function clearSectionCache(...keys) {
  keys.forEach((key) => {
    cache[key] = null;
  });
}

export function acquireQuickScanLock() {
  if (quickScanLocked) {
    return false;
  }

  quickScanLocked = true;
  notifyQuickScanLockListeners();
  return true;
}

export function releaseQuickScanLock() {
  quickScanLocked = false;
  notifyQuickScanLockListeners();
}

export function isQuickScanLocked() {
  return quickScanLocked;
}

export function subscribeQuickScanLock(listener) {
  quickScanLockListeners.add(listener);
  return () => quickScanLockListeners.delete(listener);
}
