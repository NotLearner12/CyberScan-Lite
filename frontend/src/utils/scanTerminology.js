/*
 * CyberScan presentation vocabulary.
 *
 * These labels are intentionally separate from API values.  In particular:
 * not_found is not clean, unavailable is not clean, found is not safe, and
 * zero detections is not a guarantee.  Provider status describes operation;
 * provider assessment describes evidence; scan status describes execution.
 */

const VERDICT_LABELS = {
  clean: 'No Known Threats Detected',
  no_threats_detected: 'No Known Threats Detected',
  suspicious: 'Suspicious',
  dangerous: 'Dangerous',
  malicious: 'Dangerous',
  inconclusive: 'Inconclusive',
  unknown: 'Inconclusive',
};

const PROVIDER_STATUS_LABELS = {
  found: 'Found',
  not_found: 'Not Found',
  unknown: 'Inconclusive',
  unavailable: 'Unavailable',
  disabled: 'Unavailable',
  rate_limited: 'Rate Limited',
  timeout: 'Timed Out',
  auth_error: 'Authentication Error',
  error: 'Provider Error',
  provider_error: 'Provider Error',
};

const PROVIDER_ASSESSMENT_LABELS = {
  clean: 'No Malicious Evidence Detected',
  malicious: 'Malicious Evidence Detected',
  suspicious: 'Suspicious Evidence Detected',
  inconclusive: 'Inconclusive',
};

const PROVIDER_USAGE_STATUS_LABELS = {
  ready: 'Ready',
  healthy: 'Healthy',
  attention: 'Attention',
  rate_limited: 'Rate Limited',
  auth_error: 'Authentication Error',
  not_configured: 'Not Configured',
  unknown: 'Unknown',
};

const PROVIDER_USAGE_PRESENTATION = {
  virustotal: {
    description: 'Multi-engine reputation evidence',
    quotaLabel: 'Not refreshed',
    quotaHelper:
      'CyberScan currently tracks its own VirusTotal requests. Provider account quota is not currently fetched.',
  },
  hybrid_analysis: {
    description: 'Prior sandbox/report intelligence via hash lookup',
    quotaLabel: 'Hash lookup quota not exposed',
    quotaHelper:
      'CyberScan uses Hybrid Analysis for hash lookup only. Submission quota does not represent this usage.',
  },
  malwarebazaar: {
    description: 'Known-malware repository lookup',
    quotaLabel: 'Not exposed',
    quotaHelper:
      "Community API uses fair-use access. Usage shown here is CyberScan's own request count.",
  },
  circl: {
    description: 'Known-file and malicious-context lookup',
    providerType: 'Public lookup',
    quotaLabel: 'Not exposed',
    quotaHelper:
      'CIRCL Hashlookup is used as a public lookup service; provider-reported quota is not exposed.',
  },
};

function normalizeKey(value) {
  return String(value || '')
    .trim()
    .toLowerCase()
    .replaceAll('-', '_')
    .replaceAll(' ', '_');
}

export function formatVerdict(value) {
  const key = normalizeKey(value);
  return VERDICT_LABELS[key] || VERDICT_LABELS.inconclusive;
}

export function getVerdictTone(value) {
  const key = normalizeKey(value);

  if (key === 'clean' || key === 'no_threats_detected') {
    return 'clean';
  }

  if (key === 'suspicious') {
    return 'suspicious';
  }

  if (key === 'dangerous' || key === 'malicious') {
    return 'dangerous';
  }

  return 'unknown';
}

export function getRiskTone(value) {
  const key = normalizeKey(value);

  if (key === 'low') {
    return 'clean';
  }

  if (key === 'medium') {
    return 'suspicious';
  }

  if (key === 'high' || key === 'critical') {
    return 'dangerous';
  }

  return 'unknown';
}

export function formatProviderStatus(status, provider = {}) {
  const key = normalizeKey(status);

  // Older cached MalwareBazaar rows used unknown/unavailable for a definitive
  // repository miss. Preserve the evidence while presenting the current term.
  if (
    provider.provider_key === 'malwarebazaar' &&
    (key === 'unknown' || key === 'unavailable') &&
    (provider.found === false || normalizeKey(provider.classification) === 'not_found')
  ) {
    return PROVIDER_STATUS_LABELS.not_found;
  }

  return PROVIDER_STATUS_LABELS[key] || 'Unavailable';
}

export function getProviderStatusTone(status) {
  const key = normalizeKey(status);

  if (key === 'rate_limited' || key === 'timeout') {
    return 'suspicious';
  }

  if (key === 'auth_error' || key === 'error' || key === 'provider_error') {
    return 'dangerous';
  }

  return 'unknown';
}

export function formatProviderUsageStatus(status) {
  const key = normalizeKey(status);
  return PROVIDER_USAGE_STATUS_LABELS[key] || 'Unknown';
}

export function getProviderUsageTone(status) {
  const key = normalizeKey(status);

  if (key === 'ready' || key === 'healthy') {
    return 'healthy';
  }

  if (key === 'attention' || key === 'rate_limited') {
    return 'attention';
  }

  if (key === 'auth_error') {
    return 'auth-error';
  }

  if (key === 'not_configured' || key === 'unknown') {
    return 'neutral';
  }

  return 'neutral';
}

export function formatProviderUsageRemaining(value) {
  if (value !== null && value !== undefined && value !== '') {
    return String(value);
  }

  return 'Not exposed';
}

export function getProviderUsagePresentation(providerKey) {
  const key = normalizeKey(providerKey);

  return (
    PROVIDER_USAGE_PRESENTATION[key] || {
      description: 'Provider reputation context',
      quotaLabel: 'Not exposed',
      quotaHelper:
        'CyberScan tracks its own provider activity. Provider account quota is not currently fetched.',
    }
  );
}

export function getProviderUsageMetrics(provider = {}) {
  const count = (value) => {
    if (value === null || value === undefined || value === '') {
      return '—';
    }

    const numericValue = Number(value);
    return Number.isFinite(numericValue) && numericValue >= 0
      ? String(numericValue)
      : '—';
  };

  return {
    apiCallsToday: count(provider.api_calls_today),
    cacheHitsToday: count(provider.cache_hits_today),
    lastStatus: formatProviderUsageStatus(provider.status),
  };
}

export function formatProviderHealthSummary(
  summary,
  providerCount = 0
) {
  const operational = Number(summary?.operational_providers);
  const total = Number(summary?.total_providers);

  if (
    Number.isFinite(operational)
    && Number.isFinite(total)
    && operational >= 0
    && total >= operational
  ) {
    return `${operational} / ${total} operational`;
  }

  return `${Number(providerCount) || 0} providers monitored`;
}

export function formatProviderAssessment(assessment, status = '') {
  const key = normalizeKey(assessment);
  const statusKey = normalizeKey(status);

  if (key === 'clean') {
    return PROVIDER_ASSESSMENT_LABELS.clean;
  }

  if (key === 'malicious') {
    return PROVIDER_ASSESSMENT_LABELS.malicious;
  }

  if (key === 'suspicious') {
    return PROVIDER_ASSESSMENT_LABELS.suspicious;
  }

  if (key === 'inconclusive' || (key === 'unknown' && statusKey === 'found')) {
    return PROVIDER_ASSESSMENT_LABELS.inconclusive;
  }

  // Operational misses/failures provide no conclusion, not a clean result.
  if (
    statusKey === 'not_found' ||
    statusKey === 'unavailable' ||
    statusKey === 'disabled' ||
    statusKey === 'rate_limited' ||
    statusKey === 'timeout' ||
    statusKey === 'auth_error' ||
    statusKey === 'error' ||
    statusKey === 'provider_error'
  ) {
    return 'No Conclusion';
  }

  return 'No Conclusion';
}

export function getProviderAssessmentTone(assessment) {
  const key = normalizeKey(assessment);

  if (key === 'clean') {
    return 'clean';
  }

  if (key === 'suspicious') {
    return 'suspicious';
  }

  if (key === 'malicious') {
    return 'dangerous';
  }

  return 'unknown';
}

export function formatThreatAssessment(assessment) {
  const key = normalizeKey(assessment);

  if (key === 'clean') {
    return 'No Known Malicious Evidence';
  }

  if (key === 'suspicious') {
    return 'Suspicious Evidence';
  }

  if (key === 'malicious' || key === 'dangerous') {
    return 'Malicious Evidence';
  }

  return 'Inconclusive';
}

export function formatAgreement(value, { assessment, verdict } = {}) {
  const key = normalizeKey(value);
  const assessmentKey = normalizeKey(assessment);
  const verdictKey = normalizeKey(verdict);

  if (!key) {
    return 'Not recorded';
  }

  if (key === 'strong') {
    if (
      assessmentKey === 'malicious' ||
      assessmentKey === 'suspicious' ||
      verdictKey === 'dangerous' ||
      verdictKey === 'malicious'
    ) {
      return 'Strong agreement';
    }

    if (
      assessmentKey === 'clean' ||
      verdictKey === 'clean' ||
      verdictKey === 'no_threats_detected' ||
      verdictKey === 'no_known_threats_detected'
    ) {
      return 'No Contradictory Malicious Evidence';
    }

    return 'Consistent';
  }

  if (key === 'moderate') {
    return 'Consistent';
  }

  if (key === 'weak') {
    return 'Limited consistency';
  }

  return 'Insufficient evidence';
}

export function formatScanStatus(status) {
  const key = normalizeKey(status);

  if (key === 'completed' || key === 'complete') {
    return 'Completed';
  }

  if (key === 'partial') {
    return 'Partial';
  }

  if (key === 'error' || key === 'failed') {
    return 'Error';
  }

  if (key === 'pending' || key === 'queued') {
    return 'Pending';
  }

  if (key === 'running' || key === 'scanning') {
    return 'Running';
  }

  return status ? String(status) : '—';
}

export function formatProviderResult(provider = {}) {
  const providerKey = normalizeKey(provider.provider_key);
  const status = normalizeKey(provider.status);
  const classification = normalizeKey(provider.classification);

  if (status === 'disabled') {
    return 'Unavailable for this scan';
  }

  if (status === 'auth_error') {
    return 'Authentication could not be completed';
  }

  if (status === 'rate_limited') {
    return 'Provider rate limit reached';
  }

  if (status === 'timeout') {
    return 'Provider request timed out';
  }

  if (status === 'unavailable' || status === 'provider_error' || status === 'error') {
    return 'Provider could not return evidence';
  }

  if (providerKey === 'virustotal') {
    if (provider.found === false || classification === 'not_found') {
      return 'No VirusTotal file report found for this hash';
    }

    if (classification === 'malicious') {
      return 'Multiple engines flagged this hash as malicious';
    }

    if (classification === 'suspicious') {
      return 'Some engines flagged this hash';
    }

    if (classification === 'not_detected') {
      return 'No participating engines flagged this hash';
    }

    return 'VirusTotal checked this hash';
  }

  if (providerKey === 'malwarebazaar') {
    if (provider.found === true || classification === 'malicious') {
      return 'Hash found in known-malware repository';
    }

    if (provider.found === false || classification === 'not_found') {
      return 'Hash not found in MalwareBazaar';
    }

    return 'MalwareBazaar checked this hash';
  }

  if (providerKey === 'hybrid_analysis') {
    if (provider.found === false || status === 'not_found' || classification === 'not_found') {
      return 'Hash not found in Hybrid Analysis';
    }

    if (classification === 'malicious') {
      return 'Hybrid Analysis returned a malicious report verdict';
    }

    if (classification === 'suspicious') {
      return 'Hybrid Analysis returned a suspicious report verdict';
    }

    if (classification === 'inconclusive' || (provider.found === true && classification === 'unknown')) {
      return 'Hash found in Hybrid Analysis without a decisive report verdict';
    }

    return 'Hybrid Analysis checked this hash';
  }

  if (providerKey === 'circl') {
    if (provider.found === false || status === 'not_found' || classification === 'not_found') {
      return 'Hash not found in CIRCL Hashlookup';
    }

    if (provider.found === true) {
      const providerMessage = String(provider.message || provider.summary || '').trim();

      if (providerMessage) {
        return providerMessage;
      }

      return 'Hash found in CIRCL known-file dataset';
    }

    return 'CIRCL Hashlookup checked this hash';
  }

  return formatProviderAssessment(provider.assessment, provider.status);
}

export function formatProviderWarning(provider = {}) {
  const providerKey = normalizeKey(provider.provider_key);
  const status = normalizeKey(provider.status);

  if (status === 'disabled') {
    return 'This provider was unavailable for this scan.';
  }

  if (providerKey === 'virustotal') {
    return 'Zero detections does not prove the file is safe.';
  }

  if (providerKey === 'malwarebazaar') {
    return 'Not Found does not prove the file is safe.';
  }

  if (providerKey === 'hybrid_analysis') {
    return 'A missing or inconclusive sandbox report is not proof the file is safe.';
  }

  if (providerKey === 'circl') {
    return 'Known-file evidence is context only; it does not prove the file is safe.';
  }

  return 'Provider evidence supports the verdict but does not replace CyberScan local analysis.';
}
