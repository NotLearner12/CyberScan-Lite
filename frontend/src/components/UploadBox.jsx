import { useEffect, useState } from 'react';
import {
  formatAgreement,
  formatProviderAssessment,
  formatProviderResult,
  formatProviderStatus,
  formatProviderWarning,
  formatThreatAssessment,
  formatVerdict,
  getProviderAssessmentTone,
  getProviderStatusTone,
  getRiskTone,
  getVerdictTone,
} from '../utils/scanTerminology';
import {
  acquireQuickScanLock,
  getSectionCache,
  isQuickScanLocked,
  releaseQuickScanLock,
  setSectionCache,
  subscribeQuickScanLock,
} from '../utils/sectionCache';
import { validateQuickScanSha256 } from '../utils/sha256Validation';

const SHOW_DETECTION_TEST = false;
const QUICK_SCAN_HASH_REPUTATION_URL =
  'http://127.0.0.1:8000/quick-scan/hash-reputation';

const ACCEPTED_FILE_TYPES = [
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.rtf',
  '.txt',
  '.csv',
  '.zip',
  '.rar',
  '.7z',
  '.tar',
  '.gz',
  '.exe',
  '.msi',
  '.dll',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.js',
  '.jar',
  '.py',
  '.ts',
  '.jsx',
  '.tsx',
  '.html',
  '.css',
  '.json',
  '.xml',
  '.yml',
  '.yaml',
  '.sh',
  '.apk',
];

const PROVIDER_LABELS = {
  virustotal: 'VirusTotal',
  malwarebazaar: 'MalwareBazaar',
  hybrid_analysis: 'Hybrid Analysis',
  circl: 'CIRCL',
  legacy: 'Threat Intelligence',
};

const PROVIDER_PURPOSES = {
  virustotal:
    'Multi-engine reputation check. It reports how many participating security engines flagged this exact hash.',
  malwarebazaar:
    'Known-malware repository check. It tells whether this exact hash appears in MalwareBazaar.',
  hybrid_analysis:
    'Sandbox report lookup. It checks whether this hash has previous detonation reports.',
  circl:
    'Known-file dataset check. It checks whether this hash appears in CIRCL known-file data.',
  legacy:
    'Older combined threat-intelligence response.',
};

function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) {
    return 'Size unavailable';
  }

  if (bytes < 1024) {
    return `${bytes} bytes`;
  }

  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }

  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(value) {
  if (!value) {
    return 'Unavailable';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString();
}

function getVerdictClass(value = '') {
  return `verdict-${getVerdictTone(value)}`;
}

function getSafeText(value, fallback = 'Unavailable') {
  if (value === null || value === undefined || value === '') {
    return fallback;
  }

  return String(value);
}

function normalizeProviderKey(rawKey) {
  return String(rawKey || 'unknown')
    .trim()
    .toLowerCase()
    .replaceAll('-', '_')
    .replaceAll(' ', '_');
}

function normalizeProvider(provider, fallbackKey = 'unknown') {
  const providerKey = normalizeProviderKey(
    provider.provider_key ||
      provider.provider ||
      provider.name ||
      fallbackKey
  );

  const details =
    provider.details && typeof provider.details === 'object'
      ? provider.details
      : {};

  const flaggedEngines = Array.isArray(provider.flagged_engines)
    ? provider.flagged_engines
    : Array.isArray(details.meaningful_detections)
      ? details.meaningful_detections
      : [];

  return {
    ...provider,
    provider_key: providerKey,
    provider_name:
      provider.provider_name ||
      provider.provider_label ||
      PROVIDER_LABELS[providerKey] ||
      provider.provider ||
      providerKey,
    status: provider.status,
    classification: provider.classification,
    assessment:
      provider.assessment ||
      provider.classification ||
      provider.result ||
      'unknown',
    detection_ratio: provider.detection_ratio,
    engines_checked:
      provider.engines_checked ??
      provider.total_engines ??
      provider.usable_engine_count ??
      null,
    source: provider.source,
    checked_at: provider.checked_at,
    message:
      provider.message ||
      provider.summary ||
      provider.reason ||
      '',
    summary:
      provider.summary ||
      provider.message ||
      '',
    details,
    found: provider.found,
    flagged_engines: flaggedEngines,
  };
}

function getProviderResults(threatIntelligence) {
  if (!threatIntelligence || typeof threatIntelligence !== 'object') {
    return [];
  }

  if (Array.isArray(threatIntelligence.provider_results)) {
    return threatIntelligence.provider_results
      .filter((provider) => provider && typeof provider === 'object')
      .map((provider, index) => normalizeProvider(provider, `provider_${index}`));
  }

  if (
    threatIntelligence.providers &&
    typeof threatIntelligence.providers === 'object' &&
    !Array.isArray(threatIntelligence.providers)
  ) {
    return Object.entries(threatIntelligence.providers)
      .filter(([, provider]) => provider && typeof provider === 'object')
      .map(([providerKey, provider]) => normalizeProvider(provider, providerKey));
  }

  const directProviderKeys = [
    'virustotal',
    'malwarebazaar',
    'hybrid_analysis',
    'circl',
  ];

  const directProviders = directProviderKeys
    .filter(
      (providerKey) =>
        threatIntelligence[providerKey] &&
        typeof threatIntelligence[providerKey] === 'object'
    )
    .map((providerKey) =>
      normalizeProvider(threatIntelligence[providerKey], providerKey)
    );

  if (directProviders.length > 0) {
    return directProviders;
  }

  return [
    normalizeProvider(
      {
        provider_key: threatIntelligence.primary_provider || 'legacy',
        provider_name:
          threatIntelligence.provider_name || 'Threat Intelligence',
        status: threatIntelligence.status,
        assessment: threatIntelligence.assessment,
        detection_ratio: threatIntelligence.detection_ratio,
        source: threatIntelligence.source,
        checked_at: threatIntelligence.checked_at,
        message: threatIntelligence.message || threatIntelligence.summary,
      },
      'legacy'
    ),
  ];
}

function getStatsEntries(stats) {
  if (!stats || typeof stats !== 'object') {
    return [];
  }

  return Object.entries(stats).filter(
    ([, value]) => value !== null && value !== undefined
  );
}

function getEngineName(engine) {
  return (
    engine.engine_name ||
    engine.engine ||
    engine.provider_name ||
    engine.provider_key ||
    'Unidentified engine'
  );
}

function getProviderName(provider) {
  return (
    provider.provider_name ||
    PROVIDER_LABELS[provider.provider_key] ||
    provider.provider_key ||
    'Unidentified provider'
  );
}

function getProviderPurpose(provider) {
  return (
    PROVIDER_PURPOSES[provider.provider_key] ||
    'Reputation or threat-intelligence provider.'
  );
}

function getProviderResultText(provider) {
  return formatProviderResult(provider);
}

function getProviderWarning(provider) {
  return formatProviderWarning(provider);
}

function getRepositoryMatchText(provider) {
  if (provider.found === true) {
    return formatProviderStatus('found');
  }

  if (provider.found === false) {
    return formatProviderStatus('not_found');
  }

  return 'No Conclusion';
}

function getProviderStatusClass(provider) {
  return `verdict-${getProviderStatusTone(provider.status)}`;
}

function getProviderStatusLabel(provider) {
  return formatProviderStatus(provider.status, provider);
}

function getEnabledProviderResults(providerResults) {
  return providerResults.filter(
    (provider) => String(provider.status || '').toLowerCase() !== 'disabled'
  );
}

function getAllFlaggedEngines(threatIntelligence, providerResults) {
  if (Array.isArray(threatIntelligence?.flagged_engines)) {
    return threatIntelligence.flagged_engines;
  }

  const virustotalProvider = providerResults.find(
    (provider) => provider.provider_key === 'virustotal'
  );

  if (Array.isArray(virustotalProvider?.flagged_engines)) {
    return virustotalProvider.flagged_engines;
  }

  return [];
}

function buildReportUrl(scanId) {
  if (!scanId) {
    return null;
  }

  return `http://127.0.0.1:8000/reports/${scanId}`;
}

function getBackendError(data, fallbackMessage) {
  const detail = data?.detail;

  return typeof detail === 'string' && detail.trim()
    ? detail
    : fallbackMessage;
}

function ProviderMatrix({ providerResults, enabledProviderResults }) {
  if (providerResults.length === 0) {
    return null;
  }

  return (
    <section className="stats-breakdown-card">
      <div className="flagged-heading">
        <div>
          <p className="section-kicker">Provider Evidence</p>
          <h4>Reputation Provider Matrix</h4>
        </div>

        <span className="verdict-badge verdict-unknown">
          {enabledProviderResults.length} provider
          {enabledProviderResults.length === 1 ? '' : 's'} checked
        </span>
      </div>

      <div className="info-grid">
        {providerResults.map((provider, index) => {
          const providerName = getProviderName(provider);
          const knownMaliciousSource =
            provider.provider_key === 'circl'
              ? provider.details?.metadata?.KnownMalicious
              : null;

          return (
            <article
              className="info-card"
              key={`${provider.provider_key}-${index}`}
            >
              <h3>{providerName}</h3>

              <p>{getProviderPurpose(provider)}</p>

              <p>
                <strong>Status:</strong>{' '}
                <span className={`risk-badge ${getProviderStatusClass(provider)}`}>
                  {getProviderStatusLabel(provider)}
                </span>
              </p>

              <p>
                <strong>Result:</strong> {getProviderResultText(provider)}
              </p>

              <p>
                <strong>Assessment:</strong>{' '}
                <span className={`risk-badge verdict-${getProviderAssessmentTone(provider.assessment)}`}>
                  {formatProviderAssessment(provider.assessment, provider.status)}
                </span>
              </p>

              {knownMaliciousSource && (
                <p>
                  <strong>Known-malicious source:</strong>{' '}
                  {getSafeText(knownMaliciousSource)}
                </p>
              )}

              {provider.provider_key === 'virustotal' && (
                <>
                  <p>
                    <strong>Detection ratio:</strong>{' '}
                    {getSafeText(provider.detection_ratio)}
                  </p>

                  <p>
                    <strong>Engines checked:</strong>{' '}
                    {provider.engines_checked ?? 'Unavailable'}
                  </p>

                  <p>
                    <strong>Flagged engines:</strong>{' '}
                    {provider.flagged_engines.length}
                  </p>
                </>
              )}

              {provider.provider_key === 'malwarebazaar' && (
                <>
                  <p>
                    <strong>Repository match:</strong>{' '}
                    {getRepositoryMatchText(provider)}
                  </p>

                  {provider.details?.signature && (
                    <p>
                      <strong>Signature:</strong> {provider.details.signature}
                    </p>
                  )}

                  {Array.isArray(provider.details?.tags) &&
                    provider.details.tags.length > 0 && (
                      <p>
                        <strong>Tags:</strong> {provider.details.tags.join(', ')}
                      </p>
                    )}
                </>
              )}

              {provider.checked_at && (
                <p>
                  <strong>Checked at:</strong> {formatDate(provider.checked_at)}
                </p>
              )}

              {(provider.message || provider.summary) && (
                <p>
                  <strong>Message:</strong>{' '}
                  {provider.message || provider.summary}
                </p>
              )}

              <p>
                <strong>CyberScan note:</strong> {getProviderWarning(provider)}
              </p>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function UploadBox() {
  const [scanMode, setScanMode] = useState(
    () => getSectionCache('quickScanMode') || 'file'
  );
  const [selectedFile, setSelectedFile] = useState(null);
  const [scanResult, setScanResult] = useState(
    () => getSectionCache('quickFileResult')
  );
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState('No scan has been completed yet.');
  const [hashValue, setHashValue] = useState(
    () => getSectionCache('quickHashResult')?.hash?.value || ''
  );
  const [hashError, setHashError] = useState(null);
  const [hashResult, setHashResult] = useState(
    () => getSectionCache('quickHashResult')
  );
  const [hashLoading, setHashLoading] = useState(false);
  const [hashStatus, setHashStatus] = useState(
    'Enter one SHA-256 hash to check its reputation.'
  );
  const [, setScanLockVersion] = useState(0);

  useEffect(
    () =>
      subscribeQuickScanLock(() => {
        setScanLockVersion((version) => version + 1);
      }),
    []
  );

  const isHashMode = scanMode === 'hash';
  const scanRunning = loading || hashLoading || isQuickScanLocked();
  const hashValidation = validateQuickScanSha256(hashValue);

  const handleModeChange = (nextMode) => {
    if (nextMode === scanMode || loading || hashLoading || isQuickScanLocked()) {
      return;
    }

    setScanMode(nextMode);
    setSectionCache('quickScanMode', nextMode);
    setSelectedFile(null);
    setScanResult(null);
    setSectionCache('quickFileResult', null);
    setStatus('No scan has been completed yet.');
    setHashValue('');
    setHashError(null);
    setHashResult(null);
    setSectionCache('quickHashResult', null);
    setHashStatus('Enter one SHA-256 hash to check its reputation.');
  };

  const handleFileChange = (event) => {
    const file = event.target.files[0] || null;

    setSelectedFile(file);
    setScanResult(null);
    setSectionCache('quickFileResult', null);

    if (file) {
      setStatus('File selected and ready for scanning.');
    } else {
      setStatus('No scan has been completed yet.');
    }
  };

  const handleScan = async () => {
    if (isHashMode || isQuickScanLocked()) {
      if (scanRunning) {
        setStatus(
          'A scan is already running. Wait for it to finish before starting another.'
        );
      }
      return;
    }

    if (!selectedFile) {
      setStatus('Please select a file first.');
      return;
    }

    const formData = new FormData();
    formData.append('file', selectedFile);

    if (!acquireQuickScanLock()) {
      setStatus(
        'A scan is already running. Wait for it to finish before starting another.'
      );
      return;
    }
    setLoading(true);
    setScanResult(null);
    setSectionCache('quickFileResult', null);
    setStatus('Uploading file to CyberScan backend...');

    try {
      const response = await fetch('http://127.0.0.1:8000/scan', {
        method: 'POST',
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || 'File upload failed.');
      }

      setScanResult(data);
      setSectionCache('quickFileResult', data);
      setSectionCache('quickScanMode', 'file');
      setStatus('File analysis completed successfully.');
    } catch (error) {
      console.error('Scan error:', error);

      setStatus(
        error instanceof Error
          ? error.message
          : 'An unexpected error occurred.'
      );
    } finally {
      setLoading(false);
      releaseQuickScanLock();
    }
  };

  const handleHashChange = (event) => {
    const nextValue = event.target.value;

    setHashValue(nextValue);
    setHashResult(null);
    setSectionCache('quickHashResult', null);
    setHashStatus('Enter one SHA-256 hash to check its reputation.');

    if (hashError) {
      setHashError(validateQuickScanSha256(nextValue).error);
    }
  };

  const handleHashBlur = () => {
    const validation = validateQuickScanSha256(hashValue);

    if (validation.normalizedValue) {
      setHashError(validation.error);
    }
  };

  const handleHashPaste = (event) => {
    event.preventDefault();

    const pastedValue = event.clipboardData?.getData('text') || '';
    const input = event.currentTarget;
    const selectionStart = input.selectionStart ?? hashValue.length;
    const selectionEnd = input.selectionEnd ?? hashValue.length;
    const nextValue = (
      hashValue.slice(0, selectionStart) +
      pastedValue +
      hashValue.slice(selectionEnd)
    ).trim();
    const validation = validateQuickScanSha256(nextValue);

    setHashValue(nextValue);
    setHashResult(null);
    setSectionCache('quickHashResult', null);
    setHashError(validation.error);
    setHashStatus('Enter one SHA-256 hash to check its reputation.');
  };

  const handleHashCheck = async () => {
    if (isQuickScanLocked()) {
      setHashStatus(
        'A scan is already running. Wait for it to finish before starting another.'
      );
      return;
    }

    const validation = validateQuickScanSha256(hashValue);

    if (!validation.isValid) {
      setHashError(validation.error);
      return;
    }

    if (!acquireQuickScanLock()) {
      setHashStatus(
        'A scan is already running. Wait for it to finish before starting another.'
      );
      return;
    }
    setHashLoading(true);
    setHashResult(null);
    setSectionCache('quickHashResult', null);
    setHashError(null);
    setHashStatus('Checking hash reputation with available providers...');

    try {
      const response = await fetch(QUICK_SCAN_HASH_REPUTATION_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          sha256: validation.normalizedValue,
        }),
      });
      const data = await response.json().catch(() => null);

      if (!response.ok) {
        throw new Error(
          getBackendError(
            data,
            'Unable to check this hash. Please try again.'
          )
        );
      }

      if (!data || typeof data !== 'object') {
        throw new Error('CyberScan returned an invalid reputation response.');
      }

      setHashValue(data.hash?.value || validation.normalizedValue);
      setHashResult(data);
      setSectionCache('quickHashResult', data);
      setSectionCache('quickScanMode', 'hash');
      setHashStatus('Hash reputation check completed.');
    } catch (error) {
      setHashStatus(
        error instanceof Error
          ? error.message
          : 'Unable to check this hash. Please try again.'
      );
    } finally {
      setHashLoading(false);
      releaseQuickScanLock();
    }
  };

  const handleHashKeyDown = (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      void handleHashCheck();
    }
  };

  const handleHashClear = () => {
    setHashValue('');
    setHashError(null);
    setHashResult(null);
    setSectionCache('quickHashResult', null);
    setHashStatus('Enter one SHA-256 hash to check its reputation.');
  };

  const activeResult = isHashMode ? hashResult : scanResult;
  const localAnalysis = scanResult?.local_analysis;
  const threatIntelligence = activeResult?.threat_intelligence;
  const finalVerdict = activeResult?.final_verdict;

  const findings = Array.isArray(localAnalysis?.findings)
    ? localAnalysis.findings
    : [];

  const providerResults = getProviderResults(threatIntelligence);
  const enabledProviderResults = getEnabledProviderResults(providerResults);
  const flaggedEngines = getAllFlaggedEngines(
    threatIntelligence,
    providerResults
  );
  const engineStats = getStatsEntries(threatIntelligence?.stats);

  const virustotalProvider = providerResults.find(
    (provider) => provider.provider_key === 'virustotal'
  );

  const finalDecisionValue =
    finalVerdict?.category ||
    finalVerdict?.decision ||
    finalVerdict?.verdict ||
    finalVerdict?.label ||
    'inconclusive';

  const finalDecision = activeResult
    ? formatVerdict(finalDecisionValue)
    : isHashMode
      ? 'Awaiting Check'
      : 'Awaiting Scan';

  const finalReasoning =
    finalVerdict?.reasoning ||
    finalVerdict?.reason ||
    (
      Array.isArray(finalVerdict?.reasons)
        ? finalVerdict.reasons.join(' ')
        : ''
    ) ||
    (isHashMode
      ? 'CyberScan will explain the provider evidence behind this hash reputation check.'
      : 'CyberScan will explain the reason behind the verdict after a scan is completed.');

  const finalRecommendation =
    finalVerdict?.recommendation ||
    (isHashMode
      ? 'CyberScan will suggest a cautious next step based on the available hash evidence.'
      : 'CyberScan will suggest what action to take after analysis.');

  const detectionRatio =
    finalVerdict?.detection_ratio ||
    threatIntelligence?.detection_ratio ||
    virustotalProvider?.detection_ratio ||
    'Unavailable';

  const threatAssessment = activeResult
    ? formatThreatAssessment(
        finalVerdict?.threat_assessment || threatIntelligence?.assessment
      )
    : 'Unavailable';

  const providerAgreement = activeResult
    ? formatAgreement(finalVerdict?.provider_agreement, {
        assessment:
          finalVerdict?.threat_assessment || threatIntelligence?.assessment,
        verdict: finalDecisionValue,
      })
    : 'Pending';

  const potentialImpact =
    finalVerdict?.potential_impact ||
    'Pending';

  const confidence =
    finalVerdict?.confidence ||
    'Pending';

  const enginesChecked =
    threatIntelligence?.engines_checked ??
    threatIntelligence?.total_engines ??
    threatIntelligence?.usable_engine_count ??
    virustotalProvider?.engines_checked ??
    null;

  const unavailableEngines =
    threatIntelligence?.unavailable_engines ??
    threatIntelligence?.unavailable_engine_count ??
    0;

  const reportUrl = buildReportUrl(scanResult?.scan_id);
  const hashReportUrl = buildReportUrl(hashResult?.scan_id);

  const providerSummaryText =
    enabledProviderResults.length > 0
      ? enabledProviderResults
          .map((provider) => getProviderName(provider))
          .join(', ')
      : 'Pending';

  return (
    <section className="quick-scan-room">
      <div
        className="quick-scan-mode-selector"
        role="tablist"
        aria-label="Quick Scan mode"
      >
        <button
          className={`quick-scan-mode-button ${
            !isHashMode ? 'active' : ''
          }`}
          id="quick-scan-file-tab"
          type="button"
          role="tab"
          aria-selected={!isHashMode}
          aria-controls="quick-scan-file-mode"
          disabled={scanRunning}
          onClick={() => handleModeChange('file')}
        >
          Upload File
        </button>

        <button
          className={`quick-scan-mode-button ${
            isHashMode ? 'active' : ''
          }`}
          id="quick-scan-hash-tab"
          type="button"
          role="tab"
          aria-selected={isHashMode}
          aria-controls="quick-scan-hash-mode"
          disabled={scanRunning}
          onClick={() => handleModeChange('hash')}
        >
          SHA-256 Hash
        </button>
      </div>

      {scanRunning && (
        <p className="quick-scan-lock-message" role="status" aria-live="polite">
          Finish the current scan before switching scan type.
        </p>
      )}

      <div className="scan-layout">
        {isHashMode ? (
          <div
            className="upload-card hash-reputation-intake"
            id="quick-scan-hash-mode"
            role="tabpanel"
            aria-labelledby="quick-scan-hash-tab"
          >
            <div className="upload-icon">#</div>

            <p className="section-kicker">SHA-256 Reputation Check</p>
            <h2>Check an existing file hash</h2>

            <p className="upload-description">
              Check an existing SHA-256 hash against CyberScan&apos;s reputation
              sources without uploading the file.
            </p>

            <div className="hash-input-group">
              <label className="hash-input-label" htmlFor="quick-scan-sha256">
                SHA-256 hash
              </label>

              <textarea
                className="hash-input"
                id="quick-scan-sha256"
                rows="1"
                value={hashValue}
                onChange={handleHashChange}
                onBlur={handleHashBlur}
                onPaste={handleHashPaste}
                onKeyDown={handleHashKeyDown}
                placeholder="Enter 64-character SHA-256 hash"
                spellCheck="false"
                autoComplete="off"
                autoCapitalize="off"
                aria-invalid={Boolean(hashError)}
                aria-describedby={
                  hashError
                    ? 'quick-scan-hash-help quick-scan-hash-counter quick-scan-hash-error'
                    : 'quick-scan-hash-help quick-scan-hash-counter'
                }
              />

              <div className="hash-input-meta">
                <span id="quick-scan-hash-counter">
                  {hashValue.length} / 64
                </span>

                {hashValidation.isValid && (
                  <span className="hash-input-valid">Ready</span>
                )}
              </div>
            </div>

            <p className="hash-input-help" id="quick-scan-hash-help">
              One SHA-256 hash per check.
            </p>

            {hashError && (
              <p
                className="hash-input-error"
                id="quick-scan-hash-error"
                role="alert"
              >
                {hashError}
              </p>
            )}

            <div className="hash-input-actions">
              <button
                className="hash-clear-button"
                type="button"
                disabled={scanRunning || (!hashValue && !hashResult)}
                onClick={handleHashClear}
              >
                Clear
              </button>

              <button
                className="scan-button hash-check-button"
                type="button"
                disabled={!hashValidation.isValid || scanRunning}
                onClick={handleHashCheck}
              >
                {hashLoading ? 'Checking reputation…' : 'Check Hash'}
              </button>
            </div>

            <p className="empty-state" role="status" aria-live="polite">
              {hashStatus}
            </p>
          </div>
        ) : (
        <div
          className="upload-card"
          id="quick-scan-file-mode"
          role="tabpanel"
          aria-labelledby="quick-scan-file-tab"
        >
          <div className="upload-icon">↑</div>

          <p className="section-kicker">Quick Scan Intake</p>
          <h2>Analyze a file before opening it</h2>

          <p className="upload-description">
            Upload one file and CyberScan will calculate fingerprints, run local
            identity checks, query available reputation providers, and return a
            clear open / caution / do-not-open decision.
          </p>

          <input
            className="file-input"
            type="file"
            accept={ACCEPTED_FILE_TYPES.join(',')}
            onChange={handleFileChange}
            disabled={scanRunning}
          />

          {selectedFile && (
            <div className="selected-file">
              <p>
                <strong>Selected:</strong> {selectedFile.name}
              </p>

              <p>
                <strong>Local size:</strong> {formatBytes(selectedFile.size)}
              </p>

              <p>
                <strong>Browser MIME:</strong>{' '}
                {selectedFile.type || 'Unavailable'}
              </p>
            </div>
          )}

          <button
            className="scan-button"
            type="button"
            disabled={!selectedFile || scanRunning}
            onClick={handleScan}
          >
            {loading ? 'Scanning file...' : 'Start Quick Scan'}
          </button>

          {SHOW_DETECTION_TEST && (
            <button
              className="scan-button detection-test-button"
              type="button"
            >
              Load Detection Test
            </button>
          )}

          <p className="empty-state">{status}</p>
        </div>
        )}

        <aside className="verdict-preview-card">
          <div>
            <p className="section-kicker">
              {isHashMode ? 'Reputation Summary' : 'Final Decision'}
            </p>

            <h2 className={getVerdictClass(finalDecisionValue)}>
              {finalDecision}
            </h2>

            <section className="verdict-explanation-block">
              <h3>Reasoning</h3>
              <p>
                {activeResult
                  ? finalReasoning
                  : isHashMode
                    ? 'CyberScan will explain the provider evidence behind the hash reputation check. No local file analysis is available.'
                    : 'CyberScan will explain the evidence behind the verdict after a scan is completed.'}
              </p>
            </section>

            <section className="verdict-explanation-block">
              <h3>Recommendation</h3>
              <p>
                {activeResult
                  ? finalRecommendation
                  : isHashMode
                    ? 'CyberScan will suggest a cautious next step based on available hash evidence.'
                    : 'CyberScan will suggest whether to open, avoid, isolate, or verify the file.'}
              </p>
            </section>
          </div>

          <div className="verdict-metrics">
            <div>
              <span>Confidence</span>
              <strong>{confidence}</strong>
            </div>

            <div>
              <span>Potential Impact</span>
              <strong>{potentialImpact}</strong>
            </div>

            <div>
              <span>Provider Agreement</span>
              <strong>{providerAgreement}</strong>
            </div>

            <div>
              <span>Detection Ratio</span>
              <strong>{activeResult ? detectionRatio : 'Pending'}</strong>
            </div>

            <div>
              <span>Providers</span>
              <strong>{activeResult ? providerSummaryText : 'Pending'}</strong>
            </div>
          </div>
        </aside>
      </div>

      {scanResult && !isHashMode && (
        <div className="scan-result investigation-board">
          <div className="result-header">
            <div>
              <p className="section-kicker">Investigation Output</p>
              <h3>{scanResult.file_name}</h3>
              <p>
                CyberScan completed the analysis and prepared the evidence below.
              </p>
            </div>

            <div className="history-meta">
                <span className={`verdict-badge ${getVerdictClass(finalDecisionValue)}`}>
                {finalDecision}
              </span>

              {reportUrl && (
                <a
                  className="report-link"
                  href={reportUrl}
                  target="_blank"
                  rel="noreferrer"
                >
                  Download Report
                </a>
              )}
            </div>
          </div>

          <div className="evidence-grid">
            <article className="evidence-card">
              <h4>File Identity</h4>

              <p>
                <strong>Detected type:</strong>{' '}
                {localAnalysis?.detected_type || 'Not identified'}
              </p>

              <p>
                <strong>Extension:</strong>{' '}
                {localAnalysis?.extension || 'Not identified'}
              </p>

              <p>
                <strong>Size:</strong> {formatBytes(scanResult.file_size)}
              </p>

              <p>
                <strong>MIME type:</strong>{' '}
                {scanResult.mime_type || 'Not identified'}
              </p>
            </article>

            <article className="evidence-card hash-section">
              <h4>File Fingerprints</h4>

              <p>
                <strong>MD5</strong>
                <span className="hash-value">
                  {scanResult.hashes?.md5 || 'Unavailable'}
                </span>
              </p>

              <p>
                <strong>SHA-1</strong>
                <span className="hash-value">
                  {scanResult.hashes?.sha1 || 'Unavailable'}
                </span>
              </p>

              <p>
                <strong>SHA-256</strong>
                <span className="hash-value">
                  {scanResult.hashes?.sha256 || 'Unavailable'}
                </span>
              </p>
            </article>

            {localAnalysis && (
              <article className="evidence-card local-analysis">
                <h4>Local Analysis</h4>

                <p>
                  <strong>Local risk:</strong>{' '}
                  <span className={`risk-badge verdict-${getRiskTone(localAnalysis.risk_bucket)}`}>
                    {localAnalysis.risk_bucket || 'Inconclusive'}
                  </span>
                </p>

                <p>
                  <strong>Risk score:</strong>{' '}
                  {localAnalysis.risk_score ?? 'Unavailable'}
                </p>

                <h5>Findings</h5>

                {findings.length > 0 ? (
                  <ul>
                    {findings.map((finding, index) => (
                      <li key={`${finding}-${index}`}>{finding}</li>
                    ))}
                  </ul>
                ) : (
                  <p>No local findings were returned.</p>
                )}
              </article>
            )}

            {threatIntelligence && (
              <article className="evidence-card threat-intelligence">
                <h4>Threat Intelligence Summary</h4>

                <p>
                  <strong>Status:</strong>{' '}
                  {formatProviderStatus(
                    threatIntelligence.status,
                    threatIntelligence
                  )}
                </p>

                <p>
                  <strong>Source:</strong>{' '}
                  {getSafeText(threatIntelligence.source)}
                </p>

                <p>
                  <strong>Detection ratio:</strong> {detectionRatio}
                </p>

                <p>
                  <strong>Engines checked:</strong>{' '}
                  {enginesChecked ?? 'Unavailable'}
                </p>

                {unavailableEngines > 0 && (
                  <p>
                    <strong>Unavailable / unsupported:</strong>{' '}
                    {unavailableEngines}
                  </p>
                )}

                <p>
                  <strong>Assessment:</strong> {threatAssessment}
                </p>

                {threatIntelligence.checked_at && (
                  <p>
                    <strong>Checked at:</strong>{' '}
                    {formatDate(threatIntelligence.checked_at)}
                  </p>
                )}

                <p>
                  <strong>Important:</strong>{' '}
                  No detection, Not Found, disabled, or unavailable provider
                  evidence does not prove that the file is safe.
                </p>
              </article>
            )}
          </div>

          <ProviderMatrix
            providerResults={providerResults}
            enabledProviderResults={enabledProviderResults}
          />

          {engineStats.length > 0 && (
            <section className="stats-breakdown-card">
              <h4>Engine Statistics</h4>

              <div className="vt-stats">
                {engineStats.map(([key, value]) => (
                  <p key={key}>
                    <strong>{key}:</strong> {value}
                  </p>
                ))}
              </div>
            </section>
          )}

          <section className="flagged-engines">
            <div className="flagged-heading">
              <div>
                <p className="section-kicker">Detection Evidence</p>
                <h4>Flagged Security Engines</h4>
              </div>

              <span
                className={`verdict-badge ${
                  flaggedEngines.length > 0
                    ? 'verdict-dangerous'
                    : 'verdict-unknown'
                }`}
              >
                {flaggedEngines.length} flagged
              </span>
            </div>

            {flaggedEngines.length > 0 ? (
              <div className="engine-list">
                {flaggedEngines.map((engine, index) => {
                  const engineName = getEngineName(engine);

                  return (
                    <div
                      className="flagged-engine-card"
                      key={`${engineName}-${index}`}
                    >
                      <div>
                        <strong>{engineName}</strong>
                        <span>
                          {formatProviderAssessment(engine.category)}
                        </span>
                      </div>

                      <p>{engine.result || 'No detection label provided'}</p>

                      <div className="engine-meta">
                        {(engine.provider_name || engine.provider_key) && (
                          <span>
                            Provider:{' '}
                            {engine.provider_name || engine.provider_key}
                          </span>
                        )}

                        {engine.method && <span>Method: {engine.method}</span>}

                        {engine.engine_version && (
                          <span>Version: {engine.engine_version}</span>
                        )}

                        {engine.engine_update && (
                          <span>Updated: {engine.engine_update}</span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <article className="info-card">
                <h3>No flagged engines</h3>
                <p>
                  No enabled security engine or reputation provider returned
                    malicious evidence for this file. This does not prove the file
                    is safe.
                </p>
              </article>
            )}
          </section>
        </div>
      )}

      {hashResult && isHashMode && (
        <div className="scan-result investigation-board hash-reputation-result">
          <div className="result-header">
            <div>
              <p className="section-kicker">Hash Reputation Result</p>
              <h3>SHA-256 reputation check</h3>
              <p>{hashResult.message || 'Hash reputation lookup completed.'}</p>
            </div>

            <div className="history-meta">
              <span className={`verdict-badge ${getVerdictClass(finalDecisionValue)}`}>
                {finalDecision}
              </span>

              {hashReportUrl && (
                <a
                  className="report-link"
                  href={hashReportUrl}
                  target="_blank"
                  rel="noreferrer"
                >
                  Download Report
                </a>
              )}
            </div>
          </div>

          <div className="evidence-grid">
            <article className="evidence-card hash-section">
              <h4>SHA-256</h4>
              <span className="hash-value">
                {hashResult.hash?.value || hashValidation.normalizedValue}
              </span>
              <p>
                <strong>Check type:</strong> Reputation only
              </p>
            </article>

            {threatIntelligence && (
              <article className="evidence-card threat-intelligence">
                <h4>Reputation Summary</h4>

                <p>
                  <strong>Status:</strong>{' '}
                  {formatProviderStatus(
                    threatIntelligence.status,
                    threatIntelligence
                  )}
                </p>

                <p>
                  <strong>Assessment:</strong> {threatAssessment}
                </p>

                <p>
                  <strong>Detection ratio:</strong> {detectionRatio}
                </p>

                <p>
                  <strong>Engines checked:</strong>{' '}
                  {enginesChecked ?? 'Unavailable'}
                </p>

                {threatIntelligence.checked_at && (
                  <p>
                    <strong>Checked at:</strong>{' '}
                    {formatDate(threatIntelligence.checked_at)}
                  </p>
                )}
              </article>
            )}
          </div>

          <p className="hash-reputation-note">
            No local file analysis was performed because only a SHA-256 hash was
            provided.
          </p>

          <ProviderMatrix
            providerResults={providerResults}
            enabledProviderResults={enabledProviderResults}
          />
        </div>
      )}
    </section>
  );
}

export default UploadBox;
