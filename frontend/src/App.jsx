import { useState } from 'react';

import './App.css';
import AppShell from './components/shell/AppShell.jsx';
import BackendStatus from './components/BackendStatus.jsx';
import DashboardStats from './components/DashboardStats.jsx';
import DownloadsTable from './components/DownloadsTable.jsx';
import HistoryTable from './components/HistoryTable.jsx';
import { SIDEBAR_NAVIGATION } from './components/shell/sidebarNavigation.js';
import UploadBox from './components/UploadBox.jsx';
import { AuthPrompt } from './auth/AuthPrompt.jsx';
import { useAuth } from './auth/useAuth.js';
import {
  clearSectionCache,
  isQuickScanLocked,
} from './utils/sectionCache';

function App() {
  const { user } = useAuth();
  const [dashboardRefreshKey, setDashboardRefreshKey] = useState(0);
  const [historyRefreshKey, setHistoryRefreshKey] = useState(0);
  const [downloadsRefreshKey, setDownloadsRefreshKey] = useState(0);
  const [quickScanResetKey, setQuickScanResetKey] = useState(0);
  const [activeModule, setActiveModule] = useState(null);

  const handleQuickScanRefresh = () => {
    if (isQuickScanLocked()) {
      return;
    }

    clearSectionCache('quickScanMode', 'quickFileResult', 'quickHashResult');
    setQuickScanResetKey((current) => current + 1);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const refreshDashboard = () => {
    setDashboardRefreshKey((current) => current + 1);
  };

  const refreshHistory = () => {
    setHistoryRefreshKey((current) => current + 1);
  };

  const refreshDownloads = () => {
    setDownloadsRefreshKey((current) => current + 1);
  };

  const openModule = (moduleId) => {
    if (moduleId === 'dashboard') {
      setActiveModule(null);
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    setActiveModule(moduleId);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const returnToCommandHall = () => {
    setActiveModule(null);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const renderModuleWorkspace = () => {
    if (activeModule === 'quick-scan') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Quick Scan</p>
              <h2>Quick Scan</h2>
              <p>
                Upload a file for local analysis and reputation checks, or check
                one SHA-256 hash against available reputation providers.
              </p>
            </div>

            <button
              className="module-refresh-button"
              type="button"
              onClick={handleQuickScanRefresh}
              aria-label="Refresh the Quick Scan page"
            >
              Refresh
            </button>
          </div>

          {user ? <UploadBox key={quickScanResetKey} /> : <AuthPrompt />}
        </section>
      );
    }

    if (activeModule === 'threat-intelligence') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Reputation Layer</p>
              <h2>Threat Intelligence</h2>
              <p>
                This module handles provider reputation, detection ratios,
                provider agreement, flagged engines, cache freshness, and
                unavailable-provider states.
              </p>
            </div>

            <span className="module-status active">Active</span>
          </div>

          <div className="info-grid">
            <article className="info-card">
              <h3>Provider Core</h3>
              <p>
                VirusTotal is active. MalwareBazaar is supported when its API
                key is configured.
              </p>
            </article>

            <article className="info-card">
              <h3>Current Output</h3>
              <p>
                CyberScan records provider status, assessment, detection ratio,
                flagged engines, source, and checked time.
              </p>
            </article>

            <article className="info-card">
              <h3>Next Providers</h3>
              <p>
                MetaDefender and local ClamAV can be added later without
                changing the scan route.
              </p>
            </article>
          </div>
        </section>
      );
    }

    if (activeModule === 'file-investigation') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">File Evidence</p>
              <h2>File Investigation</h2>
              <p>
                This area focuses on file identity, metadata, extension checks,
                MIME mismatch, hash fingerprints, and deeper static analysis
                later.
              </p>
            </div>

            <span className="module-status basic">Basic</span>
          </div>

          <div className="info-grid">
            <article className="info-card">
              <h3>File Identity</h3>
              <p>Filename, extension, MIME type, detected type, and file size.</p>
            </article>

            <article className="info-card">
              <h3>Fingerprints</h3>
              <p>MD5, SHA-1, and SHA-256 hashes identify the exact file.</p>
            </article>

            <article className="info-card">
              <h3>Future Static Analysis</h3>
              <p>PE analysis, PDF checks, DOCX macro checks, and ZIP inspection.</p>
            </article>
          </div>
        </section>
      );
    }

    if (activeModule === 'reports') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Investigation Output</p>
              <h2>Reports</h2>
              <p>
                CyberScan generates PDF reports with file details, hashes,
                local analysis, provider evidence, final verdict reasoning, and
                recommended actions.
              </p>
            </div>

            <span className="module-status active">Active</span>
          </div>

          <div className="info-grid">
            <article className="info-card">
              <h3>Report Contents</h3>
              <p>
                Each report includes scan summary, fingerprints, local findings,
                provider evidence, engine statistics, and recommendations.
              </p>
            </article>

            <article className="info-card">
              <h3>Provider Matrix</h3>
              <p>
                Reports can show provider status, assessment, detection ratio,
                and source for available threat-intelligence providers.
              </p>
            </article>

            <article className="info-card">
              <h3>Access</h3>
              <p>
                Report links appear in scan history after a file has been
                scanned and stored.
              </p>
            </article>
          </div>
        </section>
      );
    }

    if (activeModule === 'history') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Evidence Log</p>
              <h2>Scan History</h2>
              <p>
                Previous scans, verdicts, timestamps, risk levels, and report
                links are shown here.
              </p>
            </div>

            <span className="module-status active">Active</span>
          </div>

          {user ? (
            <HistoryTable
              refreshKey={historyRefreshKey}
              onRefresh={refreshHistory}
            />
          ) : <AuthPrompt title="Sign in to view your scan history" />}
        </section>
      );
    }

    if (activeModule === 'system-status') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Platform Health</p>
              <h2>System Status</h2>
              <p>
                This area shows backend availability now. Later it will show
                provider health, cache status, API limits, and offline/local
                scan mode.
              </p>
            </div>

            <span className="module-status active">Active</span>
          </div>

          <div className="status-panel">
            <BackendStatus />

            <div className="info-grid">
              <article className="info-card">
                <h3>Backend</h3>
                <p>FastAPI service health check.</p>
              </article>

              <article className="info-card">
                <h3>Database</h3>
                <p>SQLite stores scan history and threat intelligence cache.</p>
              </article>

              <article className="info-card">
                <h3>Provider Mode</h3>
                <p>Online lookup now. Offline ClamAV mode planned later.</p>
              </article>
            </div>
          </div>
      </section>
      );
    }

    if (activeModule === 'downloads') {
      return (
        <section className="workspace-card module-room">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">Downloads</p>
              <h2>Generated Reports</h2>
              <p>
                Downloadable reports from completed CyberScan scans are
                collected here in one compact library.
              </p>
            </div>

            <span className="downloads-status">Report library</span>
          </div>

          {user ? (
            <DownloadsTable
              refreshKey={downloadsRefreshKey}
              onRefresh={refreshDownloads}
            />
          ) : <AuthPrompt title="Sign in to download your reports" />}
        </section>
      );
    }

    if (activeModule === 'about') {
      return (
        <section className="workspace-card module-room about-workspace">
          <div className="workspace-heading about-hero">
            <div>
              <p className="section-kicker">CyberScan Lite</p>
              <h2>About CyberScan Lite</h2>
              <p>
                File and hash safety analysis before opening unknown files.
              </p>
            </div>

            <span className="about-stage">Local demo stage</span>
          </div>

          <div className="about-grid about-overview-grid">
            <article className="about-card about-card-wide">
              <p className="about-card-label">About CyberScan Lite</p>
              <h3>Evidence before opening a file</h3>
              <p>
                CyberScan Lite is a file-safety analysis web application that
                helps users evaluate a file or SHA-256 hash before opening it.
                It combines first-party backend analysis with external
                reputation evidence to produce an explainable verdict instead
                of raw scanner results alone.
              </p>
            </article>

            <article className="about-card">
              <p className="about-card-label">How It Works</p>
              <h3>Signals are combined, not assumed</h3>
              <p>
                CyberScan validates the supplied input, gathers the checks
                available for that mode, normalizes provider results, and
                presents the evidence behind a verdict.
              </p>
            </article>
          </div>

          <section className="about-section" aria-labelledby="about-scan-modes">
            <div className="about-section-heading">
              <p className="section-kicker">Quick Scan Modes</p>
              <h3 id="about-scan-modes">Choose the evidence available</h3>
            </div>

            <div className="about-grid about-mode-grid">
              <article className="about-card">
                <h4>File Upload Scan</h4>
                <p>
                  The backend validates the uploaded file, computes hashes,
                  performs local static checks, queries reputation providers
                  using hashes, and returns a verdict with supporting evidence.
                </p>
              </article>

              <article className="about-card">
                <h4>SHA-256 Hash Check</h4>
                <p>
                  Submit one SHA-256 hash for reputation lookup only. No local
                  file analysis is performed because the actual file is not
                  provided.
                </p>
              </article>
            </div>
          </section>

          <section className="about-section" aria-labelledby="about-verdicts">
            <div className="about-section-heading">
              <p className="section-kicker">Verdict Meanings</p>
              <h3 id="about-verdicts">A verdict reflects available evidence</h3>
            </div>

            <div className="about-verdict-grid">
              <article className="about-verdict about-verdict-clear">
                <h4>No Known Threats Detected</h4>
                <p>No known malicious evidence was found from the available checks.</p>
              </article>

              <article className="about-verdict about-verdict-suspicious">
                <h4>Suspicious</h4>
                <p>Warning signs or weak malicious indicators were found.</p>
              </article>

              <article className="about-verdict about-verdict-dangerous">
                <h4>Dangerous</h4>
                <p>Strong malicious evidence was found from one or more sources.</p>
              </article>

              <article className="about-verdict about-verdict-inconclusive">
                <h4>Inconclusive</h4>
                <p>The available evidence is not enough for a confident decision.</p>
              </article>
            </div>
          </section>

          <div className="about-grid about-information-grid">
            <article className="about-card">
              <p className="about-card-label">Reputation Providers</p>
              <h3>Supporting signals, not guarantees</h3>
              <p>
                CyberScan uses VirusTotal, MalwareBazaar, Hybrid Analysis, and
                CIRCL Hashlookup. Results are normalized so that <code>not_found</code>,
                {' '}unavailable responses, and zero detections are not treated as
                proof that a file is safe.
              </p>
            </article>

            <article className="about-card about-limitations">
              <p className="about-card-label">What CyberScan Lite Is Not</p>
              <ul>
                <li>Not an antivirus or a guarantee of file safety.</li>
                <li>Does not execute files or detonate samples.</li>
                <li>Does not replace endpoint protection software.</li>
                <li>Cannot perform local file analysis in hash-only mode.</li>
              </ul>
            </article>
          </div>

          <section className="about-status-panel" aria-labelledby="about-current-status">
            <div>
              <p className="section-kicker">Current Status</p>
              <h3 id="about-current-status">A local, demo-stage security project</h3>
            </div>
            <p>
              CyberScan Lite includes scan history, downloadable reports,
              provider usage tracking, and a dashboard for reviewing scan
              activity. The backend now supports social sign-in and keeps each
              account's scans, history, and reports separate. Sign-in requires
              provider and hosting configuration before the hosted backend can
              be opened to users. Per-user quotas, admin activity tracking,
              and deeper threat intelligence remain future improvements.
            </p>
          </section>
        </section>
      );
    }

    return null;
  };

  return (
    <AppShell
      activeModule={activeModule}
      onNavigate={openModule}
    >
      {!activeModule && (
        <DashboardStats
          refreshKey={dashboardRefreshKey}
          onRefresh={refreshDashboard}
        />
      )}

          {activeModule && (
            <>
              <section className="module-room-header module-switcher-bar">
                <button
                  className="back-button"
                  type="button"
                  onClick={returnToCommandHall}
                >
                  ← Console
                </button>

                <nav className="room-tabs" aria-label="CyberScan workspace navigation">
                  {SIDEBAR_NAVIGATION.slice(1, 4).map((item) => (
                    <button
                      className={`room-tab ${
                        activeModule === item.id ? 'active' : ''
                      }`}
                      key={item.id}
                      type="button"
                      onClick={() => openModule(item.id)}
                    >
                      {item.label}
                    </button>
                  ))}
                </nav>
              </section>

              {renderModuleWorkspace()}
            </>
          )}
    </AppShell>
  );
}

export default App;
