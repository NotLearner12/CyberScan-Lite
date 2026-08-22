import { useState } from 'react';

import './App.css';
import AppShell from './components/shell/AppShell.jsx';
import BackendStatus from './components/BackendStatus.jsx';
import DashboardStats from './components/DashboardStats.jsx';
import DownloadsTable from './components/DownloadsTable.jsx';
import HistoryTable from './components/HistoryTable.jsx';
import { SIDEBAR_NAVIGATION } from './components/shell/sidebarNavigation.js';
import UploadBox from './components/UploadBox.jsx';
import {
  clearSectionCache,
  isQuickScanLocked,
} from './utils/sectionCache';

function App() {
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

          <UploadBox key={quickScanResetKey} />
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

          <HistoryTable
            refreshKey={historyRefreshKey}
            onRefresh={refreshHistory}
          />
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

          <DownloadsTable
            refreshKey={downloadsRefreshKey}
            onRefresh={refreshDownloads}
          />
        </section>
      );
    }

    if (activeModule === 'about') {
      const workspaceName = 'About';

      return (
        <section className="workspace-card module-room reserved-workspace">
          <div className="workspace-heading">
            <div>
              <p className="section-kicker">CyberScan Workspace</p>
              <h2>{workspaceName}</h2>
              <p>
                The {workspaceName.toLowerCase()} workspace is reserved for a
                later product phase. The application shell and navigation are
                ready without introducing placeholder product data.
              </p>
            </div>

            <span className="module-status planned">Later phase</span>
          </div>

          <div className="placeholder-panel">
            <h3>Workspace reserved</h3>
            <p>
              Existing Quick Scan functionality remains available from the
              sidebar while this area is prepared for its dedicated experience.
            </p>
          </div>
        </section>
      );
    }

    return null;
  };

  return (
    <AppShell
      activeModule={activeModule}
      onNavigate={openModule}
      onHome={returnToCommandHall}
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
