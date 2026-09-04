import Sidebar from './Sidebar.jsx';

function AppShell({ activeModule, onNavigate, children }) {
  const shellContext = activeModule
    ? `module-${activeModule}`
    : 'dashboard-home';

  return (
    <div className={`app-shell ${shellContext}`}>
      <Sidebar
        activeModule={activeModule}
        onNavigate={onNavigate}
      />

      <div className="app-main">
        <main className="main-content">
          <div className="content-column">{children}</div>
        </main>
      </div>
    </div>
  );
}

export default AppShell;
