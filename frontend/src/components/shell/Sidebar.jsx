import Header from '../Header.jsx';
import { SIDEBAR_NAVIGATION } from './sidebarNavigation.js';
import { AuthControls } from '../../auth/AuthPrompt.jsx';

function Sidebar({ activeModule, onNavigate }) {
  const mainNavigation = SIDEBAR_NAVIGATION.slice(0, 4);
  const secondaryNavigation = SIDEBAR_NAVIGATION.slice(4);
  const selectedNavigationId = activeModule || 'dashboard';

  const renderNavigationButton = (item) => (
    <button
      className={`sidebar-nav-item ${
        selectedNavigationId === item.id ? 'active' : ''
      }`}
      key={item.id}
      type="button"
      onClick={() => onNavigate(item.id)}
      aria-current={selectedNavigationId === item.id ? 'page' : undefined}
    >
      <span>{item.label}</span>
    </button>
  );

  return (
    <aside className="app-sidebar">
      <Header />

      <nav className="sidebar-nav" aria-label="Primary navigation">
        <div className="sidebar-nav-group">
          <p className="sidebar-nav-label">Workspace</p>
          {mainNavigation.map(renderNavigationButton)}
        </div>

        <div className="sidebar-nav-group sidebar-nav-bottom">
          <span className="sidebar-nav-divider" aria-hidden="true" />
          {secondaryNavigation.map(renderNavigationButton)}
        </div>
      </nav>
      <AuthControls />
    </aside>
  );
}

export default Sidebar;
