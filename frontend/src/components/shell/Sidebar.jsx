import Header from '../Header.jsx';
import { SIDEBAR_NAVIGATION } from './sidebarNavigation.js';

function Sidebar({ activeModule, onNavigate, onHome }) {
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
      <span className="sidebar-nav-icon" aria-hidden="true">
        {item.icon}
      </span>
      <span>{item.label}</span>
    </button>
  );

  return (
    <aside className="app-sidebar">
      <Header onHome={onHome} />

      <nav className="sidebar-nav" aria-label="Primary navigation">
        <div className="sidebar-nav-group">
          <p className="sidebar-nav-label">Workspace</p>
          {mainNavigation.map(renderNavigationButton)}
        </div>

        <div className="sidebar-nav-group sidebar-nav-bottom">
          <p className="sidebar-nav-label">Information</p>
          {secondaryNavigation.map(renderNavigationButton)}
        </div>
      </nav>
    </aside>
  );
}

export default Sidebar;
