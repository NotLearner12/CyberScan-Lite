function Header({ onHome }) {
  return (
    <button
      className="site-header compact-site-header brand-button"
      type="button"
      onClick={onHome}
      aria-label="Return to CyberScan Lite dashboard"
    >
      <span className="brand-mark" aria-hidden="true">
        CS
      </span>

      <span className="brand-copy">
        <strong>CyberScan Lite</strong>
        <span className="tagline">Analyze files before opening them.</span>
      </span>
    </button>
  );
}

export default Header;
