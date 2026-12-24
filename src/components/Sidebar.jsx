
import React from 'react';

function Sidebar() {
  return (
    <nav className="sidebar">
      <div className="brand">
        <div className="brand-icon">R</div>
        <div className="brand-name">
          <strong>ReconHub</strong>
          <span>AI SECURITY</span>
        </div>
      </div>

      <ul>
        <li><a href="#">Dashboard</a></li>
        <li><a href="#">Assets</a></li>
        <li><a href="#">Network Scanning</a></li>
        <li><a href="#">Vulnerabilities</a></li>
        <li><a href="#">Recent Scans</a></li>
        <li><a href="#">Reports</a></li>
        <li><a href="#">Settings</a></li>
      </ul>
    </nav>
  );
}

export default Sidebar;

