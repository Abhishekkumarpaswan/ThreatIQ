export function renderHeader() {
  return `
    <header>
      <div class="container">
        <h1>🛡️ Cyber Threat Intelligence Platform</h1>
        <p>Neuro-Symbolic AI-Powered Threat Detection & Prediction</p>
      </div>
    </header>
  `;
}

export function renderNavigation() {
  return `
    <div class="navbar">
      <div class="container">
        <div class="tabs">
          <button class="tab-button active" data-tab="dashboard">Dashboard</button>
          <button class="tab-button" data-tab="analyze">Analyze Event</button>
          <button class="tab-button" data-tab="predictions">Predictions</button>
          <button class="tab-button" data-tab="intelligence">Threat Intel</button>
          <button class="tab-button" data-tab="profiles">User Profiles</button>
        </div>
      </div>
    </div>
  `;
}

export function renderDashboard() {
  return `
    <div class="dashboard">
      <div class="card">
        <h3>🔴 Critical Threats</h3>
        <div id="critical-count" class="metric-value" style="color: #c0392b;">0</div>
        <p style="color: #7f8c8d; font-size: 12px;">Immediate action required</p>
      </div>
      <div class="card">
        <h3>🟠 High Risk Events</h3>
        <div id="high-count" class="metric-value" style="color: #e67e22;">0</div>
        <p style="color: #7f8c8d; font-size: 12px;">Verify and monitor</p>
      </div>
      <div class="card">
        <h3>📊 Total Analyzed</h3>
        <div id="total-analyzed" class="metric-value">0</div>
        <p style="color: #7f8c8d; font-size: 12px;">Events processed today</p>
      </div>
      <div class="card">
        <h3>🎯 Detection Rate</h3>
        <div class="metric-value" style="color: #27ae60;">98.5%</div>
        <p style="color: #7f8c8d; font-size: 12px;">Neuro-Symbolic AI accuracy</p>
      </div>
    </div>
    <div class="section">
      <div class="section-header">
        <h2>Recent Alerts</h2>
        <span class="section-meta">Live stream, newest ${10} shown</span>
      </div>
      <div id="alerts-list" class="alerts-container">
        <p style="text-align: center; color: #7f8c8d;">No alerts yet. Waiting for events...</p>
      </div>
    </div>
  `;
}

export function renderAnalyzeTab() {
  return `
    <div class="form-section">
      <h2>Analyze Security Event</h2>
      <form id="event-form" class="form">
        <div class="form-group">
          <label for="user">Username</label>
          <input type="text" id="user" name="user" placeholder="e.g., john_doe" required />
        </div>
        <div class="form-group">
          <label for="ip">Source IP</label>
          <input type="text" id="ip" name="ip" placeholder="e.g., 192.168.1.100" required />
        </div>
        <div class="form-group">
          <label for="action">Action Type</label>
          <select id="action" name="action" required>
            <option value="">Select an action...</option>
            <option value="login_attempt">Login Attempt</option>
            <option value="privilege_escalation">Privilege Escalation</option>
            <option value="data_exfiltration">Data Exfiltration</option>
            <option value="malware_detected">Malware Detected</option>
            <option value="failed_login">Failed Login</option>
          </select>
        </div>
        <div class="form-row">
          <div class="form-group">
            <label for="failed_attempts">Failed Attempts</label>
            <input type="number" id="failed_attempts" name="failed_attempts" value="0" min="0" />
          </div>
          <div class="form-group">
            <label for="data_transferred">Data Transferred (MB)</label>
            <input type="number" id="data_transferred" name="data_transferred" value="0" min="0" />
          </div>
        </div>
        <div class="form-row">
          <div class="form-group checkbox">
            <label>
              <input type="checkbox" id="geographical_anomaly" name="geographical_anomaly" />
              Geographical Anomaly
            </label>
          </div>
          <div class="form-group checkbox">
            <label>
              <input type="checkbox" id="malware_detected" name="malware_detected" />
              Malware Detected
            </label>
          </div>
          <div class="form-group checkbox">
            <label>
              <input type="checkbox" id="new_device" name="new_device" />
              New Device
            </label>
          </div>
        </div>
        <button type="submit" class="btn btn-primary">🔍 Analyze Event</button>
      </form>
      <div id="analysis-result" class="result-section" style="display: none; margin-top: 30px;">
        <!-- Result will be populated here -->
      </div>
    </div>
  `;
}

export function renderPredictionsTab() {
  return `
    <div class="section">
      <h2>Attack Predictions</h2>
      <div class="form-group">
        <label for="predict-user">Enter Username</label>
        <input type="text" id="predict-user" placeholder="e.g., john_doe" />
        <button id="predict-btn" class="btn btn-primary">🔮 Predict Attacks</button>
      </div>
      <div id="predictions-result" style="margin-top: 20px;"></div>
    </div>
  `;
}

export function renderIntelligenceTab() {
  return `
    <div class="section">
      <h2>Threat Intelligence</h2>
      <button id="refresh-intel" class="btn btn-secondary">🔄 Refresh</button>
      <div id="intelligence-list" style="margin-top: 20px;">
        <p style="color: #7f8c8d;">Loading threat intelligence...</p>
      </div>
    </div>
  `;
}

export function renderProfilesTab() {
  return `
    <div class="section">
      <h2>User Security Profiles</h2>
      <div class="form-group">
        <label for="profile-user">Enter Username</label>
        <input type="text" id="profile-user" placeholder="e.g., john_doe" />
        <button id="profile-btn" class="btn btn-primary">👤 Get Profile</button>
      </div>
      <div id="profile-result" style="margin-top: 20px;"></div>
    </div>
  `;
}

export function renderAlertCard(alert) {
  const riskColors = {
    Critical: "#c0392b",
    High: "#e67e22",
    Medium: "#f39c12",
    Low: "#27ae60",
  };

  const riskIcons = {
    Critical: "🔴",
    High: "🟠",
    Medium: "🟡",
    Low: "🟢",
  };

  const riskColor = riskColors[alert.risk_level] || "#95a5a6";
  const riskIcon = riskIcons[alert.risk_level] || "⚪";

  return `
    <div class="alert-card" style="border-left: 4px solid ${riskColor};">
      <div class="alert-header">
        <span class="alert-icon">${riskIcon}</span>
        <h4>${alert.threat_type}</h4>
        ${
          alert.occurrences > 1
            ? `<span class="alert-count">${alert.occurrences} events</span>`
            : ""
        }
        <span class="alert-risk" style="color: ${riskColor}; font-weight: bold;">${alert.risk_level}</span>
      </div>
      <div class="alert-body">
        <p><strong>User:</strong> ${alert.user || "N/A"}</p>
        <p><strong>IP:</strong> ${alert.ip || "N/A"}</p>
        <p><strong>Confidence:</strong> ${(alert.confidence * 100).toFixed(1)}%</p>
        ${
          alert.occurrences > 1
            ? `<p><strong>Grouped:</strong> ${alert.occurrences} recent matching alerts collapsed into one card.</p>`
            : ""
        }
        ${
          alert.reasoning && alert.reasoning.length > 0
            ? `
          <p><strong>Reasoning:</strong></p>
          <ul>
            ${alert.reasoning.map((r) => `<li>${r}</li>`).join("")}
          </ul>
        `
            : ""
        }
        ${
          alert.recommendations && alert.recommendations.length > 0
            ? `
          <p><strong>Recommendations:</strong></p>
          <ul>
            ${alert.recommendations.map((r) => `<li>${r}</li>`).join("")}
          </ul>
        `
            : ""
        }
      </div>
      <div class="alert-time">
        ${new Date(alert.timestamp).toLocaleString()}
      </div>
    </div>
  `;
}

export function renderThreatCard(threat) {
  return `
    <div class="card">
      <h4>${threat.name || threat.threat_type || "Unknown Threat"}</h4>
      <p>${threat.description || "No description available"}</p>
      ${threat.mitre_technique ? `<p><small><strong>MITRE:</strong> ${threat.mitre_technique}</small></p>` : ""}
      ${threat.count ? `<p><small><strong>Occurrences:</strong> ${threat.count}</small></p>` : ""}
    </div>
  `;
}
