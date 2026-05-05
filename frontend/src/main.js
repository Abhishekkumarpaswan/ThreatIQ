import {
  renderHeader,
  renderNavigation,
  renderDashboard,
  renderAnalyzeTab,
  renderPredictionsTab,
  renderIntelligenceTab,
  renderProfilesTab,
  renderAlertCard,
  renderThreatCard,
} from "./components/ui.js";

import {
  analyzeEvent,
  predictAttacks,
  getThreatIntelligence,
  getUserProfile,
  healthCheck,
  getRecentAlerts,
} from "./services/api.js";

import "./styles/main.css";

const MAX_VISIBLE_ALERTS = 10;
const MAX_ALERT_HISTORY = 50;

// State management
const appState = {
  currentTab: "dashboard",
  analysisResults: [],
  userProfiles: {},
  threatIntelligence: [],
  systemAlerts: [],
};

// Initialize app
document.addEventListener("DOMContentLoaded", () => {
  console.log("🚀 Initializing Cyber Threat Intelligence Frontend");

  // Check API health
  healthCheck()
    .then(() => console.log("✓ API health check passed"))
    .catch(() => console.warn("⚠ API not responding - running in demo mode"));

  renderApp();
  setupEventListeners();
  loadThreatIntelligence();
  loadRecentAlerts();

  // Start polling for new alerts every 1 second
  startAlertPolling();
});

// Poll for new alerts from the injector
let lastAlertCount = 0;

function groupAlerts(alerts) {
  const grouped = new Map();

  alerts.forEach((alert) => {
    const key = [alert.threat_type, alert.user, alert.risk_level].join("::");
    const current = grouped.get(key);

    if (!current) {
      grouped.set(key, {
        ...alert,
        occurrences: 1,
        latest_timestamp: alert.timestamp,
      });
      return;
    }

    current.occurrences += 1;
    if (new Date(alert.timestamp) > new Date(current.latest_timestamp)) {
      current.latest_timestamp = alert.timestamp;
      current.timestamp = alert.timestamp;
      current.ip = alert.ip;
      current.confidence = alert.confidence;
      current.ml_threat_score = alert.ml_threat_score;
      current.reasoning = alert.reasoning;
      current.recommendations = alert.recommendations;
      current.event_id = alert.event_id;
      current.action = alert.action;
    }
  });

  return Array.from(grouped.values()).sort(
    (a, b) => new Date(b.latest_timestamp) - new Date(a.latest_timestamp),
  );
}

async function loadRecentAlerts() {
  try {
    const data = await getRecentAlerts(MAX_ALERT_HISTORY);
    const alerts = data.alerts || [];
    const previousCount = lastAlertCount;

    appState.systemAlerts = alerts.slice(0, MAX_ALERT_HISTORY);
    lastAlertCount = alerts.length;
    updateDashboard();

    if (alerts.length > previousCount && appState.currentTab === "dashboard") {
      console.log(`🔔 ${alerts.length - previousCount} new alerts received`);
    }
  } catch (error) {
    console.warn("Failed to load recent alerts:", error);
  }
}

function startAlertPolling() {
  setInterval(async () => {
    await loadRecentAlerts();
  }, 1000); // Poll every 1 second
}

function renderApp() {
  const root = document.getElementById("root");
  if (!root) {
    console.error("❌ Root element not found");
    return;
  }

  root.innerHTML = `
    ${renderHeader()}
    ${renderNavigation()}
    <div class="container">
      <div id="tab-dashboard" class="tab-content active">
        ${renderDashboard()}
      </div>
      <div id="tab-analyze" class="tab-content">
        ${renderAnalyzeTab()}
      </div>
      <div id="tab-predictions" class="tab-content">
        ${renderPredictionsTab()}
      </div>
      <div id="tab-intelligence" class="tab-content">
        ${renderIntelligenceTab()}
      </div>
      <div id="tab-profiles" class="tab-content">
        ${renderProfilesTab()}
      </div>
    </div>
  `;
}

function setupEventListeners() {
  // Tab switching
  document.querySelectorAll(".tab-button").forEach((button) => {
    button.addEventListener("click", (e) => {
      const tabName = e.target.dataset.tab;
      switchTab(tabName);
    });
  });

  // Event form submission
  const eventForm = document.getElementById("event-form");
  if (eventForm) {
    eventForm.addEventListener("submit", handleEventAnalysis);
  }

  // Predict button
  const predictBtn = document.getElementById("predict-btn");
  if (predictBtn) {
    predictBtn.addEventListener("click", handlePrediction);
  }

  // Profile button
  const profileBtn = document.getElementById("profile-btn");
  if (profileBtn) {
    profileBtn.addEventListener("click", handleGetProfile);
  }

  // Refresh intelligence
  const refreshBtn = document.getElementById("refresh-intel");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", loadThreatIntelligence);
  }
}

function switchTab(tabName) {
  // Hide all tabs
  document.querySelectorAll(".tab-content").forEach((tab) => {
    tab.classList.remove("active");
  });

  // Deactivate all buttons
  document.querySelectorAll(".tab-button").forEach((btn) => {
    btn.classList.remove("active");
  });

  // Show selected tab
  const tabElement = document.getElementById(`tab-${tabName}`);
  if (tabElement) {
    tabElement.classList.add("active");
  }

  // Activate button
  document.querySelector(`[data-tab="${tabName}"]`).classList.add("active");
  appState.currentTab = tabName;
}

async function handleEventAnalysis(e) {
  e.preventDefault();

  const formData = new FormData(e.target);
  const event = {
    user: formData.get("user"),
    ip: formData.get("ip"),
    action: formData.get("action"),
    failed_attempts: parseInt(formData.get("failed_attempts")) || 0,
    data_transferred_mb: parseInt(formData.get("data_transferred")) || 0,
    geographical_anomaly: formData.get("geographical_anomaly") === "on",
    malware_detected: formData.get("malware_detected") === "on",
    new_device: formData.get("new_device") === "on",
    timestamp: new Date().toISOString(),
  };

  const resultEl = document.getElementById("analysis-result");
  resultEl.style.display = "block";
  resultEl.innerHTML = '<div class="loading">🔍 Analyzing event...</div>';

  try {
    const result = await analyzeEvent(event);

    // Add to alerts list
    appState.systemAlerts.unshift({
      ...event,
      ...result,
      timestamp: new Date().toISOString(),
    });
    appState.systemAlerts = appState.systemAlerts.slice(0, MAX_ALERT_HISTORY);
    lastAlertCount = appState.systemAlerts.length;

    // Update dashboard
    updateDashboard();

    // Show result
    const riskColors = {
      Critical: "#c0392b",
      High: "#e67e22",
      Medium: "#f39c12",
      Low: "#27ae60",
    };

    resultEl.innerHTML = `
      <div class="result-box" style="border-left: 4px solid ${riskColors[result.risk_level] || "#95a5a6"};">
        <h3 style="color: ${riskColors[result.risk_level] || "#95a5a6"};">
          ${result.threat_type}
        </h3>
        <p><strong>Risk Level:</strong> <span style="color: ${riskColors[result.risk_level] || "#95a5a6"};">${result.risk_level}</span></p>
        <p><strong>Confidence:</strong> ${(result.confidence * 100).toFixed(1)}%</p>
        <p><strong>ML Score:</strong> ${(result.ml_threat_score * 100).toFixed(1)}%</p>
        ${
          result.reasoning && result.reasoning.length > 0
            ? `
          <p><strong>Reasoning:</strong></p>
          <ul>
            ${result.reasoning.map((r) => `<li>${r}</li>`).join("")}
          </ul>
        `
            : ""
        }
        ${
          result.recommendations && result.recommendations.length > 0
            ? `
          <p><strong>Recommendations:</strong></p>
          <ul>
            ${result.recommendations.map((r) => `<li>${r}</li>`).join("")}
          </ul>
        `
            : ""
        }
      </div>
    `;

    // Reset form
    e.target.reset();
  } catch (error) {
    console.error("Error analyzing event:", error);
    resultEl.innerHTML = `
      <div class="error">
        <p>❌ Error analyzing event: ${error.message}</p>
        <small>Make sure the backend API is running on http://localhost:5000</small>
      </div>
    `;
  }
}

async function handlePrediction() {
  const user = document.getElementById("predict-user").value;
  if (!user) {
    alert("Please enter a username");
    return;
  }

  const resultEl = document.getElementById("predictions-result");
  resultEl.innerHTML =
    '<div class="loading">🔮 Analyzing user activity...</div>';

  try {
    const result = await predictAttacks(user);
    resultEl.innerHTML = `
      <div class="card">
        <h4>Predicted Attacks for ${user}</h4>
        ${
          result.predicted_attacks && result.predicted_attacks.length > 0
            ? `
          <ul>
            ${result.predicted_attacks.map((attack) => `<li>${attack}</li>`).join("")}
          </ul>
        `
            : "<p>No potential attacks detected.</p>"
        }
      </div>
    `;
  } catch (error) {
    console.error("Error predicting attacks:", error);
    resultEl.innerHTML = `<div class="error">❌ Error: ${error.message}</div>`;
  }
}

async function handleGetProfile() {
  const user = document.getElementById("profile-user").value;
  if (!user) {
    alert("Please enter a username");
    return;
  }

  const resultEl = document.getElementById("profile-result");
  resultEl.innerHTML = '<div class="loading">👤 Fetching profile...</div>';

  try {
    const profile = await getUserProfile(user);
    resultEl.innerHTML = `
      <div class="card">
        <h4>Security Profile for ${user}</h4>
        <pre>${JSON.stringify(profile, null, 2)}</pre>
      </div>
    `;
  } catch (error) {
    console.error("Error fetching profile:", error);
    resultEl.innerHTML = `<div class="error">❌ Error: ${error.message}</div>`;
  }
}

async function loadThreatIntelligence() {
  const listEl = document.getElementById("intelligence-list");
  if (listEl) {
    listEl.innerHTML = '<div class="loading">📊 Loading threat data...</div>';
  }

  try {
    const data = await getThreatIntelligence();
    appState.threatIntelligence = data.threats || [];

    if (listEl) {
      if (data.threats && data.threats.length > 0) {
        listEl.innerHTML = data.threats.map(renderThreatCard).join("");
      } else {
        listEl.innerHTML =
          '<p style="color: #7f8c8d;">No threat patterns detected yet.</p>';
      }
    }
  } catch (error) {
    console.error("Error loading threat intelligence:", error);
    if (listEl) {
      listEl.innerHTML = `<div class="error">❌ Error loading threat data: ${error.message}</div>`;
    }
  }
}

function updateDashboard() {
  const critical = appState.systemAlerts.filter(
    (a) => a.risk_level === "Critical",
  ).length;
  const high = appState.systemAlerts.filter(
    (a) => a.risk_level === "High",
  ).length;

  const criticalEl = document.getElementById("critical-count");
  const highEl = document.getElementById("high-count");
  const totalEl = document.getElementById("total-analyzed");
  const alertsEl = document.getElementById("alerts-list");

  if (criticalEl) criticalEl.textContent = critical;
  if (highEl) highEl.textContent = high;
  if (totalEl) totalEl.textContent = appState.systemAlerts.length;

  if (alertsEl) {
    if (appState.systemAlerts.length > 0) {
      const groupedAlerts = groupAlerts(appState.systemAlerts);
      alertsEl.innerHTML = groupedAlerts
        .slice(0, MAX_VISIBLE_ALERTS)
        .map(renderAlertCard)
        .join("");
    } else {
      alertsEl.innerHTML =
        '<p style="text-align: center; color: #7f8c8d;">No alerts yet. Waiting for events...</p>';
    }
  }
}

// Export for testing
export { appState, switchTab, updateDashboard };
