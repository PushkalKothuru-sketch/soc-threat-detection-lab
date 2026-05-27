/* ==========================================================================
   APEX_SOC Frontend Application Script
   ========================================================================== */

const API_BASE = 'http://127.0.0.1:8000/api';

// State variables
let activeTab = 'dashboard';
let rulesCache = [];
let activeRuleSource = 'Wazuh';

// Init on DOM Content Loaded
document.addEventListener('DOMContentLoaded', () => {
  // Initialize Lucide Icons
  lucide.createIcons();
  
  // Setup clock
  updateSystemTime();
  setInterval(updateSystemTime, 1000);
  
  // Tab toggle event bindings
  setupTabNavigation();
  
  // Initialize Charts
  if (typeof initDashboardCharts === 'function') {
    initDashboardCharts();
  }
  
  // Event listeners for threat hunting
  const huntingSearchBtn = document.getElementById('hunting-search-btn');
  if (huntingSearchBtn) {
    huntingSearchBtn.addEventListener('click', () => {
      const query = document.getElementById('hunting-query-input').value;
      fetchLogs(query);
    });
  }
  
  // Trigger on enter key for threat search input
  const queryInput = document.getElementById('hunting-query-input');
  if (queryInput) {
    queryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        fetchLogs(queryInput.value);
      }
    });
  }

  // Pre-fill filter query shortcuts
  const filterShortcuts = document.querySelectorAll('.badge-btn[data-query]');
  filterShortcuts.forEach(btn => {
    btn.addEventListener('click', () => {
      const q = btn.getAttribute('data-query');
      document.getElementById('hunting-query-input').value = q;
      fetchLogs(q);
    });
  });
  
  // Event listeners for Alert filters
  const alertFilters = ['filter-severity', 'filter-source', 'filter-status'];
  alertFilters.forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('change', fetchAlerts);
  });
  
  const alertSearchInput = document.getElementById('alert-search-input');
  if (alertSearchInput) {
    alertSearchInput.addEventListener('input', debounce(fetchAlerts, 300));
  }
  
  // Custom Inject traffic tick button
  const tickBtn = document.getElementById('tick-btn');
  if (tickBtn) {
    tickBtn.addEventListener('click', injectTrafficTick);
  }
  
  // Run rule tester button
  const runTesterBtn = document.getElementById('btn-run-tester');
  if (runTesterBtn) {
    runTesterBtn.addEventListener('click', runRuleTester);
  }
  
  // Attack simulation trigger buttons
  setupAttackSimulators();
  
  // Script running triggers
  setupScriptExecutors();
  
  // Rules filter tabs
  setupRulesFiltering();
  
  // Initial Loads
  fetchStats();
  fetchAlerts();
  fetchLogs();
  fetchRules();
  fetchContainers();
  
  // Start long polling routines
  setInterval(fetchStats, 3000);
  setInterval(fetchContainers, 3000);
});

// -----------------
// System Clock
// -----------------
function updateSystemTime() {
  const clockEl = document.getElementById('system-time');
  if (clockEl) {
    const d = new Date();
    clockEl.innerText = `UTC: ${d.toISOString().replace('T', ' ').substring(0, 19)}`;
  }
}

// -----------------
// Tab Navigation Routing
// -----------------
function setupTabNavigation() {
  const navItems = document.querySelectorAll('.nav-item[data-tab]');
  navItems.forEach(item => {
    item.addEventListener('click', (e) => {
      e.preventDefault();
      
      const targetTab = item.getAttribute('data-tab');
      if (activeTab === targetTab) return;
      
      // Update UI active styles
      document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
      item.classList.add('active');
      
      // Hide current tab panel, display target
      document.querySelectorAll('.tab-view').forEach(panel => {
        panel.classList.remove('active');
      });
      
      const targetPanel = document.getElementById(`tab-${targetTab}`);
      if (targetPanel) {
        targetPanel.classList.add('active');
        activeTab = targetTab;
      }
      
      // Trigger target queries upon opening tabs
      if (targetTab === 'alerts') fetchAlerts();
      if (targetTab === 'hunting') fetchLogs();
      if (targetTab === 'rules') fetchRules();
    });
  });
}

// -----------------
// Dashboard statistics (Long Polling)
// -----------------
async function fetchStats() {
  try {
    const res = await fetch(`${API_BASE}/stats`);
    if (!res.ok) throw new Error('API server returned status ' + res.status);
    const stats = await res.json();
    
    // Update counters
    document.getElementById('val-unresolved').innerText = stats.alerts.unresolved;
    document.getElementById('val-agents').innerText = `${stats.agents.active} / ${stats.agents.total}`;
    document.getElementById('val-logs').innerText = stats.total_logs;
    
    // Calculate and style threat status indicator
    const threatValEl = document.getElementById('val-threat');
    const threatCardEl = document.getElementById('metric-threat-level');
    
    if (stats.alerts.unresolved > 15) {
      threatValEl.innerText = 'CRITICAL';
      threatCardEl.className = 'metric-card glass-panel alert-red font-glow';
    } else if (stats.alerts.unresolved > 5) {
      threatValEl.innerText = 'ELEVATED';
      threatCardEl.className = 'metric-card glass-panel alert-orange';
    } else {
      threatValEl.innerText = 'NORMAL';
      threatCardEl.className = 'metric-card glass-panel alert-green';
    }
    
    // Update live alert sidebar badge
    const badgeEl = document.getElementById('sidebar-alert-count');
    if (badgeEl) {
      if (stats.alerts.unresolved > 0) {
        badgeEl.innerText = stats.alerts.unresolved;
        badgeEl.classList.remove('hidden');
      } else {
        badgeEl.classList.add('hidden');
      }
    }
    
    // Update Top Targets Table
    renderTopTargets(stats.top_targets);
    
    // Update Charts
    if (typeof updateChartsData === 'function') {
      updateChartsData(stats);
    }
  } catch (err) {
    console.warn('Backend connection error in fetchStats: ' + err.message);
  }
}

function renderTopTargets(targets) {
  const tbody = document.getElementById('top-targets-tbody');
  if (!tbody) return;
  
  if (targets.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--text-muted);">No active endpoint threats detected.</td></tr>`;
    return;
  }
  
  tbody.innerHTML = targets.map((t, idx) => {
    // Generate simulated stats to represent threat intensity
    const logs = 1500 + (10 - idx) * 350 + Math.floor(Math.random() * 100);
    const densityPercent = Math.min(100, Math.floor((t.count / 20.0) * 100));
    
    return `
      <tr>
        <td>
          <div style="font-weight: 600; color: #fff;">${t.hostname}</div>
          <div style="font-size: 0.72rem; color: var(--text-muted); font-family: var(--font-mono);">${t.ip}</div>
        </td>
        <td style="font-family: var(--font-mono); color: var(--text-secondary);">${logs.toLocaleString()}</td>
        <td>
          <div style="display: flex; align-items: center; gap: 8px;">
            <div class="progress-bar-wrap" style="width: 80px;">
              <div class="progress-bar" style="width: ${densityPercent}%; background: var(--grad-danger);"></div>
            </div>
            <span style="font-size: 0.76rem; color: var(--neon-red); font-family: var(--font-mono); font-weight:700;">${densityPercent}%</span>
          </div>
        </td>
        <td>
          <span class="badge ${t.count > 10 ? 'badge-danger' : 'badge-warning'}">${t.count > 10 ? 'Critical' : 'Medium'} (${t.count})</span>
        </td>
      </tr>
    `;
  }).join('');
}

// -----------------
// Ingest Traffic Activity Trigger
// -----------------
async function injectTrafficTick() {
  try {
    const res = await fetch(`${API_BASE}/tick`, { method: 'POST' });
    if (res.ok) {
      const data = await res.json();
      fetchStats();
      if (activeTab === 'hunting') fetchLogs();
      if (activeTab === 'alerts') fetchAlerts();
      
      // Flash notifications or play audio pulse
      console.log('Background traffic log successfully injected.');
    }
  } catch (err) {
    console.error('Connection error: ' + err.message);
  }
}

// -----------------
// Ingestion Alert Feed
// -----------------
async function fetchAlerts() {
  try {
    const severity = document.getElementById('filter-severity').value;
    const source = document.getElementById('filter-source').value;
    const status = document.getElementById('filter-status').value;
    const search = document.getElementById('alert-search-input').value;
    
    let url = `${API_BASE}/alerts?`;
    if (severity) url += `severity=${severity}&`;
    if (source) url += `source=${source}&`;
    if (status) url += `status=${status}&`;
    if (search) url += `search=${encodeURIComponent(search)}&`;
    
    const res = await fetch(url);
    if (!res.ok) throw new Error('API server returned status ' + res.status);
    const alerts = await res.json();
    
    renderAlertFeed(alerts);
  } catch (err) {
    console.error('Failed to retrieve alerts: ' + err.message);
  }
}

function renderAlertFeed(alerts) {
  const container = document.getElementById('alerts-feed-container');
  if (!container) return;
  
  if (alerts.length === 0) {
    container.innerHTML = `
      <div class="glass-panel" style="text-align: center; padding: 40px; color: var(--text-secondary);">
        <i data-lucide="shield-check" style="width: 48px; height: 48px; color: var(--neon-green); margin-bottom: 12px; display: block; margin-left: auto; margin-right: auto;"></i>
        <h4>No security alerts match the selection.</h4>
        <p style="font-size: 0.8rem; color: var(--text-muted); margin-top: 4px;">System is clear. Simulate an attack from the Attack Simulator tab to generate incidents.</p>
      </div>
    `;
    lucide.createIcons();
    return;
  }
  
  container.innerHTML = alerts.map(a => {
    let sevBadgeClass = 'badge-danger';
    if (a.severity === 'High') sevBadgeClass = 'badge-warning';
    if (a.severity === 'Medium') sevBadgeClass = 'badge-info';
    if (a.severity === 'Low') sevBadgeClass = 'badge-secondary';
    
    const statusClass = a.status === 'Investigating' ? 'badge-warning' : 'badge-danger';
    
    // Action buttons depending on status
    let actionButtons = '';
    if (a.status !== 'Resolved') {
      if (a.status !== 'Investigating') {
        actionButtons += `<button class="btn btn-secondary btn-small" onclick="investigateAlert(${a.id})">Investigate</button>`;
      }
      actionButtons += `<button class="btn btn-primary btn-small" onclick="resolveAlert(${a.id})">Resolve</button>`;
    } else {
      actionButtons += `<span style="font-size:0.75rem; color: var(--neon-green); font-weight:700;"><i data-lucide="check-circle" style="width:14px; height:14px; display:inline-block; vertical-align:middle; margin-right:4px;"></i>Resolved</span>`;
    }
    
    return `
      <div class="alert-feed-card ${a.severity}">
        <div class="alert-timestamp">${a.timestamp.substring(11, 19)}<br><span style="font-size: 0.65rem; color:var(--text-muted);">${a.timestamp.substring(0, 10)}</span></div>
        <div>
          <span class="badge ${sevBadgeClass}">${a.severity}</span>
          <div style="font-size: 0.68rem; color: var(--text-muted); margin-top: 4px; font-family: var(--font-mono);">${a.source} Rules</div>
        </div>
        <div class="alert-main">
          <h4 class="alert-title">${a.rule_description}</h4>
          <span class="alert-details">${a.src_ip}:${a.src_port} -> ${a.dst_ip}:${a.dst_port}</span>
        </div>
        <div class="alert-actions">
          ${actionButtons}
        </div>
      </div>
    `;
  }).join('');
  
  lucide.createIcons();
}

async function resolveAlert(id) {
  try {
    const res = await fetch(`${API_BASE}/alerts/resolve/${id}`, { method: 'POST' });
    if (res.ok) {
      fetchAlerts();
      fetchStats();
    }
  } catch (err) {
    console.error('Resolve error: ' + err.message);
  }
}

async function investigateAlert(id) {
  try {
    const res = await fetch(`${API_BASE}/alerts/investigate/${id}`, { method: 'POST' });
    if (res.ok) {
      fetchAlerts();
      fetchStats();
    }
  } catch (err) {
    console.error('Investigate error: ' + err.message);
  }
}

// -----------------
// Threat Hunting Logs
// -----------------
async function fetchLogs(search = '') {
  try {
    let url = `${API_BASE}/logs`;
    if (search) url += `?search=${encodeURIComponent(search)}`;
    
    const res = await fetch(url);
    if (!res.ok) throw new Error('API server returned status ' + res.status);
    const logs = await res.json();
    
    // Update count indicator
    document.getElementById('log-count-indicator').innerText = `Ingested logs: ${logs.length}`;
    
    renderLogs(logs);
  } catch (err) {
    console.error('Failed to retrieve logs: ' + err.message);
  }
}

function renderLogs(logs) {
  const consoleEl = document.getElementById('log-viewer-console');
  if (!consoleEl) return;
  
  if (logs.length === 0) {
    consoleEl.innerHTML = `<div style="text-align: center; padding: 20px; color: var(--text-muted);">No log traces indexed for this query.</div>`;
    return;
  }
  
  consoleEl.innerHTML = logs.map(l => {
    return `
      <div class="log-line">
        <span class="log-time">[${l.timestamp}]</span>
        <span class="log-host">${l.hostname}</span>
        <span class="log-src">${l.log_source}:</span>
        <span class="log-msg">${escapeHtml(l.message)}</span>
      </div>
    `;
  }).join('');
  
  // Scroll to bottom of terminal
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

// -----------------
// Rules Management Tab
// -----------------
async function fetchRules() {
  try {
    const res = await fetch(`${API_BASE}/rules`);
    if (!res.ok) throw new Error('API server returned status ' + res.status);
    rulesCache = await res.json();
    
    renderRulesList();
  } catch (err) {
    console.error('Failed to retrieve rules: ' + err.message);
  }
}

function renderRulesList() {
  const container = document.getElementById('rules-list-container');
  if (!container) return;
  
  const filtered = rulesCache.filter(r => r.source === activeRuleSource);
  
  if (filtered.length === 0) {
    container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 20px;">No rules found.</div>`;
    return;
  }
  
  container.innerHTML = filtered.map(r => {
    return `
      <div class="rule-list-item" onclick="selectRule(${r.id})" id="rule-item-${r.id}">
        <div>
          <div class="rule-list-item-title">${r.description}</div>
          <span class="rule-list-item-id">ID: ${r.rule_id}</span>
        </div>
        <span class="badge ${r.level > 9 || r.level === 1 ? 'badge-danger' : 'badge-warning'}">
          ${activeRuleSource === 'Wazuh' ? 'Level ' + r.level : 'Priority ' + r.level}
        </span>
      </div>
    `;
  }).join('');
  
  // Select first rule by default if none active
  if (filtered.length > 0) {
    selectRule(filtered[0].id);
  }
}

function setupRulesFiltering() {
  const filterBtns = document.querySelectorAll('.rule-filter-btn');
  filterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      filterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      
      activeRuleSource = btn.getAttribute('data-source');
      renderRulesList();
    });
  });
}

function selectRule(id) {
  const rule = rulesCache.find(r => r.id === id);
  if (!rule) return;
  
  // Highlight in list
  document.querySelectorAll('.rule-list-item').forEach(el => el.classList.remove('active'));
  const activeItem = document.getElementById(`rule-item-${id}`);
  if (activeItem) activeItem.classList.add('active');
  
  // Fill details card
  document.getElementById('rule-details-title').innerText = rule.description;
  document.getElementById('rule-details-badge').innerText = rule.source === 'Wazuh' ? `Wazuh Level ${rule.level}` : `Suricata Priority ${rule.level}`;
  document.getElementById('rule-details-category').innerText = `Category: ${rule.category}`;
  
  // Set filename
  document.getElementById('rule-filename').innerText = rule.source === 'Wazuh' ? `local_rules.xml` : `suricata.rules`;
  
  // Set code block
  document.getElementById('rule-code-content').innerText = rule.raw_rule;
}

// Interactive Rule Tester
async function runRuleTester() {
  const source = document.getElementById('tester-log-source').value;
  const logMessage = document.getElementById('tester-log-message').value;
  
  if (!logMessage.trim()) {
    alert('Please enter a raw log line message to analyze.');
    return;
  }
  
  try {
    const res = await fetch(`${API_BASE}/rules/test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ log_message: logMessage, source: source })
    });
    
    if (!res.ok) throw new Error('Tester request failed');
    const result = await res.json();
    
    const container = document.getElementById('tester-result-container');
    const title = document.getElementById('tester-result-title');
    const msg = document.getElementById('tester-result-msg');
    
    container.classList.remove('hidden', 'match', 'no-match');
    
    if (result.match) {
      container.classList.add('match');
      title.innerText = `ALARM: RULE ${result.rule.rule_id} TRIGGERED (${source})`;
      msg.innerText = result.message;
    } else {
      container.classList.add('no-match');
      title.innerText = 'NO THREAT DETECTED';
      msg.innerText = result.message;
    }
  } catch (err) {
    console.error('Tester error: ' + err.message);
  }
}

// -----------------
// Attack Simulator Console
// -----------------
function setupAttackSimulators() {
  const attackBtns = document.querySelectorAll('.run-attack-btn');
  const consoleEl = document.getElementById('simulator-console');
  
  attackBtns.forEach(btn => {
    btn.addEventListener('click', async () => {
      const attackType = btn.getAttribute('data-attack');
      const attackName = btn.previousElementSibling.previousElementSibling.innerText;
      
      // Update local console
      consoleEl.innerHTML += `\n[${new Date().toLocaleTimeString()}] [INIT] Initiating simulation payload deployment for: ${attackName}...`;
      consoleEl.scrollTop = consoleEl.scrollHeight;
      
      btn.disabled = true;
      btn.innerHTML = `<span style="color: var(--neon-red);"><i data-lucide="loader" class="pulse"></i> Deploying...</span>`;
      lucide.createIcons();
      
      try {
        const res = await fetch(`${API_BASE}/simulate-attack`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ attack_type: attackType })
        });
        
        if (!res.ok) throw new Error('Attack simulation POST failed');
        const result = await res.json();
        
        // Success stdout
        consoleEl.innerHTML += `\n[${new Date().toLocaleTimeString()}] [SUCCESS] Ingested log vectors and ${result.alerts_injected} security alerts. Core correlation engine completed.`;
        consoleEl.scrollTop = consoleEl.scrollHeight;
        
        // Trigger fullscreen alarm overlay for premium WOW impact
        triggerCriticalAlarm();
        
        // Refresh dashboard metrics
        fetchStats();
        fetchAlerts();
        fetchLogs();
      } catch (err) {
        consoleEl.innerHTML += `\n[${new Date().toLocaleTimeString()}] [ERROR] Deployment failed: ${err.message}`;
        consoleEl.scrollTop = consoleEl.scrollHeight;
      } finally {
        btn.disabled = false;
        btn.innerHTML = `<span>Launch Simulation</span>`;
      }
    });
  });
}

function triggerCriticalAlarm() {
  const alarmOverlay = document.getElementById('alarm-overlay');
  if (!alarmOverlay) return;
  
  // Show alarm banner
  alarmOverlay.classList.remove('hidden');
  
  // Synthesize terminal beep sounds if API allows (simulate hardware beeps)
  try {
    const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    
    osc.type = 'sawtooth';
    osc.frequency.setValueAtTime(800, audioCtx.currentTime); // Beep frequency
    
    gain.gain.setValueAtTime(0.08, audioCtx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 1.2);
    
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    
    osc.start();
    osc.stop(audioCtx.currentTime + 1.2);
  } catch (e) {
    // Audio contexts might be blocked until user gesture, ignore errors
  }
  
  // Dismiss alarm overlay after 3.5 seconds
  setTimeout(() => {
    alarmOverlay.classList.add('hidden');
  }, 3500);
}

// -----------------
// Docker Clusters (Infrastructure Panel)
// -----------------
async function fetchContainers() {
  try {
    const res = await fetch(`${API_BASE}/containers`);
    if (!res.ok) throw new Error('Infrastructure endpoints unreachable');
    const containers = await res.json();
    
    renderContainers(containers);
  } catch (err) {
    console.warn('Infra polling error: ' + err.message);
  }
}

function renderContainers(containers) {
  const containerGrid = document.getElementById('docker-grid-container');
  if (!containerGrid) return;
  
  containerGrid.innerHTML = containers.map(c => {
    const isOnline = c.status === 'Running';
    const indicatorClass = isOnline ? 'online' : 'offline';
    
    return `
      <div class="docker-card glass-panel">
        <div class="docker-card-header">
          <span class="docker-name"><i data-lucide="container" style="width: 16px; height: 16px; vertical-align: middle; margin-right: 6px; color: var(--neon-cyan);"></i>${c.name}</span>
          <span class="badge ${isOnline ? 'badge-success' : 'badge-danger'}">${c.status}</span>
        </div>
        
        <div class="docker-stat-row">
          <div class="docker-stat-label">
            <span>CPU Load</span>
            <span>${c.cpu_usage}%</span>
          </div>
          <div class="progress-bar-wrap">
            <div class="progress-bar" style="width: ${c.cpu_usage}%; background: var(--grad-primary);"></div>
          </div>
        </div>

        <div class="docker-stat-row">
          <div class="docker-stat-label">
            <span>Memory Usage</span>
            <span>${c.mem_usage} MB</span>
          </div>
          <div class="progress-bar-wrap">
            <div class="progress-bar" style="width: ${Math.min(100, (c.mem_usage / 2048) * 100)}%; background: var(--grad-primary);"></div>
          </div>
        </div>
        
        <div class="docker-ports">
          <i data-lucide="link" style="width: 10px; height: 10px; display: inline-block; vertical-align: middle; margin-right: 4px;"></i>Ports: ${c.ports}
        </div>
      </div>
    `;
  }).join('');
  
  lucide.createIcons();
}

// Custom Python Automation Script Runners
function setupScriptExecutors() {
  const scriptBtns = document.querySelectorAll('.run-script-btn');
  const stdoutConsole = document.getElementById('script-stdout-console');
  
  scriptBtns.forEach(btn => {
    btn.addEventListener('click', async () => {
      const scriptName = btn.getAttribute('data-script');
      
      btn.disabled = true;
      btn.innerText = 'Executing...';
      
      stdoutConsole.innerText = `[PYTHON INTERPRETER] Invoking task scheduler. Running script '${scriptName}.py'...\n`;
      
      try {
        const res = await fetch(`${API_BASE}/script/run`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ script_name: scriptName })
        });
        
        if (!res.ok) throw new Error('Python interpreter returned exit code 1');
        const data = await res.json();
        
        stdoutConsole.innerText += `\n${data.stdout}`;
      } catch (err) {
        stdoutConsole.innerText += `\n[FATAL ERROR] Traceback (most recent call last):\n  File "${scriptName}.py", line 14, in <module>\nRuntimeError: Connection timed out. ${err.message}`;
      } finally {
        btn.disabled = false;
        btn.innerText = 'Run Script';
      }
    });
  });
}

// -----------------
// Helper Utilities
// -----------------
function escapeHtml(str) {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function debounce(func, wait) {
  let timeout;
  return function executedFunction(...args) {
    const later = () => {
      clearTimeout(timeout);
      func(...args);
    };
    clearTimeout(timeout);
    timeout = setTimeout(later, wait);
  };
}
