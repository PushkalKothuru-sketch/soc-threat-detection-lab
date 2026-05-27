/* ==========================================================================
   APEX_SOC Charting Library Configuration (Chart.js)
   ========================================================================== */

let timelineChartInstance = null;
let severityChartInstance = null;

// Initialize Chart Configurations
function initDashboardCharts() {
  const ctxTimeline = document.getElementById('chart-alerts-timeline').getContext('2d');
  const ctxSeverity = document.getElementById('chart-alerts-severity').getContext('2d');
  
  // 1. Timeline Line Chart
  timelineChartInstance = new Chart(ctxTimeline, {
    type: 'line',
    data: {
      labels: [], // Injected dynamically
      datasets: [
        {
          label: 'Security Alerts',
          data: [],
          borderColor: '#00f0ff',
          backgroundColor: 'rgba(0, 240, 255, 0.1)',
          borderWidth: 2,
          fill: true,
          tension: 0.4,
          pointBackgroundColor: '#00f0ff',
          pointBorderColor: '#fff',
          pointRadius: 4
        },
        {
          label: 'Log Ingest Rate (x100)',
          data: [],
          borderColor: '#94a3b8',
          backgroundColor: 'transparent',
          borderWidth: 1,
          borderDash: [5, 5],
          fill: false,
          tension: 0.4,
          pointRadius: 0
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          display: true,
          labels: {
            color: '#94a3b8',
            font: { family: 'Inter', size: 10 }
          }
        }
      },
      scales: {
        x: {
          grid: { color: 'rgba(255, 255, 255, 0.03)' },
          ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 } }
        },
        y: {
          grid: { color: 'rgba(255, 255, 255, 0.03)' },
          ticks: { color: '#64748b', font: { family: 'JetBrains Mono', size: 10 } }
        }
      }
    }
  });

  // 2. Severity Doughnut Chart
  severityChartInstance = new Chart(ctxSeverity, {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        data: [0, 0, 0, 0],
        backgroundColor: [
          '#ff0055', // Critical
          '#ff7700', // High
          '#0088ff', // Medium
          '#64748b'  // Low
        ],
        borderWidth: 1,
        borderColor: '#0d1220'
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '75%',
      plugins: {
        legend: {
          position: 'right',
          labels: {
            color: '#94a3b8',
            font: { family: 'Inter', size: 11 },
            boxWidth: 12
          }
        }
      }
    }
  });
}

// Update charts with fetched API statistics
function updateChartsData(stats) {
  if (!timelineChartInstance || !severityChartInstance) return;

  // Update Timeline Chart
  const trendLabels = stats.trends.map(t => t.time);
  const trendAlerts = stats.trends.map(t => t.alerts);
  const trendLogs = stats.trends.map(t => t.logs / 100.0); // scaled down for contrast

  timelineChartInstance.data.labels = trendLabels;
  timelineChartInstance.data.datasets[0].data = trendAlerts;
  timelineChartInstance.data.datasets[1].data = trendLogs;
  timelineChartInstance.update();

  // Update Severity Breakdown Chart
  const sevData = stats.alerts.severity_breakdown;
  severityChartInstance.data.datasets[0].data = [
    sevData.Critical || 0,
    sevData.High || 0,
    sevData.Medium || 0,
    sevData.Low || 0
  ];
  severityChartInstance.update();
}
