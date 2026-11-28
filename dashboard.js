/**
 * Dashboard Telemetry Controller
 * Initializes Chart.js visualizations and updates real-time SOC metrics.
 */

let ratioChartInstance = null;
let attackChartInstance = null;
let riskChartInstance = null;

document.addEventListener('DOMContentLoaded', () => {
    loadDashboardData();

    const refreshBtn = document.getElementById('refreshDashboardBtn');
    if (refreshBtn) {
        refreshBtn.addEventListener('click', () => {
            const icon = document.getElementById('refreshIcon');
            icon.classList.add('fa-spin');
            loadDashboardData().finally(() => {
                setTimeout(() => icon.classList.remove('fa-spin'), 600);
            });
        });
    }
});

async function loadDashboardData() {
    try {
        const response = await API.get('/dashboard/stats');
        if (response.success) {
            const data = response.data;
            updateKPIs(data.statistics, data.model_metadata);
            renderCharts(data.statistics);
            renderRecentLogs(data.recent_predictions);
        }
    } catch (err) {
        console.error('Failed to load dashboard data:', err);
    }
}

function updateKPIs(stats, meta) {
    if (!stats) return;

    document.getElementById('statTotalTraffic').textContent = (stats.total_traffic || 0).toLocaleString();
    document.getElementById('statNormalTraffic').textContent = (stats.normal_count || 0).toLocaleString();
    document.getElementById('statIntrusions').textContent = (stats.intrusion_count || 0).toLocaleString();

    const normalPct = stats.total_traffic > 0 ? ((stats.normal_count / stats.total_traffic) * 100).toFixed(1) : 0;
    const intrusionPct = stats.intrusion_rate ? stats.intrusion_rate.toFixed(1) : 0;

    document.getElementById('statNormalPct').innerHTML = `<i class="fa-solid fa-shield me-1"></i> ${normalPct}% Safe Traffic`;
    document.getElementById('statIntrusionPct').innerHTML = `<i class="fa-solid fa-bug me-1"></i> ${intrusionPct}% Threat Ratio`;

    if (meta && meta.best_accuracy) {
        document.getElementById('statAccuracy').textContent = `${(meta.best_accuracy * 100).toFixed(1)}%`;
    }
}

function renderCharts(stats) {
    const normalCount = stats.normal_count || 0;
    const intrusionCount = stats.intrusion_count || 0;

    // 1. Traffic Ratio Doughnut Chart
    const ratioCtx = document.getElementById('trafficRatioChart')?.getContext('2d');
    if (ratioCtx) {
        if (ratioChartInstance) ratioChartInstance.destroy();

        ratioChartInstance = new Chart(ratioCtx, {
            type: 'doughnut',
            data: {
                labels: ['Normal / Benign', 'Intrusion / Attack'],
                datasets: [{
                    data: [normalCount || 1, intrusionCount],
                    backgroundColor: ['#10B981', '#EF4444'],
                    borderColor: '#111827',
                    borderWidth: 3,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#94A3B8', font: { family: 'Inter', size: 11 }, padding: 15 }
                    }
                },
                cutout: '70%'
            }
        });
    }

    // 2. Attack Category Bar Chart
    const attackCtx = document.getElementById('attackTypeChart')?.getContext('2d');
    if (attackCtx) {
        if (attackChartInstance) attackChartInstance.destroy();

        const attacks = stats.attack_distribution || {};
        const attackLabels = Object.keys(attacks).length > 0 ? Object.keys(attacks) : ['DoS / DDoS', 'Port Scan', 'Brute Force', 'Web Attack'];
        const attackValues = Object.keys(attacks).length > 0 ? Object.values(attacks) : [0, 0, 0, 0];

        attackChartInstance = new Chart(attackCtx, {
            type: 'bar',
            data: {
                labels: attackLabels,
                datasets: [{
                    label: 'Detected Count',
                    data: attackValues,
                    backgroundColor: 'rgba(239, 68, 68, 0.75)',
                    borderColor: '#EF4444',
                    borderWidth: 1,
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: { grid: { display: false }, ticks: { color: '#94A3B8', font: { size: 10 } } },
                    y: { grid: { color: 'rgba(30, 41, 59, 0.6)' }, ticks: { color: '#94A3B8', stepSize: 1 } }
                }
            }
        });
    }

    // 3. Risk Level Doughnut
    const riskCtx = document.getElementById('riskDistributionChart')?.getContext('2d');
    if (riskCtx) {
        if (riskChartInstance) riskChartInstance.destroy();

        const risks = stats.risk_distribution || { 'LOW': normalCount, 'MEDIUM': 0, 'HIGH': intrusionCount };

        riskChartInstance = new Chart(riskCtx, {
            type: 'pie',
            data: {
                labels: ['LOW', 'MEDIUM', 'HIGH'],
                datasets: [{
                    data: [risks['LOW'] || 0, risks['MEDIUM'] || 0, risks['HIGH'] || 0],
                    backgroundColor: ['#10B981', '#F59E0B', '#EF4444'],
                    borderColor: '#111827',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#94A3B8', font: { size: 10 }, padding: 10 }
                    }
                }
            }
        });
    }
}

function renderRecentLogs(logs) {
    const tbody = document.getElementById('recentPredictionsTableBody');
    if (!tbody) return;

    if (!logs || logs.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="10" class="text-center py-4 text-soc-muted">
                    <i class="fa-solid fa-shield-halved me-2"></i> No detection records in database yet. Try running a single prediction or uploading a CSV!
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = logs.map(log => {
        const isNormal = log.prediction === 'Normal';
        const badgeClass = isNormal ? 'bg-emerald-subtle text-emerald border border-emerald-500' : 'bg-rose-subtle text-rose border border-rose-500';
        
        let riskBadge = 'bg-emerald-subtle text-emerald';
        if (log.risk_level === 'MEDIUM') riskBadge = 'bg-amber-subtle text-amber';
        if (log.risk_level === 'HIGH') riskBadge = 'bg-rose-subtle text-rose';

        return `
            <tr>
                <td class="ps-3 fw-bold text-soc-muted">#${log.id}</td>
                <td class="text-soc-muted">${log.timestamp}</td>
                <td><span class="text-cyan">${log.source_ip || '192.168.1.100'}</span></td>
                <td><span class="text-soc-light">${log.destination_ip || '10.0.0.1'}</span></td>
                <td><span class="badge bg-soc-dark border border-soc-border text-soc-muted">${log.protocol}</span></td>
                <td><span class="text-soc-muted">${log.service}</span></td>
                <td><span class="badge ${badgeClass} text-xs px-2 py-1">${log.prediction}</span></td>
                <td><span class="${isNormal ? 'text-soc-muted' : 'text-rose fw-bold'}">${log.attack_type}</span></td>
                <td class="text-cyan">${(log.confidence * 100).toFixed(1)}%</td>
                <td><span class="badge ${riskBadge} text-xs">${log.risk_level}</span></td>
            </tr>
        `;
    }).join('');
}
