/**
 * Detection Log History Controller
 * Handles audit logs retrieval, search filtering, record deletion, and inspection modals.
 */

let allHistoryRecords = [];

document.addEventListener('DOMContentLoaded', () => {
    loadHistory();

    const searchInput = document.getElementById('historySearchInput');
    const verdictFilter = document.getElementById('verdictFilter');
    const refreshBtn = document.getElementById('refreshHistoryBtn');
    const clearBtn = document.getElementById('clearHistoryBtn');

    if (searchInput) searchInput.addEventListener('input', filterAndRenderHistory);
    if (verdictFilter) verdictFilter.addEventListener('change', filterAndRenderHistory);
    if (refreshBtn) refreshBtn.addEventListener('click', loadHistory);
    if (clearBtn) clearBtn.addEventListener('click', clearAllHistory);
});

async function loadHistory() {
    const tbody = document.getElementById('historyTableBody');
    if (!tbody) return;

    try {
        const response = await API.get('/history?limit=200');
        if (response.success) {
            allHistoryRecords = response.data.records || [];
            filterAndRenderHistory();
        }
    } catch (err) {
        tbody.innerHTML = `
            <tr>
                <td colspan="11" class="text-center py-4 text-rose">
                    <i class="fa-solid fa-triangle-exclamation me-2"></i> Failed to load history: ${err.message}
                </td>
            </tr>
        `;
    }
}

function filterAndRenderHistory() {
    const searchTerm = (document.getElementById('historySearchInput')?.value || '').toLowerCase();
    const verdictVal = document.getElementById('verdictFilter')?.value || '';

    const filtered = allHistoryRecords.filter(item => {
        const matchesVerdict = !verdictVal || item.prediction === verdictVal;
        const matchesSearch = !searchTerm || (
            (item.source_ip && item.source_ip.toLowerCase().includes(searchTerm)) ||
            (item.destination_ip && item.destination_ip.toLowerCase().includes(searchTerm)) ||
            (item.attack_type && item.attack_type.toLowerCase().includes(searchTerm)) ||
            (item.protocol && item.protocol.toLowerCase().includes(searchTerm)) ||
            (item.prediction && item.prediction.toLowerCase().includes(searchTerm))
        );
        return matchesVerdict && matchesSearch;
    });

    const countEl = document.getElementById('historyRecordCount');
    if (countEl) countEl.textContent = `Showing ${filtered.length} of ${allHistoryRecords.length} records`;

    const tbody = document.getElementById('historyTableBody');
    if (filtered.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="11" class="text-center py-4 text-soc-muted">
                    No matching detection records found.
                </td>
            </tr>
        `;
        return;
    }

    tbody.innerHTML = filtered.map(log => {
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
                <td class="text-end pe-3">
                    <button class="btn btn-link btn-sm text-cyan p-0 me-2" onclick="viewDetails(${log.id})" title="Inspect Raw Flow">
                        <i class="fa-solid fa-eye"></i>
                    </button>
                    <button class="btn btn-link btn-sm text-rose p-0" onclick="deleteRecord(${log.id})" title="Delete Record">
                        <i class="fa-solid fa-trash"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

function viewDetails(recordId) {
    const record = allHistoryRecords.find(r => r.id === recordId);
    if (!record) return;

    document.getElementById('modalTitle').textContent = `Flow Record #${record.id} [${record.prediction}]`;
    
    let rawObj = record;
    if (record.raw_features) {
        try {
            rawObj = JSON.parse(record.raw_features);
        } catch(e) {}
    }
    document.getElementById('modalRawJson').textContent = JSON.stringify(rawObj, null, 2);

    const modal = new bootstrap.Modal(document.getElementById('recordDetailModal'));
    modal.show();
}

async function deleteRecord(recordId) {
    if (!confirm(`Are you sure you want to delete prediction record #${recordId}?`)) return;

    try {
        const response = await API.delete(`/history/${recordId}`);
        if (response.success) {
            allHistoryRecords = allHistoryRecords.filter(r => r.id !== recordId);
            filterAndRenderHistory();
        }
    } catch (err) {
        alert(`Delete failed: ${err.message}`);
    }
}

async function clearAllHistory() {
    if (!confirm('Are you sure you want to delete ALL prediction records from the database? This cannot be undone.')) return;

    try {
        const response = await API.delete('/history/clear');
        if (response.success) {
            allHistoryRecords = [];
            filterAndRenderHistory();
        }
    } catch (err) {
        alert(`Clear failed: ${err.message}`);
    }
}
