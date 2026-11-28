/**
 * Batch CSV Upload Controller
 * Handles drag-and-drop file upload, batch predictions, and CSV results export.
 */

let lastBatchResults = [];

document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('csvFileInput');
    const downloadBtn = document.getElementById('downloadResultsCsvBtn');

    if (!dropZone || !fileInput) return;

    // Drag-and-Drop Event Listeners
    ['dragenter', 'dragover'].forEach(eventName => {
        dropZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.add('dragover');
        });
    });

    ['dragleave', 'drop'].forEach(eventName => {
        dropZone.addEventListener(eventName, (e) => {
            e.preventDefault();
            e.stopPropagation();
            dropZone.classList.remove('dragover');
        });
    });

    dropZone.addEventListener('drop', (e) => {
        const files = e.dataTransfer.files;
        if (files.length > 0) {
            handleFileUpload(files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (fileInput.files.length > 0) {
            handleFileUpload(fileInput.files[0]);
        }
    });

    if (downloadBtn) {
        downloadBtn.addEventListener('click', downloadCsvResults);
    }
});

async function handleFileUpload(file) {
    if (!file.name.toLowerCase().endsWith('.csv')) {
        alert('Please upload a valid CSV (.csv) file.');
        return;
    }

    document.getElementById('selectedFileInfo').classList.remove('d-none');
    document.getElementById('selectedFileName').textContent = `${file.name} (${(file.size / 1024).toFixed(1)} KB)`;

    const progressContainer = document.getElementById('uploadProgressContainer');
    const resultsSection = document.getElementById('batchResultsSection');
    progressContainer.classList.remove('d-none');
    resultsSection.classList.add('d-none');

    const formData = new FormData();
    formData.append('file', file);

    try {
        const response = await API.postFormData('/predict/csv', formData);
        if (response.success) {
            renderBatchResults(response.data);
        }
    } catch (err) {
        alert(`Batch analysis failed: ${err.message}`);
    } finally {
        progressContainer.classList.add('d-none');
    }
}

function renderBatchResults(data) {
    lastBatchResults = data.predictions || [];

    document.getElementById('batchTotal').textContent = data.total_records.toLocaleString();
    document.getElementById('batchNormal').textContent = data.normal_count.toLocaleString();
    document.getElementById('batchIntrusion').textContent = data.intrusion_count.toLocaleString();
    document.getElementById('batchAttackPct').textContent = `${data.attack_percentage}%`;

    const tbody = document.getElementById('batchTableBody');
    tbody.innerHTML = lastBatchResults.map(item => {
        const isNormal = item.prediction === 'Normal';
        const badgeClass = isNormal ? 'bg-emerald-subtle text-emerald border border-emerald-500' : 'bg-rose-subtle text-rose border border-rose-500';
        
        let riskBadge = 'bg-emerald-subtle text-emerald';
        if (item.risk_level === 'MEDIUM') riskBadge = 'bg-amber-subtle text-amber';
        if (item.risk_level === 'HIGH') riskBadge = 'bg-rose-subtle text-rose';

        return `
            <tr>
                <td class="ps-3 fw-bold text-soc-muted">${item.row_index}</td>
                <td><span class="badge bg-soc-dark border border-soc-border text-soc-muted">${String(item.protocol_type).toUpperCase()}</span></td>
                <td class="text-soc-muted">${item.service}</td>
                <td><span class="text-soc-muted">${item.flag}</span></td>
                <td class="text-cyan">${item.src_bytes}</td>
                <td class="text-soc-light">${item.dst_bytes}</td>
                <td><span class="badge ${badgeClass} text-xs px-2 py-1">${item.prediction}</span></td>
                <td><span class="${isNormal ? 'text-soc-muted' : 'text-rose fw-bold'}">${item.attack_type}</span></td>
                <td class="text-cyan">${item.confidence_percentage}%</td>
                <td><span class="badge ${riskBadge} text-xs">${item.risk_level}</span></td>
            </tr>
        `;
    }).join('');

    document.getElementById('batchResultsSection').classList.remove('d-none');
}

function downloadCsvResults() {
    if (!lastBatchResults || lastBatchResults.length === 0) return;

    const headers = ['row_index', 'prediction', 'attack_type', 'confidence', 'risk_level', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'count'];
    const rows = lastBatchResults.map(r => [
        r.row_index,
        r.prediction,
        r.attack_type,
        r.confidence,
        r.risk_level,
        r.protocol_type,
        r.service,
        r.flag,
        r.src_bytes,
        r.dst_bytes,
        r.count
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
        + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');

    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `nids_prediction_results_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}
