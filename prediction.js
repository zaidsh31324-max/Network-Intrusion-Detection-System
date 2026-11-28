/**
 * Single Prediction Page Controller
 * Handles manual flow input, demo presets, and real-time AI inference.
 */

document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('singlePredictionForm');
    const demoNormalBtn = document.getElementById('demoNormalBtn');
    const demoAttackBtn = document.getElementById('demoAttackBtn');

    // Preset 1: Normal Web Traffic
    if (demoNormalBtn) {
        demoNormalBtn.addEventListener('click', () => {
            setFormValues({
                protocol_type: 'tcp',
                service: 'http',
                flag: 'SF',
                duration: 0.12,
                src_bytes: 480,
                dst_bytes: 3600,
                count: 4,
                srv_count: 4,
                same_srv_rate: 1.0,
                diff_srv_rate: 0.0,
                dst_host_count: 42,
                dst_host_srv_count: 38,
                dst_host_same_srv_rate: 0.90,
                dst_host_diff_srv_rate: 0.10,
                source_ip: '192.168.1.105',
                destination_ip: '10.0.0.1'
            });
        });
    }

    // Preset 2: SYN Flood DoS Attack
    if (demoAttackBtn) {
        demoAttackBtn.addEventListener('click', () => {
            setFormValues({
                protocol_type: 'tcp',
                service: 'http',
                flag: 'S0',
                duration: 0.001,
                src_bytes: 0,
                dst_bytes: 0,
                count: 380,
                srv_count: 380,
                same_srv_rate: 1.0,
                diff_srv_rate: 0.0,
                dst_host_count: 255,
                dst_host_srv_count: 255,
                dst_host_same_srv_rate: 1.0,
                dst_host_diff_srv_rate: 0.0,
                source_ip: '172.16.0.44',
                destination_ip: '10.0.0.1'
            });
        });
    }

    // Form Submission
    if (form) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('predictBtn');
            const originalBtnHtml = btn.innerHTML;
            btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin me-2"></i> Analyzing with AI Model...';
            btn.disabled = true;

            const formData = new FormData(form);
            const payload = Object.fromEntries(formData.entries());

            try {
                const response = await API.post('/predict', payload);
                if (response.success) {
                    displayResult(response.data);
                }
            } catch (err) {
                alert(`Prediction error: ${err.message}`);
            } finally {
                btn.innerHTML = originalBtnHtml;
                btn.disabled = false;
            }
        });
    }
});

function setFormValues(data) {
    for (const [key, value] of Object.entries(data)) {
        const input = document.getElementById(key);
        if (input) {
            input.value = value;
        }
    }
}

function displayResult(result) {
    const placeholder = document.getElementById('resultPlaceholder');
    const content = document.getElementById('resultContent');
    const badgeWrapper = document.getElementById('verdictBadgeWrapper');
    const verdictIcon = document.getElementById('verdictIcon');
    const verdictTitle = document.getElementById('verdictTitle');
    const verdictSubtitle = document.getElementById('verdictSubtitle');
    const resultConfidence = document.getElementById('resultConfidence');
    const resultRisk = document.getElementById('resultRisk');
    const resultAttackType = document.getElementById('resultAttackType');
    const confidenceBar = document.getElementById('confidenceBar');
    const confidenceBarText = document.getElementById('confidenceBarText');

    placeholder.classList.add('d-none');
    content.classList.remove('d-none');

    const isNormal = result.prediction === 'Normal';

    if (isNormal) {
        badgeWrapper.className = 'p-4 rounded-3 border mb-4 text-center verdict-normal';
        verdictIcon.innerHTML = '<i class="fa-solid fa-shield-check fa-3x text-emerald"></i>';
        verdictTitle.textContent = 'NORMAL TRAFFIC';
        verdictTitle.className = 'fw-bold mb-1 font-mono text-emerald';
        verdictSubtitle.textContent = 'BENIGN NETWORK FLOW DETECTED';
        verdictSubtitle.className = 'text-xs mb-0 text-uppercase tracking-wider fw-semibold text-emerald';

        resultRisk.className = 'fw-bold fs-5 font-mono text-emerald';
        confidenceBar.className = 'progress-bar bg-emerald';
    } else {
        badgeWrapper.className = 'p-4 rounded-3 border mb-4 text-center verdict-intrusion';
        verdictIcon.innerHTML = '<i class="fa-solid fa-triangle-exclamation fa-3x text-rose"></i>';
        verdictTitle.textContent = 'INTRUSION DETECTED';
        verdictTitle.className = 'fw-bold mb-1 font-mono text-rose';
        verdictSubtitle.textContent = `ALERT: ${result.attack_type.toUpperCase()} IDENTIFIED`;
        verdictSubtitle.className = 'text-xs mb-0 text-uppercase tracking-wider fw-semibold text-rose';

        resultRisk.className = 'fw-bold fs-5 font-mono text-rose';
        confidenceBar.className = 'progress-bar bg-rose';
    }

    resultConfidence.textContent = `${result.confidence_percentage}%`;
    resultRisk.textContent = result.risk_level;
    resultAttackType.textContent = result.attack_type;
    confidenceBar.style.width = `${result.confidence_percentage}%`;
    confidenceBarText.textContent = `${result.confidence_percentage}%`;
}
