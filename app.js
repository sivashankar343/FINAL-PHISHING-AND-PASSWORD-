import { inspectUrl } from './src/core/urlInspector.mjs';

const urlInput = document.getElementById('urlInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearUrlBtn = document.getElementById('clearUrlBtn');
const loadingState = document.getElementById('loadingState');
const resultsSection = document.getElementById('resultsSection');
const riskBadge = document.getElementById('riskBadge');
const riskScore = document.getElementById('riskScore');
const riskDescription = document.getElementById('riskDescription');
const verificationNotice = document.getElementById('verificationNotice');
const analyzedUrl = document.getElementById('analyzedUrl');
const componentsGrid = document.getElementById('componentsGrid');
const indicatorsList = document.getElementById('indicatorsList');
const progressCircle = document.getElementById('progressCircle');
const sendEmailBtn = document.getElementById('sendEmailBtn');
const emailStatus = document.getElementById('emailStatus');

let lastResult = null;

(async () => {
    try {
        const res = await fetch('/api/me');
        const data = await res.json();
        if (!data.success) {
            window.location.href = '/login.html';
        } else {
            const el = document.getElementById('loggedInUser');
            if (el) el.textContent = '👤 ' + data.user.username;
        }
    } catch {
        // Offline fallback
    }
})();

document.getElementById('logoutBtn').addEventListener('click', async () => {
    try {
        await fetch('/api/logout', { method: 'POST' });
    } catch {
        // ignore
    }
    window.location.href = '/login.html';
});

analyzeBtn.addEventListener('click', analyzeURL);
urlInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') analyzeURL();
});
if (clearUrlBtn) {
    clearUrlBtn.addEventListener('click', () => {
        urlInput.value = '';
        resultsSection.classList.add('hidden');
        lastResult = null;
        urlInput.focus();
    });
}
document.querySelectorAll('.sample-chip').forEach((chip) => {
    chip.addEventListener('click', () => {
        urlInput.value = chip.getAttribute('data-sample') || '';
        analyzeURL();
    });
});
if (sendEmailBtn) {
    sendEmailBtn.addEventListener('click', sendReport);
}

function analyzeURL() {
    const raw = urlInput.value.trim();
    const result = inspectUrl(raw);
    if (!result.valid) {
        showError(result.error || 'Please enter a valid URL.');
        return;
    }

    loadingState.classList.remove('hidden');
    resultsSection.classList.add('hidden');
    analyzeBtn.disabled = true;

    setTimeout(() => {
        loadingState.classList.add('hidden');
        analyzeBtn.disabled = false;
        displayResults(result);
    }, 200);
}

function displayResults(result) {
    resultsSection.classList.remove('hidden');

    const badgeClass =
        result.assessmentLevel === 'high-structural-concern' ? 'risk-critical' :
        result.assessmentLevel === 'elevated-structural-concern' ? 'risk-medium' :
        result.assessmentLevel === 'low-structural-concern' ? 'risk-low' : 'risk-safe';

    riskBadge.className = `inline-block px-4 py-1.5 rounded-full font-bold text-sm ${badgeClass}`;
    riskBadge.textContent = result.assessmentLabel;

    riskScore.textContent = String(result.structuralScore);
    const circumference = 2 * Math.PI * 84;
    progressCircle.style.strokeDashoffset = String(
        circumference - (result.structuralScore / 100) * circumference
    );

    analyzedUrl.textContent = result.normalizedUrl;
    riskDescription.textContent = result.summary;
    verificationNotice.textContent = result.verificationStatus.disclaimer;

    componentsGrid.replaceChildren();
    const c = result.components;
    const fields = [
        ['Protocol', c.protocol],
        ['Hostname', c.hostname || '(none)'],
        ['Registrable Domain', c.registrableDomain || '(none)'],
        ['Subdomains', c.subdomains.length ? c.subdomains.join('.') : '(none)'],
        ['Port', String(c.port)],
        ['Unicode Host', c.hasPunycode ? c.unicodeHost : '(ASCII)'],
    ];
    for (const [label, val] of fields) {
        const box = document.createElement('div');
        box.className = 'p-3.5 rounded-xl bg-[#090d12] border border-[#1e2d29]';
        const lbl = document.createElement('div');
        lbl.className = 'text-[11px] uppercase tracking-wider text-slate-400 font-semibold';
        lbl.textContent = label;
        const v = document.createElement('div');
        v.className = 'text-sm font-mono text-emerald-300 break-all mt-1';
        v.textContent = val;
        box.append(lbl, v);
        componentsGrid.appendChild(box);
    }

    indicatorsList.replaceChildren();
    result.indicators.forEach((ind) => {
        const item = document.createElement('div');
        const typeCls = ind.type === 'danger' ? 'danger' : ind.type === 'warning' ? 'warning' : 'safe';
        item.className = `indicator-item indicator-${typeCls}`;

        const title = document.createElement('h4');
        title.className = 'font-semibold text-white text-sm mb-0.5';
        title.textContent = `${ind.title}${ind.points ? ` (+${ind.points})` : ''}`;

        const desc = document.createElement('p');
        desc.className = 'text-xs md:text-sm text-slate-300';
        desc.textContent = ind.description;

        item.append(title, desc);
        indicatorsList.appendChild(item);
    });

    lastResult = result;
    if (emailStatus) emailStatus.textContent = '';
    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function sendReport() {
    if (!lastResult) return;
    sendEmailBtn.disabled = true;
    emailStatus.textContent = 'Sending report...';
    try {
        const res = await fetch('/api/send-report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: lastResult.normalizedUrl, result: lastResult }),
        });
        const data = await res.json();
        emailStatus.textContent = data.message || 'Done.';
    } catch {
        emailStatus.textContent = 'Email endpoint unavailable on this server.';
    } finally {
        sendEmailBtn.disabled = false;
    }
}

function showError(message) {
    const errorDiv = document.createElement('div');
    errorDiv.className = 'fixed top-20 right-4 bg-red-600 text-white px-5 py-3 rounded-xl shadow-lg z-50 text-sm font-medium';
    errorDiv.textContent = message;
    document.body.appendChild(errorDiv);
    setTimeout(() => errorDiv.remove(), 3500);
}
