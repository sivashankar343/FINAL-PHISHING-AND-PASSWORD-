import { generatePassword } from '../src/core/passwordGenerator.mjs';

const lengthSlider = document.getElementById('passwordLength');
const lengthValue = document.getElementById('lengthValue');
const generateBtn = document.getElementById('generateBtn');
const passwordDisplay = document.getElementById('passwordDisplay');
const generatedPassword = document.getElementById('generatedPassword');
const copyBtn = document.getElementById('copyBtn');
const saveHistoryBtn = document.getElementById('saveHistoryBtn');
const downloadBtn = document.getElementById('downloadBtn');
const regenerateBtn = document.getElementById('regenerateBtn');
const strengthBadge = document.getElementById('strengthBadge');
const strengthMeter = document.getElementById('strengthMeter');
const strengthText = document.getElementById('strengthText');

const platformSelect = document.getElementById('platformSelect');
const selectedPlatformLabel = document.getElementById('selectedPlatformLabel');
const userNameInput = document.getElementById('userName');
const userBirthdayInput = document.getElementById('userBirthday');
const userPhoneInput = document.getElementById('userPhone');

const includeUppercase = document.getElementById('includeUppercase');
const includeLowercase = document.getElementById('includeLowercase');
const includeNumbers = document.getElementById('includeNumbers');
const includeSymbols = document.getElementById('includeSymbols');

lengthSlider.addEventListener('input', (e) => {
    lengthValue.textContent = e.target.value;
});

function showToast(message, color = '#0284c7') {
    const toast = document.createElement('div');
    toast.textContent = message;
    toast.style.cssText =
        `position:fixed;bottom:24px;right:24px;z-index:9999;background:${color};color:#fff;` +
        'padding:0.65rem 1.2rem;border-radius:10px;font-family:Inter,sans-serif;font-size:0.85rem;' +
        'font-weight:600;box-shadow:0 8px 24px rgba(0,0,0,0.35);';
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}

function handleGenerate() {
    const res = generatePassword({
        length: Number(lengthSlider.value),
        uppercase: includeUppercase.checked,
        lowercase: includeLowercase.checked,
        numbers: includeNumbers.checked,
        symbols: includeSymbols.checked,
        personalData: {
            name: userNameInput.value.trim(),
            birthday: userBirthdayInput.value,
            phone: userPhoneInput.value.trim(),
        },
    });

    if (!res.success) {
        showToast(res.error, '#ef4444');
        return;
    }

    generatedPassword.textContent = res.password;
    if (selectedPlatformLabel) {
        const appName = platformSelect && platformSelect.value ? platformSelect.value : '';
        selectedPlatformLabel.textContent = appName ? `(${appName})` : '';
    }
    passwordDisplay.classList.remove('hidden');

    const { strength } = res;
    strengthBadge.className = `strength-badge strength-${strength.level === 'moderate' ? 'medium' : strength.level}`;
    strengthBadge.textContent = `${strength.label} (${strength.entropyBits} bits)`;
    strengthMeter.className = `strength-fill ${strength.level === 'moderate' ? 'medium' : strength.level}`;
    strengthText.textContent = `${strength.label} (${strength.entropyBits} bits)`;
}

async function copyToClipboard() {
    const pwd = generatedPassword.textContent;
    if (!pwd) return;
    try {
        await navigator.clipboard.writeText(pwd);
        showToast('Copied to clipboard. Clear clipboard after pasting.', '#10b981');
    } catch {
        showToast('Clipboard copy failed. Please copy manually.', '#ef4444');
    }
}

function downloadCurrentOnly() {
    const pwd = generatedPassword.textContent;
    if (!pwd) return;
    const appName = platformSelect && platformSelect.value ? platformSelect.value : 'General';
    const content = `Platform: ${appName}\nGenerated Password: ${pwd}\n(Save in an encrypted password manager and delete this file.)\n`;
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'generated-password.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

async function saveToHistory() {
    const pwd = generatedPassword.textContent;
    if (!pwd) return;
    const platform = platformSelect && platformSelect.value ? platformSelect.value : 'General';
    const strength = strengthText.textContent || '';
    if (saveHistoryBtn) saveHistoryBtn.disabled = true;
    try {
        const res = await fetch('/api/save-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ platform, password: pwd, strength }),
        });
        const data = await res.json();
        showToast(data.message || (data.success ? 'Saved!' : 'Save failed.'), data.success ? '#10b981' : '#ef4444');
    } catch {
        showToast('Could not reach server.', '#ef4444');
    } finally {
        if (saveHistoryBtn) saveHistoryBtn.disabled = false;
    }
}

generateBtn.addEventListener('click', handleGenerate);
regenerateBtn.addEventListener('click', handleGenerate);
copyBtn.addEventListener('click', copyToClipboard);
if (saveHistoryBtn) {
    saveHistoryBtn.addEventListener('click', saveToHistory);
}
if (downloadBtn) {
    downloadBtn.addEventListener('click', downloadCurrentOnly);
}
