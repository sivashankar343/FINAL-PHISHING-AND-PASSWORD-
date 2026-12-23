/**
 * Security & input validation utilities shared across frontend and backend.
 */

const HTML_ESCAPE_MAP = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
    '/': '&#x2F;',
};

/**
 * Escape untrusted text before inserting into HTML contexts.
 * Prefer textContent in DOM manipulation; use this when HTML strings are unavoidable.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[&<>"'/]/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

/**
 * Trim and strip ASCII control characters from user input.
 * @param {unknown} value
 * @param {number} [maxLength=2048]
 * @returns {string}
 */
export function sanitizeText(value, maxLength = 2048) {
    if (typeof value !== 'string') return '';
    // eslint-disable-next-line no-control-regex
    const cleaned = value.replace(/[\x00-\x1F\x7F]/g, '').trim();
    return cleaned.slice(0, maxLength);
}

/**
 * Validate an email address format.
 * @param {unknown} email
 * @returns {boolean}
 */
export function isValidEmail(email) {
    if (typeof email !== 'string') return false;
    const trimmed = email.trim();
    if (trimmed.length < 3 || trimmed.length > 254) return false;
    return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(trimmed);
}

/**
 * Ensure a redirect target is a safe relative path within this origin.
 * @param {unknown} path
 * @returns {boolean}
 */
export function isSafeRedirectPath(path) {
    if (typeof path !== 'string') return false;
    if (!path.startsWith('/')) return false;
    if (path.startsWith('//') || path.includes('\\')) return false;
    return true;
}
