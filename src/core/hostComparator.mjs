/**
 * Host comparison, Punycode decoding, IP detection, and subdomain boundary analysis.
 * Structural comparisons never verify website ownership, TLS, or overall safety.
 */

// Common multi-part public suffixes for practical offline eTLD+1 extraction.
// Note: This is a lightweight structural heuristic, not a full Public Suffix List.
const MULTI_PART_SUFFIXES = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'edu.in',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
    'com.br', 'net.br', 'org.br', 'gov.br',
    'co.nz', 'org.nz', 'govt.nz',
    'co.za', 'org.za', 'gov.za',
    'com.sg', 'edu.sg', 'gov.sg',
    'com.mx', 'org.mx', 'gob.mx',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn',
    'com.tw', 'org.tw', 'gov.tw',
    'com.hk', 'org.hk', 'gov.hk',
]);

// RFC 3492 Bootstring parameters for Punycode
const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;

function adapt(delta, numPoints, firstTime) {
    let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > ((BASE - TMIN) * TMAX) >> 1) {
        d = Math.floor(d / (BASE - TMIN));
        k += BASE;
    }
    return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

function decodeDigit(cp) {
    if (cp >= 48 && cp <= 57) return cp - 22;
    if (cp >= 65 && cp <= 90) return cp - 65;
    if (cp >= 97 && cp <= 122) return cp - 97;
    return BASE;
}

/**
 * Decode a single Punycode label (without the "xn--" prefix) per RFC 3492.
 * Returns null if the label is malformed.
 * @param {string} input
 * @returns {string | null}
 */
export function decodePunycodeLabel(input) {
    const output = [];
    let n = INITIAL_N;
    let i = 0;
    let bias = INITIAL_BIAS;

    const basicEnd = input.lastIndexOf('-');
    let ic = 0;
    if (basicEnd > 0) {
        for (let j = 0; j < basicEnd; j++) {
            const cp = input.charCodeAt(j);
            if (cp >= 0x80) return null;
            output.push(cp);
        }
        ic = basicEnd + 1;
    }

    while (ic < input.length) {
        const oldi = i;
        let w = 1;
        for (let k = BASE; ; k += BASE) {
            if (ic >= input.length) return null;
            const digit = decodeDigit(input.charCodeAt(ic++));
            if (digit >= BASE) return null;
            i += digit * w;
            const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
            if (digit < t) break;
            w *= BASE - t;
        }
        const outLen = output.length + 1;
        bias = adapt(i - oldi, outLen, oldi === 0);
        n += Math.floor(i / outLen);
        i %= outLen;
        if (n > 0x10FFFF) return null;
        output.splice(i, 0, n);
        i++;
    }

    try {
        return String.fromCodePoint(...output);
    } catch {
        return null;
    }
}

/**
 * Decode a full hostname containing xn-- labels to its Unicode representation.
 * @param {string} hostname
 * @returns {{ ascii: string, unicode: string, hasPunycode: boolean, hasNonAscii: boolean, malformedPunycode: boolean }}
 */
export function inspectInternationalHost(hostname) {
    const normalized = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
    const hasNonAscii = /[^\x00-\x7F]/.test(normalized);
    const labels = normalized.split('.');
    let hasPunycode = false;
    let malformedPunycode = false;

    const decodedLabels = labels.map((label) => {
        if (label.startsWith('xn--')) {
            hasPunycode = true;
            const decoded = decodePunycodeLabel(label.slice(4));
            if (decoded === null) {
                malformedPunycode = true;
                return label;
            }
            return decoded;
        }
        return label;
    });

    return {
        ascii: normalized,
        unicode: decodedLabels.join('.'),
        hasPunycode,
        hasNonAscii,
        malformedPunycode,
    };
}

/**
 * Detect whether a hostname is an IPv4, IPv6, or obfuscated numeric/hex/octal IP.
 * @param {string} hostname
 * @returns {{ isIp: boolean, version: 'ipv4' | 'ipv6' | 'obfuscated-ip' | null, details: string | null }}
 */
export function detectIpHost(hostname) {
    const host = String(hostname || '').trim().toLowerCase();
    if (!host) return { isIp: false, version: null, details: null };

    // Bracketed or raw IPv6
    if (host.startsWith('[') && host.endsWith(']')) {
        const inner = host.slice(1, -1);
        if (inner.includes(':')) {
            return { isIp: true, version: 'ipv6', details: 'Bracketed IPv6 literal host' };
        }
    }
    if (host.includes(':')) {
        return { isIp: true, version: 'ipv6', details: 'IPv6 literal host' };
    }

    // Standard dotted-decimal IPv4
    const ipv4Parts = host.split('.');
    if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
        return { isIp: true, version: 'ipv4', details: 'Dotted-decimal IPv4 address' };
    }

    // Single integer IP (e.g., 2130706433) or hex IP (e.g., 0x7f000001)
    if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/.test(host)) {
        return { isIp: true, version: 'obfuscated-ip', details: 'Numeric or hexadecimal IP representation' };
    }

    // Dotted hex/octal IPv4 (e.g., 0177.0.0.1 or 0x7f.0.0.1)
    if (
        ipv4Parts.length >= 2 &&
        ipv4Parts.length <= 4 &&
        ipv4Parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/.test(p)) &&
        ipv4Parts.some((p) => p.startsWith('0x') || (p.startsWith('0') && p.length > 1))
    ) {
        return { isIp: true, version: 'obfuscated-ip', details: 'Hexadecimal or octal dotted IP representation' };
    }

    return { isIp: false, version: null, details: null };
}

/**
 * Extract structural domain parts (labels, suffix, registrable domain, subdomains).
 * @param {string} rawHost
 * @returns {{
 *   valid: boolean,
 *   hostname: string,
 *   labels: string[],
 *   tld: string | null,
 *   registrableDomain: string | null,
 *   subdomains: string[],
 *   subdomainDepth: number,
 *   ipInfo: ReturnType<typeof detectIpHost>,
 *   idnInfo: ReturnType<typeof inspectInternationalHost>
 * }}
 */
export function extractDomainParts(rawHost) {
    const cleaned = String(rawHost || '').trim().toLowerCase().replace(/\.+$/, '');
    const ipInfo = detectIpHost(cleaned);
    const idnInfo = inspectInternationalHost(cleaned);

    if (!cleaned || /\s/.test(cleaned)) {
        return {
            valid: false,
            hostname: cleaned,
            labels: [],
            tld: null,
            registrableDomain: null,
            subdomains: [],
            subdomainDepth: 0,
            ipInfo,
            idnInfo,
        };
    }

    if (ipInfo.isIp) {
        return {
            valid: true,
            hostname: cleaned,
            labels: [cleaned],
            tld: null,
            registrableDomain: cleaned,
            subdomains: [],
            subdomainDepth: 0,
            ipInfo,
            idnInfo,
        };
    }

    const labels = cleaned.split('.').filter(Boolean);
    if (labels.length < 2) {
        return {
            valid: labels.length === 1 && cleaned === 'localhost',
            hostname: cleaned,
            labels,
            tld: null,
            registrableDomain: labels.length === 1 ? cleaned : null,
            subdomains: [],
            subdomainDepth: 0,
            ipInfo,
            idnInfo,
        };
    }

    const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
    const suffixCount = MULTI_PART_SUFFIXES.has(lastTwo) && labels.length >= 3 ? 2 : 1;
    const tld = labels.slice(-suffixCount).join('.');
    const registrableStart = labels.length - suffixCount - 1;
    const registrableDomain = labels.slice(registrableStart).join('.');
    const subdomains = labels.slice(0, registrableStart);

    return {
        valid: true,
        hostname: cleaned,
        labels,
        tld,
        registrableDomain,
        subdomains,
        subdomainDepth: subdomains.length,
        ipInfo,
        idnInfo,
    };
}

/**
 * Compute Levenshtein edit distance between two strings.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function levenshteinDistance(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
        for (let j = 1; j <= n; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            dp[i][j] = Math.min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost
            );
        }
    }
    return dp[m][n];
}

/**
 * Compare a candidate host against a reference host with strict subdomain boundary checks.
 * Never declares a site "safe" based solely on hostname comparison.
 * @param {string} candidateRaw
 * @param {string} referenceRaw
 */
export function compareHosts(candidateRaw, referenceRaw) {
    const candidate = extractDomainParts(normalizeHostInput(candidateRaw));
    const reference = extractDomainParts(normalizeHostInput(referenceRaw));

    if (!candidate.valid || !reference.valid) {
        return {
            valid: false,
            boundaryStatus: 'invalid_input',
            sameExactHost: false,
            sameRegistrableDomain: false,
            isSubdomainOfReference: false,
            isSuperdomainOfReference: false,
            candidate,
            reference,
            explanation: 'One or both hostnames are malformed or empty.',
            securityDisclaimer:
                'Structural host comparison cannot verify website legitimacy, TLS certificates, or content safety.',
        };
    }

    const candHost = candidate.hostname;
    const refHost = reference.hostname;

    const sameExactHost = candHost === refHost;
    const isSubdomainOfReference = !sameExactHost && candHost.endsWith(`.${refHost}`);
    const isSuperdomainOfReference = !sameExactHost && refHost.endsWith(`.${candHost}`);
    const sameRegistrableDomain =
        Boolean(candidate.registrableDomain) &&
        candidate.registrableDomain === reference.registrableDomain;

    let boundaryStatus;
    let explanation;

    if (sameExactHost) {
        boundaryStatus = 'exact_host_match';
        explanation = `Candidate host "${candHost}" exactly matches reference host "${refHost}" after normalization.`;
    } else if (isSubdomainOfReference) {
        boundaryStatus = 'subdomain_within_boundary';
        explanation = `"${candHost}" is a subdomain of "${refHost}". Both share the same right-hand host boundary, though subdomains may be delegated or independently hosted.`;
    } else if (isSuperdomainOfReference) {
        boundaryStatus = 'superdomain_of_reference';
        explanation = `"${candHost}" is a parent domain of "${refHost}".`;
    } else if (sameRegistrableDomain) {
        boundaryStatus = 'sibling_subdomain_same_registrable_domain';
        explanation = `"${candHost}" and "${refHost}" are sibling subdomains sharing registrable domain "${candidate.registrableDomain}".`;
    } else {
        boundaryStatus = 'cross_boundary_mismatch';
        const suffixSpoof =
            candHost.includes(refHost) ||
            (reference.registrableDomain && candHost.includes(reference.registrableDomain));
        const editDist =
            candidate.registrableDomain && reference.registrableDomain
                ? levenshteinDistance(candidate.registrableDomain, reference.registrableDomain)
                : null;
        explanation =
            `Cross-boundary mismatch: candidate registrable domain "${candidate.registrableDomain}" does not match reference "${reference.registrableDomain}".` +
            (suffixSpoof ? ' Warning: candidate embeds the reference name outside the authoritative right-hand boundary.' : '') +
            (editDist !== null && editDist > 0 && editDist <= 2
                ? ` Registrable domains are visually close (edit distance ${editDist}).`
                : '');
    }

    return {
        valid: true,
        boundaryStatus,
        sameExactHost,
        sameRegistrableDomain,
        isSubdomainOfReference,
        isSuperdomainOfReference,
        candidate,
        reference,
        explanation,
        securityDisclaimer:
            'Structural host comparison only evaluates DNS label boundaries. It never proves a website is safe, authentic, or free of phishing/malware.',
    };
}

function normalizeHostInput(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return '';
    if (/^https?:\/\//i.test(trimmed)) {
        try {
            return new URL(trimmed).hostname;
        } catch {
            return trimmed;
        }
    }
    return trimmed.split('/')[0].split('?')[0].split('#')[0].split(':')[0];
}
