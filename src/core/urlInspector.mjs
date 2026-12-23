/**
 * Structural URL Security Inspection Engine.
 * Performs offline structural, protocol, host-boundary, Punycode, and heuristic analysis.
 * Explicitly separates structural observations from live security verification.
 */

import { extractDomainParts } from './hostComparator.mjs';

export const SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.top', '.work',
    '.date', '.racing', '.review', '.download', '.stream', '.science', '.cricket', '.zip', '.mov',
];

export const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 't.co',
    'is.gd', 'buff.ly', 'adf.ly', 'short.io', 'rb.gy', 'cutt.ly', 'tiny.cc',
]);

export const SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'secure', 'account', 'update', 'confirm',
    'banking', 'suspended', 'locked', 'unusual', 'urgent', 'password',
    'signin', 'wallet', 'crypto', 'credential', 'webscr',
];

export const BRAND_TARGETS = {
    paypal: ['paypa1', 'paypai', 'paypall', 'paypa-', 'paypa_', 'paypal-'],
    google: ['gooogle', 'googie', 'goog1e', 'gogle', 'g00gle'],
    amazon: ['amazom', 'amaz0n', 'arnazon', 'amazon-', 'arnaz0n'],
    microsoft: ['micros0ft', 'micosoft', 'microsft', 'micro-soft', 'rnicrosoft'],
    facebook: ['faceb00k', 'facebo0k', 'facebok', 'face-book'],
    apple: ['app1e', 'appl3', 'aple', 'apple-'],
    netflix: ['netf1ix', 'netfl1x', 'netflex', 'net-flix'],
    instagram: ['instagr4m', 'insta-gram', 'instaqram'],
    github: ['githib', 'gith-ub', 'git-hub', 'g1thub'],
    linkedin: ['link3din', 'linked-in', 'linkedln'],
};

const DANGEROUS_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'blob:']);
const ALLOWED_WEB_SCHEMES = new Set(['http:', 'https:']);

export const MAX_URL_LENGTH = 4096;

/**
 * Parse and validate a URL string per paper Section III-A:
 * - 1–4,096 characters
 * - Rejects whitespace, control characters, and backslashes before parsing
 * - Requires explicit http:// or https:// scheme and nonempty authority
 * @param {string} rawInput
 */
export function parseAndValidateUrl(rawInput) {
    if (typeof rawInput !== 'string') {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: 'URL input must be a string.' };
    }
    const trimmed = rawInput.trim();
    if (!trimmed || trimmed.length > MAX_URL_LENGTH) {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: `URL must be between 1 and ${MAX_URL_LENGTH} characters.` };
    }
    // eslint-disable-next-line no-control-regex
    if (/[\x00-\x1F\x7F\s\\]/.test(trimmed)) {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: 'URL must not contain whitespace, control characters, or backslashes.' };
    }

    const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
    if (!schemeMatch) {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: 'URL must include an explicit http:// or https:// scheme.' };
    }

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: 'Malformed URL structure.' };
    }

    const protocol = parsed.protocol.toLowerCase();
    if (DANGEROUS_SCHEMES.has(protocol) || !ALLOWED_WEB_SCHEMES.has(protocol)) {
        return {
            valid: true,
            status: 'UNSUPPORTED_SCHEME',
            normalizedUrl: `${protocol}//`,
            url: parsed,
            error: null,
        };
    }

    if (!parsed.hostname) {
        return { valid: false, status: 'INVALID', normalizedUrl: null, url: null, error: 'URL is missing a nonempty authority/hostname.' };
    }

    return {
        valid: true,
        status: 'ANALYZED',
        normalizedUrl: `${protocol}//${parsed.hostname}${parsed.port ? ':' + parsed.port : ''}`,
        url: parsed,
        error: null,
    };
}

/**
 * Inspect a URL for structural anomalies and phishing heuristics.
 * Never declares a website "safe" or "legitimate".
 * @param {string} rawInput
 */
export function inspectUrl(rawInput) {
    const parsedResult = parseAndValidateUrl(rawInput);
    if (!parsedResult.valid || !parsedResult.url) {
        return {
            valid: false,
            error: parsedResult.error || 'Invalid URL.',
            input: rawInput,
        };
    }

    const url = parsedResult.url;
    const protocol = url.protocol.toLowerCase();
    const indicators = [];
    let structuralRiskPoints = 0;

    const addIndicator = (type, category, title, description, points = 0) => {
        indicators.push({ type, category, title, description, points });
        structuralRiskPoints += points;
    };

    // 1. Protocol Validation
    if (DANGEROUS_SCHEMES.has(protocol)) {
        addIndicator(
            'danger',
            'protocol',
            'Dangerous or Non-Web URI Scheme',
            `Scheme "${protocol}" can execute code or access local resources and is not a standard web URL.`,
            45
        );
    } else if (!ALLOWED_WEB_SCHEMES.has(protocol)) {
        addIndicator(
            'warning',
            'protocol',
            'Non-HTTP(S) Protocol',
            `Protocol "${protocol}" is not standard HTTP/HTTPS web traffic.`,
            20
        );
    } else if (protocol === 'http:') {
        addIndicator(
            'warning',
            'protocol',
            'Unencrypted HTTP Protocol',
            'Uses plaintext HTTP without TLS transport encryption.',
            15
        );
    } else {
        addIndicator(
            'info',
            'protocol',
            'HTTPS Scheme Specified',
            'Uses https:// scheme. Note: HTTPS alone does not prove a site is benign or trustworthy.',
            0
        );
    }

    // 2. Domain & Host Extraction
    const domainInfo = extractDomainParts(url.hostname);
    const hostname = domainInfo.hostname;
    const registrableDomain = domainInfo.registrableDomain || hostname;

    // 3. Userinfo / @ Symbol in Authority (detects even empty @ before host; ignores @ in path/query/fragment)
    const authorityPart = rawInput.split('://')[1]?.split(/[/?#]/)[0] || '';
    if (url.username || url.password || authorityPart.includes('@')) {
        addIndicator(
            'danger',
            'authority',
            'Userinfo (@) in Authority',
            'Authority contains "@" user-information syntax, which can mislead readers about the actual destination host.',
            25
        );
    }

    // 4. IP Address & Obfuscated IP Handling
    if (domainInfo.ipInfo.isIp) {
        const pts = domainInfo.ipInfo.version === 'obfuscated-ip' ? 35 : 25;
        addIndicator(
            'danger',
            'host',
            'IP Address Host Detected',
            `${domainInfo.ipInfo.details}. Public web services rarely require raw IP literals.`,
            pts
        );
    }

    // 5. Unicode & Punycode (IDN Homograph) Handling
    if (domainInfo.idnInfo.malformedPunycode) {
        addIndicator(
            'danger',
            'idn',
            'Malformed Punycode Label',
            'Hostname contains an invalid xn-- Punycode label.',
            30
        );
    } else if (domainInfo.idnInfo.hasPunycode || domainInfo.idnInfo.hasNonAscii) {
        addIndicator(
            'danger',
            'idn',
            'Internationalized / Punycode Domain',
            `ASCII: "${domainInfo.idnInfo.ascii}" | Decoded: "${domainInfo.idnInfo.unicode}". Inspect carefully for homograph spoofing.`,
            20
        );
    }

    // 6. URL Shortener Identification (exact host or registrable-domain match, NOT substring)
    if (hostname && (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(registrableDomain))) {
        addIndicator(
            'warning',
            'shortener',
            'URL Shortener Domain',
            `Host "${hostname}" is a known URL shortener that obscures the final destination.`,
            15
        );
    }

    // 7. Suspicious TLD Check
    const matchedTld = SUSPICIOUS_TLDS.find((tld) => hostname.endsWith(tld));
    if (matchedTld) {
        addIndicator(
            'warning',
            'tld',
            'High-Abuse Top-Level Domain',
            `The TLD "${matchedTld}" is frequently observed in disposable or phishing registrations.`,
            20
        );
    }

    // 8. Subdomain Boundary & Depth Check
    if (domainInfo.subdomainDepth >= 3) {
        addIndicator(
            'warning',
            'subdomain',
            'Deep Subdomain Nesting',
            `Found ${domainInfo.subdomainDepth} subdomain levels before registrable domain "${registrableDomain}".`,
            15
        );
    }

    // Check if a known brand appears in subdomains while registrable domain differs
    for (const brand of Object.keys(BRAND_TARGETS)) {
        const inSubdomain = domainInfo.subdomains.some((lbl) => lbl.includes(brand));
        if (inSubdomain && !registrableDomain.startsWith(`${brand}.`)) {
            addIndicator(
                'danger',
                'boundary',
                'Brand Name Outside Registrable Domain',
                `Subdomain references "${brand}", but the authoritative registrable domain is "${registrableDomain}".`,
                30
            );
            break;
        }
    }

    // 9. Look-alike / Typosquatting Check on Registrable Domain
    for (const [brand, variants] of Object.entries(BRAND_TARGETS)) {
        const hit = variants.find((v) => registrableDomain.includes(v));
        if (hit) {
            addIndicator(
                'danger',
                'typosquatting',
                'Look-Alike Registrable Domain',
                `Registrable domain "${registrableDomain}" contains "${hit}", resembling "${brand}".`,
                30
            );
            break;
        }
    }

    // 10. Excessive Hyphens in Hostname
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount > 2) {
        addIndicator(
            'warning',
            'host',
            'Multiple Hyphens in Hostname',
            `Hostname contains ${hyphenCount} hyphens, which can indicate deceptive domain construction.`,
            10
        );
    }

    // 11. Port & Path Analysis
    if (url.port && !['80', '443', ''].includes(url.port)) {
        addIndicator(
            'warning',
            'port',
            'Non-Standard Port Specified',
            `Port ${url.port} is specified instead of standard web ports (80/443).`,
            10
        );
    }

    const fullPathAndQuery = `${url.pathname}${url.search}${url.hash}`.toLowerCase();
    if (/\.(exe|scr|bat|cmd|ps1|vbs|msi|apk)(\?|$)/i.test(url.pathname)) {
        addIndicator(
            'danger',
            'path',
            'Executable File Extension in Path',
            'URL path points directly to an executable or installer file extension.',
            25
        );
    }

    const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) =>
        hostname.includes(kw) || fullPathAndQuery.includes(kw)
    );
    if (matchedKeywords.length > 0) {
        const kwPoints = Math.min(25, matchedKeywords.length * 8);
        addIndicator(
            'warning',
            'keywords',
            'Sensitive Action Keywords',
            `URL contains credential/action keywords (${matchedKeywords.slice(0, 4).join(', ')}).`,
            kwPoints
        );
    }

    if (url.href.length > 100) {
        addIndicator(
            'warning',
            'length',
            'Unusually Long URL',
            `URL length is ${url.href.length} characters, which can obscure parameters or redirect targets.`,
            10
        );
    }

    const cappedScore = Math.min(100, structuralRiskPoints);
    let assessmentLevel;
    let assessmentLabel;
    let summary;

    if (cappedScore === 0) {
        assessmentLevel = 'no-structural-flags';
        assessmentLabel = 'No Structural Red Flags Observed';
        summary =
            'No structural anomalies were triggered by local heuristics. This does NOT verify that the site is safe or legitimate.';
    } else if (cappedScore <= 25) {
        assessmentLevel = 'low-structural-concern';
        assessmentLabel = 'Minor Structural Indicators';
        summary =
            'Minor structural anomalies observed. Independently verify the registrable domain and destination before trusting.';
    } else if (cappedScore <= 55) {
        assessmentLevel = 'elevated-structural-concern';
        assessmentLabel = 'Elevated Structural Indicators';
        summary =
            'Multiple structural warning signs observed. Verify the host boundary and source out-of-band before proceeding.';
    } else {
        assessmentLevel = 'high-structural-concern';
        assessmentLabel = 'High Structural Risk Indicators';
        summary =
            'Strong structural phishing/obfuscation indicators detected. Do not enter credentials or download files without independent verification.';
    }

    // Data-minimized returned record (omits path, query, fragment, and userinfo values per Section III-A)
    return {
        valid: true,
        status: parsedResult.status,
        normalizedUrl: parsedResult.normalizedUrl,
        components: {
            protocol,
            hostname,
            registrableDomain,
            subdomains: domainInfo.subdomains,
            tld: domainInfo.tld,
            port: url.port || (protocol === 'https:' ? '443 (default)' : protocol === 'http:' ? '80 (default)' : 'none'),
            unicodeHost: domainInfo.idnInfo.unicode,
            hasPunycode: domainInfo.idnInfo.hasPunycode,
            isIp: domainInfo.ipInfo.isIp,
        },
        structuralScore: cappedScore,
        assessmentLevel,
        assessmentLabel,
        summary,
        verificationStatus: {
            verifiedSafe: false,
            verdict: 'UNVERIFIED',
            mode: 'local-structural-only',
            disclaimer:
                'UNVERIFIED: Local structural inspection only. Path, query, fragment, and userinfo values are omitted from this record.',
        },
        indicators,
    };
}
