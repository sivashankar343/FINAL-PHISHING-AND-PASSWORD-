/**
 * Cryptographically Secure Password Generator.
 * Uses Web Crypto / Node CSPRNG with rejection sampling (no PRNG fallback, no modulo bias).
 * Does not store or transmit generated passwords.
 */

export const CHARSETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?~',
};

const AMBIGUOUS_CHARS = new Set(['0', 'O', '1', 'l', 'I']);

export const MIN_PASSWORD_LENGTH = 4;
export const MAX_PASSWORD_LENGTH = 128;

/**
 * Return a cryptographically secure random integer in [0, maxExclusive).
 * Uses 32-bit rejection sampling to eliminate modulo bias.
 * @param {number} maxExclusive
 * @returns {number}
 */
export function secureRandomInt(maxExclusive) {
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
        throw new RangeError('maxExclusive must be a positive integer <= 2^32.');
    }
    if (maxExclusive === 1) return 0;

    const cryptoObj = globalThis.crypto;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
        throw new Error('Cryptographically secure random generator (crypto.getRandomValues) is unavailable.');
    }

    const maxUint32 = 0x100000000;
    const limit = Math.floor(maxUint32 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);

    // Rejection sampling loop
    while (true) {
        cryptoObj.getRandomValues(buf);
        if (buf[0] < limit) {
            return buf[0] % maxExclusive;
        }
    }
}

/**
 * In-place Fisher-Yates shuffle using CSPRNG rejection sampling.
 * @template T
 * @param {T[]} items
 * @returns {T[]}
 */
export function secureShuffle(items) {
    const arr = [...items];
    for (let i = arr.length - 1; i > 0; i--) {
        const j = secureRandomInt(i + 1);
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

function filterAmbiguous(str, excludeAmbiguous) {
    if (!excludeAmbiguous) return str;
    return [...str].filter((ch) => !AMBIGUOUS_CHARS.has(ch)).join('');
}

/**
 * Validate generator options and return active character pools.
 * @param {object} options
 */
export function validateGeneratorOptions(options = {}) {
    const length = Number(options.length);
    if (!Number.isInteger(length) || length < MIN_PASSWORD_LENGTH || length > MAX_PASSWORD_LENGTH) {
        return {
            valid: false,
            error: `Password length must be an integer between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH}.`,
        };
    }

    const excludeAmbiguous = Boolean(options.excludeAmbiguous);
    const activePools = [];
    if (options.uppercase) activePools.push({ key: 'uppercase', chars: filterAmbiguous(CHARSETS.uppercase, excludeAmbiguous) });
    if (options.lowercase) activePools.push({ key: 'lowercase', chars: filterAmbiguous(CHARSETS.lowercase, excludeAmbiguous) });
    if (options.numbers) activePools.push({ key: 'numbers', chars: filterAmbiguous(CHARSETS.numbers, excludeAmbiguous) });
    if (options.symbols) activePools.push({ key: 'symbols', chars: filterAmbiguous(CHARSETS.symbols, excludeAmbiguous) });

    if (activePools.length === 0) {
        return {
            valid: false,
            error: 'Select at least one character class (uppercase, lowercase, numbers, or symbols).',
        };
    }

    if (length < activePools.length) {
        return {
            valid: false,
            error: `Password length (${length}) cannot be smaller than the number of selected required classes (${activePools.length}).`,
        };
    }

    const combinedPool = activePools.map((p) => p.chars).join('');
    return {
        valid: true,
        length,
        excludeAmbiguous,
        activePools,
        combinedPool,
    };
}

/**
 * Check whether a password contains optional user-supplied personal tokens (case-insensitive).
 * @param {string} password
 * @param {{ name?: string, birthday?: string, phone?: string }} [personalData]
 * @returns {string[]}
 */
export function findPersonalDataOverlap(password, personalData = {}) {
    const warnings = [];
    const lower = password.toLowerCase();

    if (personalData.name) {
        const parts = String(personalData.name).toLowerCase().split(/\s+/).filter((p) => p.length >= 3);
        for (const part of parts) {
            if (lower.includes(part)) {
                warnings.push(`Contains name token "${part}"`);
            }
        }
    }

    if (personalData.birthday) {
        const parts = String(personalData.birthday).split('-').filter((p) => p.length >= 2);
        for (const part of parts) {
            if (password.includes(part)) {
                warnings.push(`Contains birth-date segment "${part}"`);
            }
        }
    }

    if (personalData.phone) {
        const digits = String(personalData.phone).replace(/\D/g, '');
        if (digits.length >= 4) {
            const segments = [digits.slice(0, 3), digits.slice(-4)];
            for (const seg of segments) {
                if (seg.length >= 3 && password.includes(seg)) {
                    warnings.push(`Contains phone-number segment "${seg}"`);
                }
            }
        }
    }

    return warnings;
}

/**
 * Estimate password strength and entropy with explicit assumptions.
 * @param {string} password
 * @param {number} [poolSize]
 */
export function estimatePasswordStrength(password, poolSize = null) {
    if (!password) {
        return {
            entropyBits: 0,
            observedPoolSize: 0,
            level: 'very-weak',
            label: 'Empty',
            assumptions: 'No password provided.',
        };
    }

    let observedPool = 0;
    if (/[a-z]/.test(password)) observedPool += 26;
    if (/[A-Z]/.test(password)) observedPool += 26;
    if (/[0-9]/.test(password)) observedPool += 10;
    if (/[^A-Za-z0-9]/.test(password)) observedPool += CHARSETS.symbols.length;

    const effectivePool = poolSize && poolSize > 0 ? poolSize : Math.max(observedPool, 1);
    const entropyBits = Number((password.length * Math.log2(effectivePool)).toFixed(2));

    let level;
    let label;
    if (entropyBits < 40) {
        level = 'weak';
        label = 'Weak';
    } else if (entropyBits < 64) {
        level = 'moderate';
        label = 'Moderate';
    } else if (entropyBits < 96) {
        level = 'strong';
        label = 'Strong';
    } else {
        level = 'very-strong';
        label = 'Very Strong';
    }

    return {
        entropyBits,
        observedPoolSize: observedPool,
        effectivePoolSize: effectivePool,
        level,
        label,
        assumptions:
            `Assumes uniform independent selection from a ${effectivePool}-character pool using CSPRNG. ` +
            'Theoretical policy space and real generator entropy differ when class-guarantee constraints or human patterns apply.',
    };
}

/**
 * Generate a cryptographically secure password satisfying all selected character classes.
 * @param {object} options
 */
export function generatePassword(options = {}) {
    const validation = validateGeneratorOptions(options);
    if (!validation.valid) {
        return { success: false, error: validation.error };
    }

    const { length, activePools, combinedPool } = validation;
    const personalData = options.personalData || null;
    const maxAttempts = 12;

    let finalPassword = '';
    let overlapWarnings = [];

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const chars = [];

        // Guarantee one character from each enabled class using CSPRNG
        for (const pool of activePools) {
            chars.push(pool.chars[secureRandomInt(pool.chars.length)]);
        }

        // Fill remaining positions uniformly from the combined pool
        for (let i = chars.length; i < length; i++) {
            chars.push(combinedPool[secureRandomInt(combinedPool.length)]);
        }

        finalPassword = secureShuffle(chars).join('');

        if (!personalData) break;
        overlapWarnings = findPersonalDataOverlap(finalPassword, personalData);
        if (overlapWarnings.length === 0) break;
    }

    const strength = estimatePasswordStrength(finalPassword, combinedPool.length);

    return {
        success: true,
        password: finalPassword,
        length: finalPassword.length,
        poolSize: combinedPool.length,
        enabledClasses: activePools.map((p) => p.key),
        overlapWarnings,
        strength,
    };
}
