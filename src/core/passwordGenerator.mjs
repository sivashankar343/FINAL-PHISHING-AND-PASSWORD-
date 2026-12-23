/**
 * Cryptographically Secure Password Generator (Paper-Aligned Two-Level Rejection Sampler).
 *
 * Level 1: 32-bit word rejection sampling (< floor(2^32 / A) * A), max 4,096 random words.
 * Level 2: Whole-candidate rejection if any selected class is missing, max 128 candidate attempts.
 * Fails without insecure fallback if Web Crypto is unavailable or resource caps are reached.
 */

export const CHARSETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}:;,.', // 22 symbols (total 4-class alphabet A = 84)
};

const AMBIGUOUS_CHARS = new Set(['0', 'O', '1', 'l', 'I']);

export const MIN_PASSWORD_LENGTH = 16;
export const MAX_PASSWORD_LENGTH = 64;
export const MAX_CANDIDATE_ATTEMPTS = 128;
export const MAX_RANDOM_WORDS = 4096;

/**
 * Return a cryptographically secure random integer in [0, maxExclusive) using 32-bit rejection sampling.
 * @param {number} maxExclusive
 * @param {{ wordsUsed: number, maxWords: number }} [budget]
 * @returns {number}
 */
export function secureRandomInt(maxExclusive, budget = null) {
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

    while (true) {
        if (budget && budget.wordsUsed >= budget.maxWords) {
            throw new Error(`Random-word budget exhausted (${budget.maxWords} words).`);
        }
        cryptoObj.getRandomValues(buf);
        if (budget) budget.wordsUsed += 1;
        if (buf[0] < limit) {
            return buf[0] % maxExclusive;
        }
    }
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
    if (options.uppercase) activePools.push({ key: 'uppercase', chars: filterAmbiguous(CHARSETS.uppercase, excludeAmbiguous), set: null });
    if (options.lowercase) activePools.push({ key: 'lowercase', chars: filterAmbiguous(CHARSETS.lowercase, excludeAmbiguous), set: null });
    if (options.numbers) activePools.push({ key: 'numbers', chars: filterAmbiguous(CHARSETS.numbers, excludeAmbiguous), set: null });
    if (options.symbols) activePools.push({ key: 'symbols', chars: filterAmbiguous(CHARSETS.symbols, excludeAmbiguous), set: null });

    if (activePools.length === 0) {
        return {
            valid: false,
            error: 'Select at least one character class (uppercase, lowercase, numbers, or symbols).',
        };
    }

    for (const pool of activePools) {
        pool.set = new Set(pool.chars);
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
 * Estimate password strength and theoretical policy-space entropy with explicit assumptions.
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
            `Assumes uniform independent selection from an ${effectivePool}-character pool using Web Crypto rejection sampling. ` +
            'Theoretical log2 space size is not measured human guessability.',
    };
}

/**
 * Generate a password using paper-aligned two-level rejection sampling
 * (128-candidate cap, 4,096-word cap, whole-candidate class-membership rejection).
 * @param {object} options
 */
export function generatePassword(options = {}) {
    const validation = validateGeneratorOptions(options);
    if (!validation.valid) {
        return { success: false, error: validation.error };
    }

    const { length, activePools, combinedPool } = validation;
    const personalData = options.personalData || null;
    const budget = { wordsUsed: 0, maxWords: MAX_RANDOM_WORDS };

    let candidatesTried = 0;
    let finalPassword = null;
    let overlapWarnings = [];

    try {
        while (candidatesTried < MAX_CANDIDATE_ATTEMPTS) {
            candidatesTried += 1;
            const chars = new Array(length);
            for (let i = 0; i < length; i++) {
                chars[i] = combinedPool[secureRandomInt(combinedPool.length, budget)];
            }

            // Whole-candidate rejection: every selected class must appear at least once
            const meetsAllClasses = activePools.every((pool) => chars.some((ch) => pool.set.has(ch)));
            if (!meetsAllClasses) continue;

            const candidate = chars.join('');
            if (personalData) {
                overlapWarnings = findPersonalDataOverlap(candidate, personalData);
                if (overlapWarnings.length > 0) continue;
            }

            finalPassword = candidate;
            break;
        }
    } catch (err) {
        return { success: false, error: err.message };
    }

    if (!finalPassword) {
        return {
            success: false,
            error: `Could not satisfy policy within ${MAX_CANDIDATE_ATTEMPTS} candidates / ${MAX_RANDOM_WORDS} random words.`,
        };
    }

    const strength = estimatePasswordStrength(finalPassword, combinedPool.length);

    return {
        success: true,
        password: finalPassword,
        length: finalPassword.length,
        poolSize: combinedPool.length,
        candidatesTried,
        wordsUsed: budget.wordsUsed,
        enabledClasses: activePools.map((p) => p.key),
        overlapWarnings,
        strength,
    };
}
