/**
 * Exact Password Policy-Space Calculator using BigInt Inclusion-Exclusion.
 * Computes exact valid password counts under character-class requirements.
 *
 * Distinction note:
 * Theoretical policy-space size |S| measures the combinatorial cardinality of strings
 * satisfying a policy. It does NOT by itself guarantee that a specific password generator
 * samples uniformly over S or that human-chosen passwords have log2(|S|) bits of security.
 */

export const DEFAULT_CLASS_SIZES = {
    uppercase: 26,
    lowercase: 26,
    numbers: 10,
    symbols: 22,
};

export const PAPER_MIN_LENGTH = 16;
export const PAPER_MAX_LENGTH = 64;

/**
 * Exact integer exponentiation using BigInt.
 * @param {bigint} base
 * @param {number} exp
 * @returns {bigint}
 */
export function powBigInt(base, exp) {
    if (exp < 0) throw new RangeError('Exponent must be non-negative.');
    let result = 1n;
    let b = base;
    let e = BigInt(exp);
    while (e > 0n) {
        if (e & 1n) result *= b;
        b *= b;
        e >>= 1n;
    }
    return result;
}

/**
 * Compute log2(n) accurately for arbitrary-precision positive BigInt n.
 * @param {bigint} n
 * @returns {number}
 */
export function bigIntLog2(n) {
    if (n <= 0n) return 0;
    const bitLen = n.toString(2).length;
    if (bitLen <= 53) {
        return Math.log2(Number(n));
    }
    // Extract top 53 bits for mantissa precision
    const shift = BigInt(bitLen - 53);
    const topBits = Number(n >> shift);
    return (bitLen - 53) + Math.log2(topBits);
}

/**
 * Format a BigInt in readable scientific notation (e.g., "1.47 × 10^29").
 * @param {bigint} n
 * @returns {string}
 */
export function formatBigIntScientific(n) {
    if (n === 0n) return '0';
    const str = n.toString();
    if (str.length <= 6) return n.toLocaleString('en-US');
    const exp = str.length - 1;
    const mantissa = `${str[0]}.${str.slice(1, 4)}`;
    return `${mantissa} × 10^${exp}`;
}

/**
 * Validate policy configuration and detect invalid or impossible policies.
 * @param {object} policy
 */
export function validatePolicy(policy = {}) {
    const minLength = Number(policy.minLength);
    const maxLength = Number(policy.maxLength);

    if (!Number.isInteger(minLength) || !Number.isInteger(maxLength)) {
        return { valid: false, status: 'invalid', error: 'Minimum and maximum lengths must be integers.' };
    }
    if (minLength < 1 || maxLength < 1) {
        return { valid: false, status: 'invalid', error: 'Password lengths must be at least 1.' };
    }
    if (minLength > maxLength) {
        return { valid: false, status: 'invalid', error: 'Minimum length cannot exceed maximum length.' };
    }
    if (maxLength > 256) {
        return { valid: false, status: 'invalid', error: 'Maximum length is capped at 256 for browser responsiveness.' };
    }

    const classSizes = { ...DEFAULT_CLASS_SIZES, ...(policy.classSizes || {}) };
    const enabledClasses = Array.isArray(policy.enabledClasses) ? policy.enabledClasses : [];
    const requiredClasses = Array.isArray(policy.requiredClasses) ? policy.requiredClasses : [];

    for (const cls of enabledClasses) {
        if (!Number.isInteger(classSizes[cls]) || classSizes[cls] <= 0) {
            return { valid: false, status: 'invalid', error: `Invalid or non-positive charset size for "${cls}".` };
        }
    }

    if (enabledClasses.length === 0) {
        return { valid: false, status: 'invalid', error: 'At least one character class must be enabled.' };
    }

    const enabledSet = new Set(enabledClasses);
    for (const req of requiredClasses) {
        if (!enabledSet.has(req)) {
            return {
                valid: false,
                status: 'invalid',
                error: `Required class "${req}" is not in the enabled character pool.`,
            };
        }
    }

    const uniqueRequired = [...new Set(requiredClasses)];
    const poolSize = enabledClasses.reduce((sum, cls) => sum + classSizes[cls], 0);

    if (maxLength < uniqueRequired.length) {
        return {
            valid: false,
            status: 'impossible',
            error: `Impossible policy: maximum length (${maxLength}) is less than the number of required classes (${uniqueRequired.length}).`,
            poolSize,
            requiredCount: uniqueRequired.length,
        };
    }

    return {
        valid: true,
        status: minLength < uniqueRequired.length ? 'partially-impossible' : 'valid',
        minLength,
        maxLength,
        enabledClasses: [...enabledSet],
        requiredClasses: uniqueRequired,
        classSizes,
        poolSize,
    };
}

/**
 * Exact inclusion-exclusion count for a single length L.
 * |S_L| = sum_{I subset of R} (-1)^|I| * (N - sum_{c in I} |C_c|)^L
 * @param {number} length
 * @param {number} poolSize
 * @param {number[]} requiredSizes
 * @returns {{ validCount: bigint, unconstrainedCount: bigint, terms: Array<{ excludedCount: number, sign: number, remainingPool: number, contribution: bigint }> }}
 */
export function countForExactLength(length, poolSize, requiredSizes) {
    const unconstrainedCount = powBigInt(BigInt(poolSize), length);
    if (length < requiredSizes.length) {
        return { validCount: 0n, unconstrainedCount, terms: [] };
    }

    const r = requiredSizes.length;
    const totalSubsets = 1 << r;
    let validCount = 0n;
    const terms = [];

    for (let mask = 0; mask < totalSubsets; mask++) {
        let excludedSize = 0;
        let excludedCount = 0;
        for (let bit = 0; bit < r; bit++) {
            if (mask & (1 << bit)) {
                excludedSize += requiredSizes[bit];
                excludedCount++;
            }
        }
        const remainingPool = poolSize - excludedSize;
        const sign = excludedCount % 2 === 0 ? 1 : -1;
        const termMag = remainingPool > 0 ? powBigInt(BigInt(remainingPool), length) : 0n;
        const contribution = sign === 1 ? termMag : -termMag;
        validCount += contribution;
        terms.push({ excludedCount, sign, remainingPool, contribution });
    }

    return { validCount, unconstrainedCount, terms };
}

/**
 * Calculate the exact policy space across [minLength, maxLength].
 * @param {object} policy
 */
export function calculatePolicySpace(policy = {}) {
    const check = validatePolicy(policy);
    if (!check.valid) {
        return {
            valid: false,
            status: check.status,
            error: check.error,
            totalValidSpace: 0n,
            totalUnconstrainedSpace: 0n,
            entropyBits: 0,
        };
    }

    const { minLength, maxLength, enabledClasses, requiredClasses, classSizes, poolSize } = check;
    const requiredSizes = requiredClasses.map((cls) => classSizes[cls]);

    let totalValidSpace = 0n;
    let totalUnconstrainedSpace = 0n;
    const perLength = [];

    for (let L = minLength; L <= maxLength; L++) {
        const res = countForExactLength(L, poolSize, requiredSizes);
        totalValidSpace += res.validCount;
        totalUnconstrainedSpace += res.unconstrainedCount;
        perLength.push({
            length: L,
            impossible: L < requiredClasses.length,
            validCount: res.validCount,
            unconstrainedCount: res.unconstrainedCount,
            entropyBits: res.validCount > 0n ? Number(bigIntLog2(res.validCount).toFixed(4)) : 0,
        });
    }

    const entropyBits = totalValidSpace > 0n ? Number(bigIntLog2(totalValidSpace).toFixed(4)) : 0;
    const unconstrainedEntropyBits =
        totalUnconstrainedSpace > 0n ? Number(bigIntLog2(totalUnconstrainedSpace).toFixed(4)) : 0;

    // Ratio in basis points (10000 = 100%) using BigInt
    const validRatioPercent =
        totalUnconstrainedSpace > 0n
            ? Number((totalValidSpace * 10000n) / totalUnconstrainedSpace) / 100
            : 0;

    return {
        valid: true,
        status: check.status,
        poolSize,
        enabledClasses,
        requiredClasses,
        classSizes,
        minLength,
        maxLength,
        totalValidSpace,
        totalValidSpaceStr: totalValidSpace.toString(),
        totalValidSpaceSci: formatBigIntScientific(totalValidSpace),
        totalUnconstrainedSpace,
        totalUnconstrainedSpaceStr: totalUnconstrainedSpace.toString(),
        totalUnconstrainedSpaceSci: formatBigIntScientific(totalUnconstrainedSpace),
        validRatioPercent,
        entropyBits,
        unconstrainedEntropyBits,
        perLength,
        mathematicalNote:
            `Computed exact cardinality over L ∈ [${minLength}, ${maxLength}] using Inclusion-Exclusion over ` +
            `${requiredClasses.length} required class(es) out of pool N = ${poolSize}.`,
        securityDistinction:
            'Theoretical policy-space entropy log2(|S|) assumes uniform sampling over every valid string in S. ' +
            'Real-world generator security depends on CSPRNG quality, while human-chosen passwords are much weaker.',
    };
}
