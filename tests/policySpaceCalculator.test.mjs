import test from 'node:test';
import assert from 'node:assert/strict';
import { calculatePolicySpace, countForExactLength } from '../src/core/policySpaceCalculator.mjs';

test('exact inclusion-exclusion matches brute-force enumeration for small sets', () => {
    // Pool: A(2) + B(3) = 5, length L = 3, require both A and B.
    // Total strings = 5^3 = 125.
    // Only A = 2^3 = 8, Only B = 3^3 = 27. Valid = 125 - 8 - 27 = 90.
    const res = countForExactLength(3, 5, [2, 3]);
    assert.equal(res.validCount, 90n);
    assert.equal(res.unconstrainedCount, 125n);
});

test('detects invalid policies', () => {
    const r1 = calculatePolicySpace({ minLength: 10, maxLength: 6, enabledClasses: ['lowercase'], requiredClasses: [] });
    assert.equal(r1.valid, false);
    assert.equal(r1.status, 'invalid');

    const r2 = calculatePolicySpace({ minLength: 8, maxLength: 10, enabledClasses: ['lowercase'], requiredClasses: ['numbers'] });
    assert.equal(r2.valid, false);
    assert.equal(r2.status, 'invalid');
});

test('detects impossible policies where maxLength < requiredClasses.length', () => {
    const res = calculatePolicySpace({
        minLength: 2,
        maxLength: 3,
        enabledClasses: ['uppercase', 'lowercase', 'numbers', 'symbols'],
        requiredClasses: ['uppercase', 'lowercase', 'numbers', 'symbols'],
    });
    assert.equal(res.valid, false);
    assert.equal(res.status, 'impossible');
    assert.equal(res.totalValidSpace, 0n);
});

test('handles partially-impossible length range accurately', () => {
    const res = calculatePolicySpace({
        minLength: 2,
        maxLength: 4,
        enabledClasses: ['uppercase', 'lowercase', 'numbers'],
        requiredClasses: ['uppercase', 'lowercase', 'numbers'],
    });
    assert.equal(res.valid, true);
    assert.equal(res.status, 'partially-impossible');
    assert.equal(res.perLength[0].validCount, 0n); // L=2
    assert.equal(res.perLength[1].validCount, 26n * 26n * 10n * 6n); // L=3: 3! * 26 * 26 * 10 = 40,560
});

test('maintains exact BigInt precision for large lengths (L=64)', () => {
    const res = calculatePolicySpace({
        minLength: 64,
        maxLength: 64,
        enabledClasses: ['uppercase', 'lowercase', 'numbers', 'symbols'],
        requiredClasses: ['uppercase', 'lowercase', 'numbers', 'symbols'],
    });
    assert.equal(res.valid, true);
    assert.ok(res.totalValidSpace > 10n ** 120n);
    assert.ok(res.entropyBits > 400);
});
