import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
    generatePassword,
    secureRandomInt,
    estimatePasswordStrength,
    CHARSETS,
} from '../src/core/passwordGenerator.mjs';

test('security audit: no Math.random() in core modules or password generator', () => {
    const filesToCheck = [
        'src/core/passwordGenerator.mjs',
        'src/core/policySpaceCalculator.mjs',
        'src/core/urlInspector.mjs',
        'src/core/hostComparator.mjs',
        'AI password/script.js',
    ];
    for (const rel of filesToCheck) {
        const content = fs.readFileSync(path.resolve(rel), 'utf8');
        assert.equal(content.includes('Math.random'), false, `Found Math.random in ${rel}`);
    }
});

test('generates password of exact requested length with all enabled classes', () => {
    const res = generatePassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
    });
    assert.equal(res.success, true);
    assert.equal(res.password.length, 20);
    assert.match(res.password, /[A-Z]/);
    assert.match(res.password, /[a-z]/);
    assert.match(res.password, /[0-9]/);
    assert.ok([...res.password].some((c) => CHARSETS.symbols.includes(c)));
});

test('rejects invalid lengths and empty class selection', () => {
    assert.equal(generatePassword({ length: 15, uppercase: true }).success, false);
    assert.equal(generatePassword({ length: 65, uppercase: true }).success, false);
    assert.equal(generatePassword({ length: 16 }).success, false);
    assert.equal(
        generatePassword({ length: 16, uppercase: true, lowercase: true, numbers: true, symbols: true }).success,
        true
    );
    assert.equal(CHARSETS.symbols.length, 22);
});

test('secureRandomInt stays within bounds [0, maxExclusive)', () => {
    for (let i = 0; i < 500; i++) {
        const v = secureRandomInt(17);
        assert.ok(Number.isInteger(v) && v >= 0 && v < 17);
    }
});

test('estimatePasswordStrength documents assumptions and computes positive entropy', () => {
    const st = estimatePasswordStrength('Ab1!Ab1!Ab1!Ab1!', 94);
    assert.ok(st.entropyBits > 90);
    assert.ok(st.assumptions.includes('uniform'));
});
