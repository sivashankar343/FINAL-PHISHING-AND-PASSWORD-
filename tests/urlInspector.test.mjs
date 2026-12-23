import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectUrl, parseAndValidateUrl } from '../src/core/urlInspector.mjs';

test('rejects empty, whitespace, backslash, missing scheme, and malformed URLs', () => {
    for (const bad of ['', '   ', 'https://exa mple.com', 'https://example.com\\path', 'example.com', 'http://']) {
        const res = inspectUrl(bad);
        assert.equal(res.valid, false);
    }
});

test('authority @ is flagged while @ in query/path is not authority userinfo', () => {
    const authRes = inspectUrl('https://user:pass@example.com/path?q=1');
    assert.equal(authRes.valid, true);
    assert.equal(authRes.indicators.some((i) => i.category === 'authority'), true);
    // Data minimization: path, query, userinfo omitted from returned record
    assert.equal(authRes.normalizedUrl.includes('user'), false);
    assert.equal(authRes.normalizedUrl.includes('pass'), false);
    assert.equal(authRes.normalizedUrl.includes('path'), false);

    const queryRes = inspectUrl('https://example.com/profile?email=a@b.com');
    assert.equal(queryRes.valid, true);
    assert.equal(queryRes.indicators.some((i) => i.category === 'authority'), false);
});

test('regression: microsoft.com must NOT falsely trigger t.co URL shortener', () => {
    const res = inspectUrl('https://www.microsoft.com/en-us');
    assert.equal(res.valid, true);
    assert.equal(res.indicators.some((i) => i.category === 'shortener'), false);
});

test('detects exact URL shortener domains', () => {
    const res = inspectUrl('https://t.co/abc123');
    assert.equal(res.valid, true);
    assert.equal(res.indicators.some((i) => i.category === 'shortener'), true);
});

test('flags dangerous schemes without silently prepending http://', () => {
    const parsed = parseAndValidateUrl('javascript:alert(1)');
    assert.equal(parsed.valid, true);
    assert.equal(parsed.url.protocol, 'javascript:');

    const res = inspectUrl('javascript:alert(1)');
    assert.equal(res.valid, true);
    assert.equal(res.indicators.some((i) => i.category === 'protocol' && i.type === 'danger'), true);
});

test('decodes Punycode xn-- domains and flags IDN', () => {
    const res = inspectUrl('https://xn--pypal-4ve.com/login');
    assert.equal(res.valid, true);
    assert.equal(res.components.hasPunycode, true);
    assert.equal(res.indicators.some((i) => i.category === 'idn'), true);
});

test('detects IPv4, IPv6, and obfuscated hex/integer IPs', () => {
    for (const host of ['http://192.168.1.1/login', 'http://[2001:db8::1]/', 'http://0x7f000001/']) {
        const res = inspectUrl(host);
        assert.equal(res.valid, true);
        assert.equal(res.components.isIp, true);
        assert.equal(res.indicators.some((i) => i.category === 'host'), true);
    }
});

test('detects @ userinfo obfuscation, non-standard port, and executable path', () => {
    const res = inspectUrl('http://paypal.com@evil.tk:8443/update.exe');
    assert.equal(res.valid, true);
    assert.equal(res.indicators.some((i) => i.category === 'authority'), true);
    assert.equal(res.indicators.some((i) => i.category === 'port'), true);
    assert.equal(res.indicators.some((i) => i.category === 'path'), true);
    assert.equal(res.indicators.some((i) => i.category === 'tld'), true);
});

test('never declares any URL verified safe', () => {
    const res = inspectUrl('https://example.com');
    assert.equal(res.valid, true);
    assert.equal(res.verificationStatus.verifiedSafe, false);
    assert.notEqual(res.assessmentLabel.toLowerCase(), 'safe');
});
