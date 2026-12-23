import test from 'node:test';
import assert from 'node:assert/strict';
import { compareHosts, extractDomainParts, decodePunycodeLabel } from '../src/core/hostComparator.mjs';

test('extractDomainParts handles multi-part ccSLDs correctly', () => {
    const parts = extractDomainParts('portal.bank.co.uk');
    assert.equal(parts.valid, true);
    assert.equal(parts.tld, 'co.uk');
    assert.equal(parts.registrableDomain, 'bank.co.uk');
    assert.deepEqual(parts.subdomains, ['portal']);
});

test('compareHosts identifies exact match', () => {
    const res = compareHosts('https://PayPal.com/signin', 'paypal.com');
    assert.equal(res.valid, true);
    assert.equal(res.sameExactHost, true);
    assert.equal(res.boundaryStatus, 'exact_host_match');
});

test('compareHosts identifies valid subdomain boundary', () => {
    const res = compareHosts('login.paypal.com', 'paypal.com');
    assert.equal(res.valid, true);
    assert.equal(res.isSubdomainOfReference, true);
    assert.equal(res.sameRegistrableDomain, true);
    assert.equal(res.boundaryStatus, 'subdomain_within_boundary');
});

test('compareHosts catches suffix spoofing outside registrable boundary', () => {
    const res = compareHosts('paypal.com.verify-account.example', 'paypal.com');
    assert.equal(res.valid, true);
    assert.equal(res.sameRegistrableDomain, false);
    assert.equal(res.isSubdomainOfReference, false);
    assert.equal(res.boundaryStatus, 'cross_boundary_mismatch');
});

test('decodePunycodeLabel decodes RFC 3492 labels', () => {
    assert.equal(decodePunycodeLabel('bcher-kva'), 'bücher');
    assert.equal(decodePunycodeLabel('invalid-%%%'), null);
});
