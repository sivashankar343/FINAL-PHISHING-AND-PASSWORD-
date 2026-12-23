import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { createServer, resolveSafeStaticPath } from '../server-node.mjs';
import { escapeHtml } from '../src/core/security.mjs';

function dispatchRequest(server, { method = 'GET', url = '/', headers = {}, body = null } = {}) {
    return new Promise((resolve) => {
        const req = new PassThrough();
        req.method = method;
        req.url = url;
        req.headers = { ...headers };
        req.socket = { remoteAddress: '127.0.0.1' };

        const chunks = [];
        let statusCode = 200;
        const resHeaders = {};

        const res = {
            writeHead(code, hdrs = {}) {
                statusCode = code;
                for (const [k, v] of Object.entries(hdrs)) {
                    resHeaders[k.toLowerCase()] = v;
                }
            },
            setHeader(k, v) {
                resHeaders[k.toLowerCase()] = v;
            },
            write(chunk) {
                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            },
            end(chunk) {
                if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try {
                    json = JSON.parse(text);
                } catch {
                    // non-JSON response
                }
                resolve({ status: statusCode, headers: resHeaders, text, json });
            },
        };

        server.emit('request', req, res);
        if (body !== null) {
            const buf = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
            req.headers['content-length'] = String(buf.length);
            req.end(buf);
        } else {
            req.end();
        }
    });
}

test('escapeHtml neutralizes XSS payloads', () => {
    const out = escapeHtml('<script>alert("xss")</script>');
    assert.equal(out.includes('<'), false);
    assert.equal(out.includes('>'), false);
});

test('resolveSafeStaticPath blocks directory traversal and sensitive files', () => {
    const root = process.cwd();
    assert.equal(resolveSafeStaticPath(root, '/../.env'), null);
    assert.equal(resolveSafeStaticPath(root, '/.env'), null);
    assert.equal(resolveSafeStaticPath(root, '/users.db'), null);
    assert.equal(resolveSafeStaticPath(root, '/server-node.mjs'), null);
    assert.notEqual(resolveSafeStaticPath(root, '/index.html'), null);
});

test('server integration: auth flow, headers, and traversal protection', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-test-'));
    const dbPath = path.join(tmpDir, 'test.db');
    const server = createServer({ dbPath });

    try {
        // 1. Unauthenticated /api/me returns 401 + security headers
        const meUnauth = await dispatchRequest(server, { method: 'GET', url: '/api/me' });
        assert.equal(meUnauth.status, 401);
        assert.equal(meUnauth.headers['x-content-type-options'], 'nosniff');
        assert.equal(meUnauth.headers['x-frame-options'], 'DENY');

        // 2. Sensitive file blocked
        const envRes = await dispatchRequest(server, { method: 'GET', url: '/.env' });
        assert.equal(envRes.status, 404);

        // 3. Register user
        const regRes = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/register',
            headers: { 'content-type': 'application/json' },
            body: {
                username: 'Alice',
                email: 'alice@example.com',
                secret_nickname: 'cyberowl',
                password: 'StrongPassword123!',
            },
        });
        assert.equal(regRes.status, 201);

        // 4. Two-step login
        const step1 = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/login/step1',
            headers: { 'content-type': 'application/json' },
            body: { email: 'alice@example.com', secret_nickname: 'cyberowl' },
        });
        assert.equal(step1.status, 200);
        assert.ok(step1.json.step_token);

        const step2 = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/login/step2',
            headers: { 'content-type': 'application/json' },
            body: { step_token: step1.json.step_token, password: 'StrongPassword123!' },
        });
        assert.equal(step2.status, 200);
        const cookie = step2.headers['set-cookie'].split(';')[0];

        // 5. Authenticated /api/me succeeds
        const meAuth = await dispatchRequest(server, {
            method: 'GET',
            url: '/api/me',
            headers: { cookie },
        });
        assert.equal(meAuth.status, 200);
        assert.equal(meAuth.json.user.email, 'alice@example.com');

        // 6. Update profile name requires auth and persists change
        const profUnauth = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/profile',
            headers: { 'content-type': 'application/json' },
            body: { username: 'Hacker' },
        });
        assert.equal(profUnauth.status, 401);

        const profAuth = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/profile',
            headers: { 'content-type': 'application/json', cookie },
            body: { username: 'AliceUpdated' },
        });
        assert.equal(profAuth.status, 200);
        assert.equal(profAuth.json.user.username, 'AliceUpdated');

        // 7. Change password rejects wrong current password and updates on valid current password
        const badPwdRes = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/change-password',
            headers: { 'content-type': 'application/json', cookie },
            body: { currentPassword: 'WrongPassword!', newPassword: 'NewStrongPassword456!' },
        });
        assert.equal(badPwdRes.status, 401);

        const okPwdRes = await dispatchRequest(server, {
            method: 'POST',
            url: '/api/change-password',
            headers: { 'content-type': 'application/json', cookie },
            body: { currentPassword: 'StrongPassword123!', newPassword: 'NewStrongPassword456!' },
        });
        assert.equal(okPwdRes.status, 200);
    } finally {
        server.emit('close');
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
