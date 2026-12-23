# PhishGuard Security Workbench

**Project Title:** Exact Policy Spaces and Host-Comparison Boundaries in a Local Security Prototype

---

## 1. Overview & Research Alignment

PhishGuard Security Workbench is a local-first cybersecurity application integrating four core modules into a unified dashboard:

1. **URL Structural Security Inspector** (`src/core/urlInspector.mjs`) — Evaluates protocol schemes, authority/userinfo (`@`), IPv4/IPv6/obfuscated-IP literals, RFC 3492 Punycode (`xn--`), exact URL shortener domains, subdomain depth, look-alike registrable domains, ports, and paths. Explicitly separates structural observations from live security verification and never declares a site "Safe".
2. **Host-Comparison Boundary Analyzer** (`src/core/hostComparator.mjs`) — Extracts registrable domains and compares candidate hosts against reference hosts using strict right-hand DNS label boundaries (detecting suffix spoofing such as `paypal.com.evil.example`).
3. **CSPRNG Password Generator** (`src/core/passwordGenerator.mjs`) — Generates passwords using `crypto.getRandomValues` with 32-bit rejection sampling (zero `Math.random()`, zero modulo bias), CSPRNG Fisher-Yates shuffling, documented entropy estimation, and zero storage or transmission.
4. **Exact Policy-Space Calculator** (`src/core/policySpaceCalculator.mjs`) — Computes exact valid password-space cardinality $|S|$ over arbitrary length ranges using `BigInt` inclusion-exclusion mathematics, detects invalid/impossible policies, and documents the distinction between theoretical policy space and real generator entropy.

---

## 2. Project Architecture

```text
├── index.html                      # Unified 4-module cybersecurity dashboard
├── app.js                          # Dashboard controller (module UI wiring, zero unsafe innerHTML)
├── styles.css                      # Cybersecurity design system (responsive, accessible dark theme)
├── server-node.mjs                 # Zero-dependency Node.js HTTP/SQLite server (recommended)
├── server.js / database.js         # Hardened Express + better-sqlite3 server (optional)
├── server.py / email_config.py     # Hardened Python HTTP/SQLite server (optional)
├── login.html / register.html      # 2-step authentication pages
├── AI password/                    # Standalone password generator route (/ai-password/)
├── src/core/
│   ├── security.mjs                # HTML escaping, input sanitization, safe redirect checks
│   ├── hostComparator.mjs          # Punycode decoder, IP detection, registrable domain & boundary check
│   ├── urlInspector.mjs            # Structural URL inspection engine
│   ├── passwordGenerator.mjs       # CSPRNG + rejection sampling generator & strength estimator
│   └── policySpaceCalculator.mjs   # Exact BigInt inclusion-exclusion policy-space calculator
├── tests/                          # Automated Node.js test suite (node --test)
├── data/                           # Reserved directory for the 5 separate research datasets
└── _backup_original/               # Backup snapshot of original project files
```

---

## 3. Installation & Execution

### Option A: Zero-Dependency Node.js Server (Recommended, Node.js 22+)
```powershell
npm start
# or:
node server-node.mjs
```
Then open `http://127.0.0.1:3000`.

### Option B: Python 3 Server (if Python 3 is installed)
```powershell
python server.py
```

### Option C: Express Server (requires `npm install`)
```powershell
npm install
npm run start:express
```

---

## 4. Automated Testing

Run the full automated test suite (unit, boundary, regression, security, and server integration):

```powershell
npm test
# or:
node --test tests/*.test.mjs
```

All 26 tests in `tests/*.test.mjs` run offline with zero external test dependencies.

---

## 5. Security Hardening Summary

- **Path Traversal Prevention:** Both `server-node.mjs` and `server.py` canonicalize static paths (`realpath` / `path.resolve`), reject `..` segments, and block access to `.env`, `users.db`, server source files, `_backup_original`, and `tests`.
- **No Insecure Randomness:** Replaced all `Math.random()` calls in password generation and shuffling with `crypto.getRandomValues` + rejection sampling.
- **Zero Plaintext Password Storage/Upload:** Removed automatic upload of generated passwords to `/api/save-password` and removed plaintext `localStorage` password history persistence.
- **XSS Mitigation:** Replaced `innerHTML` rendering of untrusted strings with `textContent` / DOM element construction and added `escapeHtml()` in `src/core/security.mjs`.
- **Authentication & Headers:** Added `SameSite=Lax`, `HttpOnly`, PBKDF2-HMAC-SHA256 hashing for passwords and `secret_nickname`, rate limiting, and `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`.

---

## 6. Known Limitations & Future Improvements

- **Offline Structural Inspection Only:** URL and host checks do not perform live DNS resolution, WHOIS lookups, TLS certificate chain validation, or malware reputation queries.
- **Public Suffix List:** `hostComparator.mjs` uses a compact built-in multi-part ccSLD set rather than the full Mozilla Public Suffix List.
- **Research Datasets:** The five historical/constructed research datasets (`735` policy-space, `1,728` host records, `192` URL cases, `6,000` password aggregates, `12` browser observations) were not present in the original workspace snapshot; see `data/README.md`.
