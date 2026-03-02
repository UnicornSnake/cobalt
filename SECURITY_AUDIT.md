# Security Audit Report - Cobalt

**Date:** 2026-03-02
**Scope:** Full codebase review (API, Web, Packages)
**Methodology:** Static code analysis, architecture review, OWASP Top 10 assessment

---

## Executive Summary

Cobalt demonstrates generally good security practices including Zod schema
validation, rate limiting, JWT authentication with IP binding, AES-256
encryption for stream data, and Content Security Policy on the web frontend.
However, several vulnerabilities were identified that should be addressed.

---

## Findings

### 1. Timing Attack on HMAC/Signature Verification

**Severity:** HIGH
**Files:**
- `api/src/security/jwt.js:53`
- `api/src/stream/manage.js:292`

**Description:**
JWT signature verification and stream HMAC verification use JavaScript's `!==`
operator for comparing cryptographic values. This is vulnerable to timing
side-channel attacks where an attacker can measure response time differences
to progressively determine the correct signature byte-by-byte.

**Vulnerable Code:**

```js
// jwt.js:53
if (verifySignature !== signature) {
    return false;
}

// manage.js:292
if (ghmac !== String(hmac)) return { status: 401 };
```

**Recommendation:**
Use `crypto.timingSafeEqual()` for all cryptographic comparisons:

```js
import { timingSafeEqual } from "crypto";

const safeCompare = (a, b) => {
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    if (bufA.length !== bufB.length) return false;
    return timingSafeEqual(bufA, bufB);
};
```

---

### 2. Prototype Pollution in `merge()` Utility

**Severity:** HIGH
**File:** `api/src/misc/utils.js:43-55`

**Description:**
The `merge` function recursively merges objects without checking for dangerous
keys like `__proto__`, `constructor`, or `prototype`. If attacker-controlled
data flows into this function, it could modify `Object.prototype`, affecting
the behavior of the entire application.

**Vulnerable Code:**

```js
export function merge(a, b) {
    for (const k of Object.keys(b)) {
        if (Array.isArray(b[k])) {
            a[k] = [...(a[k] ?? []), ...b[k]];
        } else if (typeof b[k] === 'object') {
            a[k] = merge(a[k], b[k]);
        } else {
            a[k] = b[k];
        }
    }
    return a;
}
```

**Recommendation:**
Add a check for dangerous keys:

```js
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function merge(a, b) {
    for (const k of Object.keys(b)) {
        if (DANGEROUS_KEYS.has(k)) continue;
        // ... rest of logic
    }
    return a;
}
```

---

### 3. Upstream Response Header Passthrough

**Severity:** MEDIUM
**File:** `api/src/stream/internal.js:125-129`

**Description:**
In `handleGenericStream`, all response headers from upstream services are
forwarded to the client without filtering. A compromised or malicious upstream
service could inject arbitrary headers, potentially enabling cache poisoning,
session fixation, or other attacks.

**Vulnerable Code:**

```js
for (const [ name, value ] of Object.entries(fileResponse.headers)) {
    if (!isHls || name.toLowerCase() !== 'content-length') {
        res.setHeader(name, value);
    }
}
```

**Recommendation:**
Use an allowlist of safe headers to forward:

```js
const SAFE_HEADERS = new Set([
    'content-type', 'content-length', 'accept-ranges',
    'content-range', 'last-modified', 'etag'
]);

for (const [name, value] of Object.entries(fileResponse.headers)) {
    if (SAFE_HEADERS.has(name.toLowerCase())) {
        res.setHeader(name, value);
    }
}
```

---

### 4. Race Condition in Stream Cache

**Severity:** MEDIUM
**File:** `api/src/stream/manage.js:50-57`

**Description:**
The code has a known issue (marked with FIXME) where `streamCache.set()` is
not awaited. The stream URL is returned to the client before the stream data
is guaranteed to be stored. If the client immediately requests the tunnel URL,
the stream data may not yet be available, resulting in a 404 or allowing a
race condition.

**Vulnerable Code:**

```js
// FIXME: this is now a Promise, but it is not awaited
//        here. it may happen that the stream is not
//        stored in the Store before it is requested.
streamCache.set(
    streamID,
    encryptStream(streamData, iv, secret),
    env.streamLifespan
);
```

**Recommendation:**
Await the cache operation before returning the stream URL:

```js
await streamCache.set(
    streamID,
    encryptStream(streamData, iv, secret),
    env.streamLifespan
);
```

Note: This requires making `createStream` async and updating all callers.

---

### 5. Internal Tunnel IP Validation Bypass

**Severity:** MEDIUM
**File:** `api/src/core/itunnel.js:8`

**Description:**
The internal tunnel validates requests by checking if the IP ends with
`'127.0.0.1'`. This suffix-based check could potentially be bypassed
with crafted IPv6 addresses (e.g., `::ffff:127.0.0.1` or other mapped
addresses depending on Express's IP reporting). A stricter check should
be used.

**Vulnerable Code:**

```js
if (!req.ip.endsWith('127.0.0.1')) {
    res.sendStatus(403);
    return;
}
```

**Recommendation:**
Use a stricter IP comparison:

```js
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
if (!LOOPBACK.has(req.ip)) {
    res.sendStatus(403);
    return;
}
```

---

### 6. Dynamic `import()` with Service Name

**Severity:** MEDIUM
**File:** `api/src/stream/manage.js:228`

**Description:**
The `transplantTunnel` function uses a dynamic `import()` with a service name
derived from decrypted stream data. While the stream data is encrypted and
HMAC-verified, if an attacker could manipulate the service name (e.g., through
a crypto weakness or if stream encryption is compromised), they could
potentially load arbitrary modules via path traversal in the service name.

**Vulnerable Code:**

```js
const handler = await import(`../processing/services/${this.service}.js`);
```

**Recommendation:**
Validate that the service name is in the known services list before importing:

```js
import { services } from "../processing/service-config.js";

if (!services[this.service]) {
    return;
}
const handler = await import(`../processing/services/${this.service}.js`);
```

---

### 7. Default Wildcard CORS Configuration

**Severity:** MEDIUM
**File:** `api/src/core/env.js:70`

**Description:**
By default, `CORS_WILDCARD` is enabled (`env.CORS_WILDCARD !== '0'`),
meaning any origin can make requests to the API. While the API is designed
as a public service, this means any third-party website can make authenticated
requests on behalf of users if sessions are enabled.

**Vulnerable Code:**

```js
corsWildcard: env.CORS_WILDCARD !== '0',
```

**Recommendation:**
When sessions are enabled, consider requiring explicit CORS origin
configuration rather than defaulting to wildcard. Document the security
implications of running with wildcard CORS when authentication is enabled.

---

### 8. Missing Security Headers on API

**Severity:** LOW
**File:** `api/src/core/api.js`

**Description:**
The API disables `x-powered-by` but does not set other recommended security
headers:
- `Strict-Transport-Security` (HSTS)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Cache-Control: no-store` (for API responses containing tokens)

**Recommendation:**
Add security headers middleware:

```js
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-store');
    next();
});
```

---

### 9. Custom JWT Implementation

**Severity:** LOW
**File:** `api/src/security/jwt.js`

**Description:**
The project uses a custom JWT implementation rather than a well-audited
library like `jsonwebtoken` or `jose`. Custom crypto implementations are
more prone to subtle vulnerabilities. The current implementation:

- Does not validate the `alg` field in the header (algorithm confusion)
- Uses string comparison instead of timing-safe comparison (see Finding #1)
- Does not check for `none` algorithm attacks

While the implementation is simple and the attack surface is limited by the
IP-binding and short lifetime, using a proven library would reduce risk.

**Recommendation:**
Consider using a well-tested JWT library, or at minimum add `alg` validation
in the verify function.

---

### 10. Unvalidated FFmpeg Metadata Values

**Severity:** LOW
**File:** `api/src/stream/ffmpeg.js:23-38`

**Description:**
The `convertMetadataToFFmpeg` function passes metadata values from external
service responses as FFmpeg arguments. While it validates tag names against
an allowlist and strips control characters (U+0000-U+0009), the values
themselves are not length-limited and could contain special characters
that affect FFmpeg parsing.

**Vulnerable Code:**

```js
args.push('-metadata', `${name}=${value.replace(/[\u0000-\u0009]/g, '')}`);
```

**Recommendation:**
Add length limits and broader character filtering:

```js
const sanitizedValue = value
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, '')
    .slice(0, 500);
args.push('-metadata', `${name}=${sanitizedValue}`);
```

---

### 11. Cookie Prototype Pollution via `Cookie.set()`

**Severity:** LOW
**File:** `api/src/processing/cookie/cookie.js:12-18`

**Description:**
The `Cookie.set()` method directly assigns keys to `this._values` without
checking for prototype pollution keys. If cookie data from a service response
contains `__proto__` or `constructor`, it could pollute the prototype chain.

**Vulnerable Code:**

```js
set(key, value) {
    const old = this._values[key];
    if (old === value) return false;
    this._values[key] = value;
    return true;
}
```

**Recommendation:**
Filter dangerous keys:

```js
set(key, value) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return false;
    }
    // ... rest
}
```

---

### 12. Env File Parsing Vulnerability

**Severity:** LOW
**File:** `api/src/core/env.js:189-220`

**Description:**
The `reloadEnvs` function parses environment files from either local
filesystem or remote URLs. When loading from remote URLs (line 266), the
content is fetched and parsed as environment variables. If the remote
endpoint is compromised, arbitrary environment variables could be injected,
potentially overriding security-critical settings like `JWT_SECRET`.

However, the `validateEnvs` function does perform some checks, and this
feature is explicitly opt-in via `API_ENV_FILE`.

**Recommendation:**
Add an allowlist of environment variables that can be modified at runtime,
and prevent overriding security-critical values like `JWT_SECRET`,
`TURNSTILE_SECRET`, and `API_KEY_URL` via remote env files.

---

### 13. Hardcoded Third-Party API Credentials

**Severity:** HIGH
**Files:**
- `api/src/processing/services/vk.js:8-9`
- `api/src/processing/services/tumblr.js:3`

**Description:**
Third-party API credentials are hardcoded directly in source code:

```js
// vk.js
const clientId = "51552953";
const clientSecret = "qgr0yWwXCrsxA1jnRtRX";

// tumblr.js
const API_KEY = 'jrsCWX1XDuVxAFO4GkK147syAoN8BJZ5voz8tS80bPcj26Vc5Z';
```

While these may be "public" API keys used for anonymous access, hardcoding
them in source means they are easily discoverable, cannot be rotated without
code changes, and could be rate-limited or revoked by the service providers.

**Recommendation:**
Move these credentials to environment variables with the hardcoded values as
fallback defaults, allowing operators to provide their own credentials.

---

### 14. Vulnerable Dependencies

**Severity:** HIGH

**Description:**
`pnpm audit` reports approximately 50 vulnerabilities across the dependency
tree. Notable runtime dependencies affected include:

| Package | Vulnerability | Impact |
|---------|--------------|--------|
| `undici` | Insufficiently random values; unbounded decompression | DoS, Security bypass |
| `devalue` | Prototype pollution | Code execution |
| `cross-spawn` | ReDoS | DoS |
| `minimatch` | ReDoS | DoS |

**Recommendation:**
Run `pnpm update` to bring dependencies to their latest patched versions.
For transitive dependencies, use `pnpm overrides` in `package.json` to
force updated versions.

---

## Positive Security Observations

The following security practices are well-implemented:

1. **Input Validation**: Zod schema with strict mode, enum constraints,
   and length limits on all API inputs
2. **URL Sanitization**: Multi-layer URL normalization (alias, clean,
   validate) with service whitelist
3. **Rate Limiting**: Per-endpoint rate limits with Redis support for
   distributed environments
4. **Stream Security**: AES-256-CBC encryption + HMAC verification for
   tunnel URLs with time-based expiration
5. **Docker Security**: Runs as non-root user (`USER node`)
6. **CSP Policy**: Comprehensive Content Security Policy on the web
   frontend with hash-based script validation
7. **TLS Cipher Rotation**: Periodic cipher randomization to prevent
   fingerprinting
8. **IP-bound Sessions**: JWT tokens are bound to client IP addresses
9. **Body Size Limits**: Express JSON parser limited to 1024 bytes
10. **No Data Persistence**: Works as a proxy, never caches downloaded
    content

---

## Fixes Applied

The following vulnerabilities have been fixed in this audit:

- **Finding 1** (Timing Attack): Replaced `!==` with `crypto.timingSafeEqual()`
  in both `jwt.js` and `manage.js`
- **Finding 2** (Prototype Pollution in merge): Added `__proto__`/`constructor`/
  `prototype` key filtering
- **Finding 3** (Header Passthrough): Added allowlist of safe headers to forward
- **Finding 5** (IP Validation): Replaced suffix check with strict Set-based
  loopback IP matching
- **Finding 6** (Dynamic Import): Added service name validation against known
  services before dynamic import
- **Finding 8** (Security Headers): Added `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` headers
- **Finding 10** (FFmpeg Metadata): Improved sanitization with broader control
  character removal and 500-char length limit
- **Finding 11** (Cookie Pollution): Added dangerous key filtering in
  `Cookie.set()`

---

## Risk Summary

| # | Finding | Severity | Exploitability | Fixed |
|---|---------|----------|----------------|-------|
| 1 | Timing Attack on HMAC Verification | HIGH | Medium | YES |
| 2 | Prototype Pollution in `merge()` | HIGH | Low-Medium | YES |
| 13 | Hardcoded Third-Party API Credentials | HIGH | High | NO |
| 14 | Vulnerable Dependencies | HIGH | Varies | NO |
| 3 | Upstream Header Passthrough | MEDIUM | Medium | YES |
| 4 | Race Condition in Stream Cache | MEDIUM | Low | NO |
| 5 | Internal Tunnel IP Validation Bypass | MEDIUM | Low | YES |
| 6 | Dynamic Import with Service Name | MEDIUM | Low | YES |
| 7 | Default Wildcard CORS | MEDIUM | Medium | NO |
| 8 | Missing Security Headers | LOW | N/A | YES |
| 9 | Custom JWT Implementation | LOW | Low | NO |
| 10 | Unvalidated FFmpeg Metadata | LOW | Low | YES |
| 11 | Cookie Prototype Pollution | LOW | Low | YES |
| 12 | Env File Override Risk | LOW | Low | NO |
