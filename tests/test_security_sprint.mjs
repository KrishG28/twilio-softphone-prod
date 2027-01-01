import assert from 'node:assert';
import {
  timingSafeEqual,
  evaluatePasscodeStrength,
  createSessionCookie,
  verifySessionCookie,
  isAuthorized,
  getCorsHeaders,
} from '../functions/api/_auth.js';
import { verifyTwilioSignature } from '../functions/api/_twilio_sig.js';
import { onRequestPost as loginPost } from '../functions/api/login.js';
import { onRequestPost as logoutPost } from '../functions/api/logout.js';
import { onRequestGet as configCheckGet } from '../functions/api/config-check.js';
import { onRequestGet as tokenGet } from '../functions/api/token.js';
import { onRequestPost as voicePost } from '../functions/api/voice.js';
import { onRequestGet as callsGet } from '../functions/api/calls.js';
import { onRequestGet as recordingsGet, onRequestDelete as recordingsDelete } from '../functions/api/recordings.js';
import { onRequestGet as recordingAudioGet } from '../functions/api/recording-audio.js';
import { onRequestPost as setupPost } from '../functions/api/setup.js';
import { onRequestPost as settingsPost } from '../functions/api/settings.js';
import worker from '../src/worker.js';

const mockEnv = {
  TWILIO_ACCOUNT_SID: 'ACmockaccount12345678901234567890',
  TWILIO_API_KEY: 'SKmockkey1234567890123456789012',
  TWILIO_API_SECRET: 'mocksecret1234567890123456789012',
  TWILIO_TWIML_APP_SID: 'APmockapp1234567890123456789012',
  TWILIO_AUTH_TOKEN: 'authtoken1234567890123456789012',
  APP_PASSCODE: 'correct-horse-battery-staple-99!',
};

function createRequest(url, options = {}) {
  return new Request(url, options);
}

async function runSecurityTests() {
  console.log('🔒 Starting Security Hardening & Session Auth Test Suite...\n');

  // 1. Constant-Time Comparison
  console.log('--- 1. Testing timingSafeEqual() ---');
  {
    assert.strictEqual(timingSafeEqual('hello', 'hello'), true);
    assert.strictEqual(timingSafeEqual('hello', 'world'), false);
    assert.strictEqual(timingSafeEqual('hello', 'hell'), false);
    assert.strictEqual(timingSafeEqual('hello', 'helloo'), false);
    assert.strictEqual(timingSafeEqual('', ''), true);
    assert.strictEqual(timingSafeEqual('a', 'b'), false);
    assert.strictEqual(timingSafeEqual(null, 'test'), false);
    assert.strictEqual(timingSafeEqual(undefined, undefined), false);
    console.log('✓ timingSafeEqual works across matching, non-matching, and edge-case inputs');
  }

  // 2. Passcode Strength Evaluator
  console.log('\n--- 2. Testing evaluatePasscodeStrength() ---');
  {
    // Too short
    assert.strictEqual(evaluatePasscodeStrength('short-pass').isStrong, false);
    assert.ok(evaluatePasscodeStrength('short-pass').warning.includes('16'));

    // Too few unique characters
    assert.strictEqual(evaluatePasscodeStrength('aaaaaaaaaaaaaaaa').isStrong, false);

    // Repeated characters
    assert.strictEqual(evaluatePasscodeStrength('abcdefgh11111111').isStrong, false);

    // Common weak words
    assert.strictEqual(evaluatePasscodeStrength('admin-system-access-key').isStrong, false);
    assert.strictEqual(evaluatePasscodeStrength('my-voice-softphone-code').isStrong, false);
    assert.strictEqual(evaluatePasscodeStrength('passcode-entry-key-1234').isStrong, false);
    assert.strictEqual(evaluatePasscodeStrength('standard-password-12345').isStrong, false);

    // Sequential numbers
    assert.strictEqual(evaluatePasscodeStrength('0123456789012345').isStrong, false);

    // Strong passcode
    const strong = evaluatePasscodeStrength('correct-horse-battery-staple-99!');
    assert.strictEqual(strong.isStrong, true);
    assert.strictEqual(strong.warning, undefined);

    console.log('✓ evaluatePasscodeStrength enforces 16+ chars and rejects trivial/common patterns');
  }

  // 3. Session Cookie Signing & Verification
  console.log('\n--- 3. Testing Session Cookie Creation & Verification ---');
  {
    const cookieVal = await createSessionCookie(mockEnv, 3600);
    assert.ok(cookieVal.includes('.'), 'Cookie should be formatted as payload.signature');

    // Valid cookie
    const valid = await verifySessionCookie(cookieVal, mockEnv);
    assert.strictEqual(valid, true, 'Valid cookie must verify successfully');

    // Tampered payload
    const [payload, sig] = cookieVal.split('.');
    const tamperedPayload = payload.slice(0, -2) + 'AA';
    const tamperedRes = await verifySessionCookie(`${tamperedPayload}.${sig}`, mockEnv);
    assert.strictEqual(tamperedRes, false, 'Tampered payload must fail verification');

    // Tampered signature
    const tamperedSig = sig.slice(0, -2) + 'BB';
    const tamperedSigRes = await verifySessionCookie(`${payload}.${tamperedSig}`, mockEnv);
    assert.strictEqual(tamperedSigRes, false, 'Tampered signature must fail verification');

    // Malformed cookie string
    assert.strictEqual(await verifySessionCookie('invalid-token', mockEnv), false);
    assert.strictEqual(await verifySessionCookie('', mockEnv), false);

    console.log('✓ HMAC-SHA256 session cookie signs and validates in constant time');
  }

  // 4. Request Authorization (isAuthorized)
  console.log('\n--- 4. Testing isAuthorized() Guard ---');
  {
    // 4.1 No auth provided -> false
    const unauthReq = createRequest('https://softphone.test/api/token');
    assert.strictEqual(await isAuthorized(unauthReq, mockEnv), false);

    // 4.2 Query string ?passcode= -> MUST BE REJECTED!
    const queryPassReq = createRequest('https://softphone.test/api/token?passcode=correct-horse-battery-staple-99!');
    assert.strictEqual(await isAuthorized(queryPassReq, mockEnv), false, 'Query string ?passcode= must NOT authorize request');

    // 4.3 Authorization: Bearer <valid> -> true
    const bearerReq = createRequest('https://softphone.test/api/token', {
      headers: { Authorization: 'Bearer correct-horse-battery-staple-99!' },
    });
    assert.strictEqual(await isAuthorized(bearerReq, mockEnv), true);

    // 4.4 Authorization: Bearer <invalid> -> false
    const badBearerReq = createRequest('https://softphone.test/api/token', {
      headers: { Authorization: 'Bearer wrong-passcode' },
    });
    assert.strictEqual(await isAuthorized(badBearerReq, mockEnv), false);

    // 4.5 HttpOnly Cookie: softphone_session -> true
    const sessionCookie = await createSessionCookie(mockEnv, 3600);
    const cookieReq = createRequest('https://softphone.test/api/token', {
      headers: { Cookie: `other=123; softphone_session=${sessionCookie}; user=agent` },
    });
    assert.strictEqual(await isAuthorized(cookieReq, mockEnv), true);

    // 4.6 Missing APP_PASSCODE -> MUST fail closed (false)
    const noPassEnv = { ...mockEnv, APP_PASSCODE: '' };
    assert.strictEqual(await isAuthorized(unauthReq, noPassEnv), false);

    console.log('✓ isAuthorized() strictly enforces cookie or Bearer auth, drops ?passcode=, and fails closed without APP_PASSCODE');
  }

  // 5. Login and Logout Endpoints
  console.log('\n--- 5. Testing POST /api/login and POST /api/logout ---');
  {
    // 5.1 Invalid login
    const badLoginReq = createRequest('https://softphone.test/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'wrong' }),
    });
    const badLoginRes = await loginPost({ request: badLoginReq, env: mockEnv });
    assert.strictEqual(badLoginRes.status, 401);

    // 5.2 Successful login
    const goodLoginReq = createRequest('https://softphone.test/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passcode: 'correct-horse-battery-staple-99!' }),
    });
    const goodLoginRes = await loginPost({ request: goodLoginReq, env: mockEnv });
    assert.strictEqual(goodLoginRes.status, 200);

    const setCookie = goodLoginRes.headers.get('Set-Cookie');
    assert.ok(setCookie, 'Should issue Set-Cookie header');
    assert.ok(setCookie.includes('softphone_session='), 'Should contain softphone_session cookie');
    assert.ok(setCookie.includes('HttpOnly'), 'Should be HttpOnly');
    assert.ok(setCookie.includes('SameSite=Strict'), 'Should be SameSite=Strict');

    // 5.3 Successful logout
    const logoutReq = createRequest('https://softphone.test/api/logout', { method: 'POST' });
    const logoutRes = await logoutPost({ request: logoutReq, env: mockEnv });
    assert.strictEqual(logoutRes.status, 200);
    const clearCookie = logoutRes.headers.get('Set-Cookie');
    assert.ok(clearCookie.includes('Max-Age=0'), 'Logout must clear cookie with Max-Age=0');

    console.log('✓ POST /api/login issues signed HttpOnly cookie and POST /api/logout clears it');
  }

  // 6. Config Check Unauthenticated Redaction & Authenticated Exposure
  console.log('\n--- 6. Testing GET /api/config-check Auth Redaction ---');
  {
    const sensitiveEnv = {
      ...mockEnv,
      NOTIFICATION_PHONE_NUMBER: '+14155550199',
      MISSED_CALL_SMS_BODY: 'Secret owner SMS template',
      MISSED_CALL_VOICE_GREETING: 'Secret owner greeting',
      TWILIO_CALLER_ID: '+15559876543',
    };

    // 6.1 Unauthenticated request: must return ONLY configured and requiresPasscode
    const unauthConfigReq = createRequest('https://softphone.test/api/config-check');
    const unauthConfigRes = await configCheckGet({ request: unauthConfigReq, env: sensitiveEnv });
    assert.strictEqual(unauthConfigRes.status, 200);
    const unauthData = await unauthConfigRes.json();

    assert.deepStrictEqual(Object.keys(unauthData).sort(), ['configured', 'requiresPasscode']);
    assert.strictEqual(unauthData.configured, true);
    assert.strictEqual(unauthData.requiresPasscode, true);
    assert.strictEqual(unauthData.details, undefined);
    assert.strictEqual(unauthData.passcodePolicy, undefined);

    // 6.2 Authenticated request (valid session cookie): returns full details and passcodePolicy
    const sessionCookie = await createSessionCookie(sensitiveEnv, 3600);
    const authConfigReq = createRequest('https://softphone.test/api/config-check', {
      headers: { Cookie: `softphone_session=${sessionCookie}` },
    });
    const authConfigRes = await configCheckGet({ request: authConfigReq, env: sensitiveEnv });
    assert.strictEqual(authConfigRes.status, 200);
    const authData = await authConfigRes.json();

    assert.strictEqual(authData.configured, true);
    assert.strictEqual(authData.requiresPasscode, true);
    assert.ok(authData.passcodePolicy, 'Authenticated response should include passcodePolicy');
    assert.strictEqual(authData.passcodePolicy.isStrong, true);
    assert.strictEqual(authData.details.notificationPhoneNumber, '+14155550199');
    assert.strictEqual(authData.details.missedCallSmsBody, 'Secret owner SMS template');
    assert.strictEqual(authData.details.callerId, '+15559876543');
    assert.strictEqual(authData.passcode, undefined, 'Passcode value itself must never be exposed');

    console.log('✓ GET /api/config-check returns only configured & requiresPasscode before login, and full details after login');
  }

  // 7. Twilio Webhook Signature Verification
  console.log('\n--- 7. Testing Twilio Webhook Signature Verification ---');
  {
    // Generate valid Twilio signature for test
    const testUrl = 'https://softphone.test/api/voice';
    const params = { To: '+15005550006', From: '+14155551234', CallSid: 'CAtest123' };

    // Compute expected HMAC-SHA1
    const sortedKeys = Object.keys(params).sort();
    let dataToSign = testUrl;
    for (const k of sortedKeys) {
      dataToSign += k + params[k];
    }

    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(mockEnv.TWILIO_AUTH_TOKEN),
      { name: 'HMAC', hash: 'SHA-1' },
      false,
      ['sign']
    );
    const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(dataToSign));
    let binary = '';
    const bytes = new Uint8Array(sigBuf);
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    const validSignature = btoa(binary);

    // Valid signature
    const validReq = createRequest(testUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Twilio-Signature': validSignature,
      },
      body: new URLSearchParams(params).toString(),
    });
    const validCheck = await verifyTwilioSignature(validReq, params, mockEnv);
    assert.strictEqual(validCheck.valid, true);

    // Invalid signature
    const invalidReq = createRequest(testUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Twilio-Signature': 'invalid_signature_xyz',
      },
      body: new URLSearchParams(params).toString(),
    });
    const invalidCheck = await verifyTwilioSignature(invalidReq, params, mockEnv);
    assert.strictEqual(invalidCheck.valid, false);

    // Voice webhook rejection on invalid signature
    const voiceRes = await voicePost({ request: invalidReq, env: mockEnv });
    assert.strictEqual(voiceRes.status, 403, 'Webhook with invalid signature must return 403 Forbidden');

    console.log('✓ Twilio Webhook signature verification validates authentic webhooks and rejects spoofed requests with 403');
  }

  // 8. XML Injection Guard in /api/voice
  console.log('\n--- 8. Testing XML Injection Escaping in /api/voice ---');
  {
    const injectionTo = 'agent-1</Client><Say>Hacked</Say><Client>';
    const formParams = new URLSearchParams({
      To: injectionTo,
      From: '+14155551234',
      CallSid: 'CAtest999',
    });

    const req = createRequest('https://softphone.test/api/voice', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formParams.toString(),
    });

    const envWithoutToken = { ...mockEnv, TWILIO_AUTH_TOKEN: '' };
    const res = await voicePost({ request: req, env: envWithoutToken });
    const xml = await res.text();

    assert.ok(!xml.includes('<Say>Hacked</Say>'), 'Malicious XML tags must not be executed or unescaped');
    assert.ok(xml.includes('&lt;') || xml.includes('Invalid destination'), 'XML special characters must be escaped or rejected');

    console.log('✓ XML injection attempts are safely sanitized and escaped');
  }

  // 9. Strict Recording SID and Cache-Control
  console.log('\n--- 9. Testing Recording Audio SID Validation & Cache-Control ---');
  {
    const sessionCookie = await createSessionCookie(mockEnv, 3600);

    // Directory traversal attempt
    const traversalReq = createRequest('https://softphone.test/api/recording-audio?sid=../../etc/passwd', {
      headers: { Cookie: `softphone_session=${sessionCookie}` },
    });
    const traversalRes = await recordingAudioGet({ request: traversalReq, env: mockEnv });
    assert.strictEqual(traversalRes.status, 400, 'Directory traversal / invalid SID pattern must return 400');

    // Valid 32-hex SID
    const validSid = 'RE11111111111111111111111111111111';
    // Mock Twilio response
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
    });

    const validReq = createRequest(`https://softphone.test/api/recording-audio?sid=${validSid}`, {
      headers: { Cookie: `softphone_session=${sessionCookie}` },
    });
    const validRes = await recordingAudioGet({ request: validReq, env: mockEnv });
    assert.strictEqual(validRes.status, 200);
    assert.strictEqual(validRes.headers.get('Cache-Control'), 'private, no-store');

    globalThis.fetch = origFetch;

    console.log('✓ Recording audio strictly validates SID pattern and enforces private, no-store caching');
  }

  // 10. Fix #2: Refuse Weak or Missing APP_PASSCODE Across Auth Routes
  console.log('\n--- 10. Testing Strong Passcode Enforcement (16+ & evaluatePasscodeStrength) ---');
  {
    const weakPasscodes = ['short123', 'password-12345678', ''];
    for (const weakPass of weakPasscodes) {
      const weakEnv = { ...mockEnv, APP_PASSCODE: weakPass };
      const authHeader = weakPass ? { Authorization: `Bearer ${weakPass}` } : {};

      const loginRes = await loginPost({
        request: createRequest('https://softphone.test/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ passcode: weakPass }),
        }),
        env: weakEnv,
      });
      assert.strictEqual(loginRes.status, 403, `POST /api/login must refuse weak/missing passcode (${weakPass || 'empty'})`);
      const loginJson = await loginRes.json();
      assert.ok(loginJson.error.includes('APP_PASSCODE') && loginJson.error.includes('Cloudflare'));
      assert.ok(!loginJson.error.includes('length ('), 'Must not leak passcode length');
      assert.ok(!loginJson.error.includes("pattern 'password'"), 'Must not leak weak pattern');

      const protectedChecks = [
        await tokenGet({ request: createRequest('https://softphone.test/api/token', { headers: authHeader }), env: weakEnv }),
        await callsGet({ request: createRequest('https://softphone.test/api/calls', { headers: authHeader }), env: weakEnv }),
        await recordingsGet({ request: createRequest('https://softphone.test/api/recordings', { headers: authHeader }), env: weakEnv }),
        await recordingAudioGet({
          request: createRequest('https://softphone.test/api/recording-audio?sid=RE11111111111111111111111111111111', { headers: authHeader }),
          env: weakEnv,
        }),
        await setupPost({
          request: createRequest('https://softphone.test/api/setup', { method: 'POST', headers: authHeader, body: '{}' }),
          env: weakEnv,
        }),
        await settingsPost({
          request: createRequest('https://softphone.test/api/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...authHeader },
            body: JSON.stringify({ missedCallSmsBody: 'Blocked' }),
          }),
          env: weakEnv,
        }),
      ];

      for (const res of protectedChecks) {
        assert.strictEqual(res.status, 403, 'All protected endpoints must refuse weak/missing APP_PASSCODE with 403');
      }
    }
    console.log('✓ All auth & protected endpoints refuse weak/missing passcodes with 403 and tell owner to update APP_PASSCODE in Cloudflare');
  }

  // 11. Fix #3: Per-IP Rate Limiting via AUTH_RATE_LIMITER Binding (429)
  console.log('\n--- 11. Testing Per-IP Rate Limiting Across Login & Bearer Routes ---');
  {
    function createMockRateLimiter(limit = 5) {
      const counts = new Map();
      return {
        limit: async ({ key }) => {
          const next = (counts.get(key) || 0) + 1;
          counts.set(key, next);
          return { success: next <= limit };
        },
      };
    }

    const rlEnv = {
      ...mockEnv,
      AUTH_RATE_LIMITER: createMockRateLimiter(5),
    };

    // 11.1 5 failed login attempts from 203.0.113.10 -> 401; 6th (even with correct passcode!) -> 429
    for (let i = 0; i < 5; i++) {
      const res = await loginPost({
        request: createRequest('https://softphone.test/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.10' },
          body: JSON.stringify({ passcode: `wrong-attempt-${i}` }),
        }),
        env: rlEnv,
      });
      assert.strictEqual(res.status, 401);
    }

    const blockedLogin = await loginPost({
      request: createRequest('https://softphone.test/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.10' },
        body: JSON.stringify({ passcode: mockEnv.APP_PASSCODE }),
      }),
      env: rlEnv,
    });
    assert.strictEqual(blockedLogin.status, 429);
    assert.strictEqual(blockedLogin.headers.get('Retry-After'), '60');

    // 11.2 Different IP 203.0.113.11 is unaffected
    const otherIpLogin = await loginPost({
      request: createRequest('https://softphone.test/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.11' },
        body: JSON.stringify({ passcode: mockEnv.APP_PASSCODE }),
      }),
      env: rlEnv,
    });
    assert.strictEqual(otherIpLogin.status, 200);

    // 11.3 Same blocked IP 203.0.113.10 using Bearer headers on every passcode-accepting route -> 429
    const bearerHeaders = {
      'CF-Connecting-IP': '203.0.113.10',
      Authorization: 'Bearer wrong-passcode',
    };
    const bearerRoutes = [
      await configCheckGet({ request: createRequest('https://softphone.test/api/config-check', { headers: bearerHeaders }), env: rlEnv }),
      await tokenGet({ request: createRequest('https://softphone.test/api/token', { headers: bearerHeaders }), env: rlEnv }),
      await callsGet({ request: createRequest('https://softphone.test/api/calls', { headers: bearerHeaders }), env: rlEnv }),
      await recordingsGet({ request: createRequest('https://softphone.test/api/recordings', { headers: bearerHeaders }), env: rlEnv }),
      await recordingsDelete({
        request: createRequest('https://softphone.test/api/recordings?sid=RE11111111111111111111111111111111', {
          method: 'DELETE',
          headers: bearerHeaders,
        }),
        env: rlEnv,
      }),
      await recordingAudioGet({
        request: createRequest('https://softphone.test/api/recording-audio?sid=RE11111111111111111111111111111111', {
          headers: bearerHeaders,
        }),
        env: rlEnv,
      }),
      await setupPost({
        request: createRequest('https://softphone.test/api/setup', { method: 'POST', headers: bearerHeaders, body: '{}' }),
        env: rlEnv,
      }),
      await settingsPost({
        request: createRequest('https://softphone.test/api/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...bearerHeaders },
          body: '{}',
        }),
        env: rlEnv,
      }),
    ];
    for (const res of bearerRoutes) {
      assert.strictEqual(res.status, 429, 'Blocked IP must receive 429 on all Bearer-protected routes');
    }

    // 11.4 Valid session cookie requests do NOT consume passcode rate limit
    const validCookie = await createSessionCookie(rlEnv, 3600);
    for (let i = 0; i < 8; i++) {
      const res = await tokenGet({
        request: createRequest('https://softphone.test/api/token', {
          headers: { 'CF-Connecting-IP': '203.0.113.12', Cookie: `softphone_session=${validCookie}` },
        }),
        env: rlEnv,
      });
      assert.strictEqual(res.status, 200);
    }

    console.log('✓ AUTH_RATE_LIMITER enforces per-IP 429 across /api/login and all Bearer routes without throttling valid sessions');
  }

  // 12. Fix #4: setup.js & settings.js Refuse All Changes When No Passcode Is Set
  console.log('\n--- 12. Testing setup.js & settings.js Fail-Closed Without Passcode ---');
  {
    const kvStore = new Map();
    const mockKV = {
      get: async (k) => kvStore.get(k) || null,
      put: async (k, v) => kvStore.set(k, v),
      _store: kvStore,
    };
    const noPassEnv = {
      SOFTPHONE_CONFIG: mockKV,
      TWILIO_ACCOUNT_SID: 'ACmockaccount12345678901234567890',
      TWILIO_AUTH_TOKEN: 'authtoken1234567890123456789012',
      APP_PASSCODE: '',
    };

    let fetchCalled = false;
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => {
      fetchCalled = true;
      return { ok: true, status: 200, json: async () => ({}) };
    };

    const setupRes = await setupPost({
      request: createRequest('https://softphone.test/api/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notificationPhoneNumber: '+14155550199' }),
      }),
      env: noPassEnv,
    });
    assert.strictEqual(setupRes.status, 403);
    assert.strictEqual(fetchCalled, false, 'setup.js must not call Twilio when APP_PASSCODE is missing');

    const settingsRes = await settingsPost({
      request: createRequest('https://softphone.test/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ missedCallSmsBody: 'Tampered' }),
      }),
      env: noPassEnv,
    });
    assert.strictEqual(settingsRes.status, 403);
    assert.strictEqual(kvStore.size, 0, 'KV must remain completely untouched when APP_PASSCODE is missing');

    globalThis.fetch = origFetch;
    console.log('✓ setup.js and settings.js refuse all changes (403) and leave KV untouched when APP_PASSCODE is not set');
  }

  // 13. End-to-End Smoke Verification Through src/worker.js
  console.log('\n--- 13. Testing Worker Smoke Flow (Load -> Login -> Config -> Token -> Call TwiML) ---');
  {
    const smokeEnv = {
      ...mockEnv,
      TWILIO_CALLER_ID: '+15551234567',
      NOTIFICATION_PHONE_NUMBER: '+14155550199',
      ASSETS: {
        fetch: async () => new Response('<html>Softphone App</html>', { status: 200, headers: { 'Content-Type': 'text/html' } }),
      },
    };

    // App loads
    const appRes = await worker.fetch(createRequest('https://softphone.test/'), smokeEnv, {});
    assert.strictEqual(appRes.status, 200);

    // Unauth config-check hides details
    const cfgBefore = await (await worker.fetch(createRequest('https://softphone.test/api/config-check'), smokeEnv, {})).json();
    assert.deepStrictEqual(Object.keys(cfgBefore).sort(), ['configured', 'requiresPasscode']);

    // Login sets cookie
    const loginRes = await worker.fetch(
      createRequest('https://softphone.test/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ passcode: smokeEnv.APP_PASSCODE }),
      }),
      smokeEnv,
      {}
    );
    assert.strictEqual(loginRes.status, 200);
    const sessionPair = loginRes.headers.get('Set-Cookie').split(';')[0];

    // Auth config-check returns full details
    const cfgAfter = await (
      await worker.fetch(createRequest('https://softphone.test/api/config-check', { headers: { Cookie: sessionPair } }), smokeEnv, {})
    ).json();
    assert.strictEqual(cfgAfter.details.notificationPhoneNumber, '+14155550199');

    // Token issues JWT
    const tokenRes = await worker.fetch(
      createRequest('https://softphone.test/api/token', { headers: { Cookie: sessionPair } }),
      smokeEnv,
      {}
    );
    assert.strictEqual(tokenRes.status, 200);
    const tokenJson = await tokenRes.json();
    assert.ok(tokenJson.token && tokenJson.token.split('.').length === 3);

    // Outbound call TwiML still routes normally
    const voiceParams = { To: '+15005550006', From: 'agent-1', CallSid: 'CAsmoke123' };
    const enc = new TextEncoder();
    const hmacKey = await crypto.subtle.importKey('raw', enc.encode(smokeEnv.TWILIO_AUTH_TOKEN), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    let sigData = 'https://softphone.test/api/voice';
    for (const k of Object.keys(voiceParams).sort()) sigData += k + voiceParams[k];
    const sigBuf = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(sigData));
    let sigBin = '';
    for (const b of new Uint8Array(sigBuf)) sigBin += String.fromCharCode(b);
    const voiceRes = await worker.fetch(
      createRequest('https://softphone.test/api/voice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-Twilio-Signature': btoa(sigBin) },
        body: new URLSearchParams(voiceParams).toString(),
      }),
      smokeEnv,
      {}
    );
    assert.strictEqual(voiceRes.status, 200);
    const twiml = await voiceRes.text();
    assert.ok(twiml.includes('<Number>+15005550006</Number>'));

    console.log('✓ Full Worker smoke flow passed: app loads, logs in, reveals config, issues Voice JWT, and routes calls');
  }

  console.log('\n🎉 ALL SECURITY HARDENING TESTS PASSED WITH 100% SUCCESS!');
}

runSecurityTests().catch((err) => {
  console.error('\n❌ Security test failed:', err);
  process.exit(1);
});
