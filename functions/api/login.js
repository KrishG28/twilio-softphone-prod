// Cloudflare Pages Function: POST /api/login
// Verifies passcode, enforces rate limit & passcode strength, and issues signed HttpOnly session cookie

import {
  timingSafeEqual,
  validateConfiguredPasscode,
  checkPasscodeRateLimit,
  createSessionCookie,
  getCorsHeaders,
  handleOptionsCors,
} from './_auth.js';

export async function onRequestPost(context) {
  const env = context.env;
  const request = context.request;

  let body = {};
  try {
    body = await request.json();
  } catch (_) {
    // Body is empty or malformed
  }

  // 1. Per-IP Rate Limiting via Cloudflare Workers rate limiting binding
  const rl = await checkPasscodeRateLimit(request, env);
  if (!rl.allowed) {
    const headers = getCorsHeaders(request, env, {
      'Content-Type': 'application/json',
      'Retry-After': '60',
    });
    return new Response(
      JSON.stringify({
        error: 'Too many failed passcode attempts. Please wait a minute and try again.',
        rateLimited: true,
      }),
      {
        status: 429,
        headers,
      }
    );
  }

  // 2. Require a configured passcode that passes evaluatePasscodeStrength (16+)
  const passcodeCheck = await validateConfiguredPasscode(env);
  if (!passcodeCheck.ok) {
    const headers = getCorsHeaders(request, env, {
      'Content-Type': 'application/json',
    });
    return new Response(
      JSON.stringify({
        error: passcodeCheck.error,
        weakPasscode: passcodeCheck.reason === 'weak',
        setupRequired: passcodeCheck.reason === 'missing',
      }),
      {
        status: 403,
        headers,
      }
    );
  }

  // 3. Verify provided passcode in constant time
  const providedPasscode = (body.passcode || '').trim();
  if (!providedPasscode || !timingSafeEqual(providedPasscode, passcodeCheck.passcode)) {
    const headers = getCorsHeaders(request, env, {
      'Content-Type': 'application/json',
    });
    return new Response(
      JSON.stringify({
        error: 'Unauthorized: Invalid passcode',
        requiresPasscode: true,
      }),
      {
        status: 401,
        headers,
      }
    );
  }

  // 4. Passcode matched: create signed session cookie
  const cookieVal = await createSessionCookie(env, 86400);

  const isSecure =
    request.url.startsWith('https:') ||
    request.headers.get('x-forwarded-proto') === 'https';

  const cookieHeader = `softphone_session=${cookieVal}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400${
    isSecure ? '; Secure' : ''
  }`;

  const headers = getCorsHeaders(request, env, {
    'Content-Type': 'application/json',
    'Set-Cookie': cookieHeader,
  });

  return new Response(
    JSON.stringify({
      ok: true,
      requiresPasscode: true,
    }),
    {
      status: 200,
      headers,
    }
  );
}

export async function onRequestOptions(context = {}) {
  return handleOptionsCors(context?.request, context?.env);
}
