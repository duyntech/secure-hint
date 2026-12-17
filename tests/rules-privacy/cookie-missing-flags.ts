// Opengrep rule test for sh.privacy.cookie-missing-flags
// Run: opengrep scan --test --config rules-privacy/cookie-missing-flags.yml tests/rules-privacy/

declare const res: any;
declare const cookies: any;
declare const tokens: any;
declare const map: Map<string, string>;
const ACCESS_COOKIE = 'access_token';
const REFRESH_COOKIE = 'refresh_token';
const secure = process.env.NODE_ENV === 'production';

// ok: sh.privacy.cookie-missing-flags
res.cookies.set(ACCESS_COOKIE, tokens.accessToken, {
  httpOnly: true,
  secure,
  sameSite: 'lax',
  path: '/',
});

// ok: sh.privacy.cookie-missing-flags
res.cookies.set(REFRESH_COOKIE, tokens.refreshToken, { sameSite: 'lax', secure: true, httpOnly: true });

// ok: sh.privacy.cookie-missing-flags
res.cookie('session_id', 'abc', { secure: process.env.NODE_ENV === 'production', httpOnly: true });

// ok: sh.privacy.cookie-missing-flags
res.cookie('theme', 'dark', { maxAge: 1000 });

// ok: sh.privacy.cookie-missing-flags
res.cookie('locale', 'vi');

// ok: sh.privacy.cookie-missing-flags
map.set('token', 'x');

// ruleid: sh.privacy.cookie-missing-flags
res.cookies.set(ACCESS_COOKIE, tokens.accessToken, { secure: true, sameSite: 'lax' });

// ruleid: sh.privacy.cookie-missing-flags
res.cookie('auth_token', tokens.accessToken, { httpOnly: true });

// ruleid: sh.privacy.cookie-missing-flags
res.cookie('sessionId', 'abc', { httpOnly: true, secure: false });

// ruleid: sh.privacy.cookie-missing-flags
res.cookie('jwt', tokens.accessToken);

// ruleid: sh.privacy.cookie-missing-flags
cookies().set('refresh_token', tokens.refreshToken);

// ruleid: sh.privacy.cookie-missing-flags
res.cookies.set(REFRESH_COOKIE, tokens.refreshToken, { httpOnly: false, secure: true });
