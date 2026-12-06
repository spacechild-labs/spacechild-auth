/**
 * Hosted SSO sign-in page helpers.
 *
 * GET /auth/sso/authorize is reached by a browser navigation, which carries no
 * Authorization header. These helpers let the service remember a signed-in
 * person with a short-lived HttpOnly cookie on the auth host, and render a
 * small sign-in form when there is no such cookie.
 */

import type { Request } from "express";

export const SSO_COOKIE = "sc_sso";
/** Same as the access token lifetime (15 minutes). */
export const SSO_COOKIE_MAX_AGE_SECONDS = 15 * 60;

const SUBDOMAIN_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

export function isValidSubdomain(value: unknown): value is string {
  return typeof value === "string" && SUBDOMAIN_RE.test(value);
}

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Reads one cookie from the request's Cookie header (no cookie-parser needed). */
export function readCookie(req: Pick<Request, "headers">, name: string): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) {
      const raw = part.slice(eq + 1).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function buildSsoCookie(token: string): string {
  return [
    `${SSO_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${SSO_COOKIE_MAX_AGE_SECONDS}`,
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
  ].join("; ");
}

export function clearSsoCookie(): string {
  return `${SSO_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

/**
 * CSP for the sign-in page. form-action must allow the callback's origin:
 * browsers apply form-action to the redirect that follows the form post.
 */
export function signInPageCsp(callbackUrl: string): string {
  const origin = new URL(callbackUrl).origin;
  return [
    "default-src 'none'",
    "style-src 'unsafe-inline'",
    `form-action 'self' ${origin}`,
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join("; ");
}

export interface SignInPageOptions {
  action: string;
  subdomain: string;
  callback: string;
  email?: string;
  error?: string;
}

export function renderSignInPage(opts: SignInPageOptions): string {
  const target = new URL(opts.callback).host;
  const error = opts.error
    ? `<p class="err" role="alert">${escapeHtml(opts.error)}</p>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Sign in - Space Child</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0f19;color:#e5e7eb;font:16px/1.5 system-ui,sans-serif}
main{width:100%;max-width:360px;padding:24px}
h1{font-size:1.4rem;margin:0 0 4px}
p.sub{margin:0 0 20px;color:#9ca3af;font-size:.9rem}
label{display:block;margin:12px 0 4px;font-size:.9rem}
input{box-sizing:border-box;width:100%;padding:10px;border-radius:6px;border:1px solid #374151;background:#111827;color:#e5e7eb;font-size:1rem}
button{margin-top:20px;width:100%;padding:10px;border:0;border-radius:6px;background:#06b6d4;color:#0b0f19;font-weight:600;font-size:1rem;cursor:pointer}
.err{background:#7f1d1d;color:#fee2e2;padding:8px 10px;border-radius:6px;font-size:.9rem}
</style>
</head>
<body>
<main>
<h1>Space Child sign-in</h1>
<p class="sub">Continue to ${escapeHtml(target)}</p>
${error}
<form method="post" action="${escapeHtml(opts.action)}">
<input type="hidden" name="subdomain" value="${escapeHtml(opts.subdomain)}">
<input type="hidden" name="callback" value="${escapeHtml(opts.callback)}">
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="username" required value="${escapeHtml(opts.email || "")}">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
</main>
</body>
</html>`;
}

export function renderMessagePage(title: string, message: string): string {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0f19;color:#e5e7eb;font:16px/1.5 system-ui,sans-serif}main{max-width:420px;padding:24px}</style>
</head><body><main><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></main></body></html>`;
}
