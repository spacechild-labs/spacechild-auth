import { describe, it, expect } from "vitest";
import {
  SSO_COOKIE,
  readCookie,
  buildSsoCookie,
  clearSsoCookie,
  isValidSubdomain,
  escapeHtml,
  renderSignInPage,
  signInPageCsp,
} from "../src/sso-pages";

describe("hosted SSO sign-in helpers", () => {
  it("reads the sso cookie among others", () => {
    const req = { headers: { cookie: `a=1; ${SSO_COOKIE}=abc.def.ghi; b=2` } } as any;
    expect(readCookie(req, SSO_COOKIE)).toBe("abc.def.ghi");
    expect(readCookie({ headers: {} } as any, SSO_COOKIE)).toBeNull();
    expect(readCookie({ headers: { cookie: "x=1" } } as any, SSO_COOKIE)).toBeNull();
  });

  it("builds an HttpOnly, Secure, Lax cookie that lives 15 minutes", () => {
    const c = buildSsoCookie("tok");
    expect(c).toContain(`${SSO_COOKIE}=tok`);
    expect(c).toContain("HttpOnly");
    expect(c).toContain("Secure");
    expect(c).toContain("SameSite=Lax");
    expect(c).toContain("Max-Age=900");
    expect(clearSsoCookie()).toContain("Max-Age=0");
  });

  it("accepts only plain subdomain labels", () => {
    expect(isValidSubdomain("spacechild")).toBe(true);
    expect(isValidSubdomain("kax-2")).toBe(true);
    expect(isValidSubdomain("")).toBe(false);
    expect(isValidSubdomain("a b")).toBe(false);
    expect(isValidSubdomain("<x>")).toBe(false);
    expect(isValidSubdomain(["spacechild"])).toBe(false);
  });

  it("escapes values in the sign-in page", () => {
    expect(escapeHtml(`"><script>`)).toBe("&quot;&gt;&lt;script&gt;");
    const html = renderSignInPage({
      action: "/auth/sso/login",
      subdomain: "spacechild",
      callback: "https://ide.spacechild.love/sso/callback?x=\"><b>",
      email: "<i>@example.com",
      error: "<bad>",
    });
    expect(html).not.toContain("<bad>");
    expect(html).not.toContain("\"><b>");
    expect(html).toContain("Continue to ide.spacechild.love");
  });

  it("lets the form post redirect only to the callback origin", () => {
    const csp = signInPageCsp("https://ide.spacechild.love/sso/callback");
    expect(csp).toContain("form-action 'self' https://ide.spacechild.love");
    expect(csp).toContain("default-src 'none'");
  });
});
