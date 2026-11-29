/**
 * Cloudflare Worker Entrypoint — PQ-Audit Edge Survival Scanner
 * Custom Domain: https://pq.wallstreetdebug.com
 */

import { CLIENT_BUNDLE_JS, LLMS_TXT, OG_IMAGE_B64 } from "./generated/assets.ts";
import { PrivateKeyRejectedError, aggregatePortfolioMinimax } from "./math/pqaudit.ts";
import { scanTargetEdge } from "./scanners/live.ts";
import { renderPQAuditHtml } from "./ui/template.ts";

export interface WorkerEnv {
  APP_VERSION?: string;
  HUB_URL?: string;
  AUDIT_URL?: string;
  EVOLVE_URL?: string;
  PROOF_URL?: string;
  STRIPE_PRO_MONTHLY_URL?: string;
  STRIPE_DESK_MONTHLY_URL?: string;
  GUMROAD_SUBSCRIBE_URL?: string;
  GITHUB_REPO_URL?: string;
  PAGES_URL?: string;
  ORCID_URL?: string;
}

const MAX_BODY_BYTES = 128 * 1024;

const OG_IMAGE_BYTES = Uint8Array.from(atob(OG_IMAGE_B64), (c) => c.charCodeAt(0));

const SITEMAP_XML = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://pq.wallstreetdebug.com/</loc>
    <lastmod>2026-11-29</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>
`;

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#090b10"/><path d="M32 8L52 16v15c0 13-8.5 23-20 27C20.5 54 12 44 12 31V16L32 8z" fill="none" stroke="#10b981" stroke-width="4"/><text x="32" y="40" text-anchor="middle" font-family="sans-serif" font-weight="900" font-size="22" fill="#10b981">PQ</text></svg>`;

function finalizeResponse(request: Request, response: Response): Response {
  const url = new URL(request.url);
  const isWorkersDev = url.hostname.endsWith(".workers.dev");
  const isHead = request.method === "HEAD";
  if (!isWorkersDev && !isHead) return response;
  const headers = new Headers(response.headers);
  if (isWorkersDev) {
    headers.set("X-Robots-Tag", "noindex, nofollow");
  }
  return new Response(isHead ? null : response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      ...SECURITY_HEADERS,
    },
  });
}

async function readBoundedJson(request: Request): Promise<Record<string, unknown>> {
  const len = request.headers.get("content-length");
  if (len && Number(len) > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) throw new Error("PAYLOAD_TOO_LARGE");
  return JSON.parse(text) as Record<string, unknown>;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const resp = await handleRequest(request, env);
    return finalizeResponse(request, resp);
  },
};

async function handleRequest(request: Request, env: WorkerEnv): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      },
    });
  }

  const isGetOrHead = request.method === "GET" || request.method === "HEAD";
  const isHead = request.method === "HEAD";

  if (isGetOrHead && (path === "/" || path === "/index.html")) {
    const html = renderPQAuditHtml({
      APP_VERSION: env.APP_VERSION ?? "0.1.0",
      HUB_URL: env.HUB_URL ?? "https://wallstreetdebug.com",
      AUDIT_URL: env.AUDIT_URL ?? "https://audit.wallstreetdebug.com",
      EVOLVE_URL: env.EVOLVE_URL ?? "https://evolve.wallstreetdebug.com",
      PROOF_URL: env.PROOF_URL ?? "https://proof.wallstreetdebug.com",
      STRIPE_PRO_MONTHLY_URL: env.STRIPE_PRO_MONTHLY_URL ?? "https://buy.stripe.com/00w00j4Mu3hn2Gk5pk5c401",
      STRIPE_DESK_MONTHLY_URL: env.STRIPE_DESK_MONTHLY_URL ?? "https://buy.stripe.com/6oUbJ192K4lrft67xs5c402",
      GUMROAD_SUBSCRIBE_URL: env.GUMROAD_SUBSCRIBE_URL ?? "https://fabienpierret.gumroad.com/subscribe",
      GITHUB_REPO_URL: env.GITHUB_REPO_URL ?? "https://github.com/fabien-pierret/pq-audit",
      PAGES_URL: env.PAGES_URL ?? "https://fabien-pierret.github.io/pq-audit/",
      ORCID_URL: env.ORCID_URL ?? "https://orcid.org/0009-0001-1223-2170",
    });
    return new Response(isHead ? null : html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": STRICT_CSP,
        ...SECURITY_HEADERS,
      },
    });
  }

  if (isGetOrHead && path === "/app.js") {
    return new Response(isHead ? null : CLIENT_BUNDLE_JS, {
      status: 200,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        ...SECURITY_HEADERS,
      },
    });
  }

  if (isGetOrHead && path === "/favicon.svg") {
    return new Response(isHead ? null : FAVICON_SVG, {
      status: 200,
      headers: {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=86400",
        ...SECURITY_HEADERS,
      },
    });
  }

  if (isGetOrHead && path === "/og-image.png") {
    return new Response(isHead ? null : OG_IMAGE_BYTES, {
      status: 200,
      headers: {
        "Content-Type": "image/png",
        "Cache-Control": "public, max-age=86400",
        ...SECURITY_HEADERS,
      },
    });
  }

  if (isGetOrHead && path === "/sitemap.xml") {
    return new Response(isHead ? null : SITEMAP_XML, {
      status: 200,
      headers: {
        "Content-Type": "application/xml; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        ...SECURITY_HEADERS,
      },
    });
  }

  if (isGetOrHead && path === "/llms.txt") {
    return new Response(isHead ? null : LLMS_TXT, {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", ...SECURITY_HEADERS },
    });
  }

  if (isGetOrHead && path === "/robots.txt") {
    return new Response(
      isHead
        ? null
        : "User-agent: *\nAllow: /\n# AI context: https://pq.wallstreetdebug.com/llms.txt\nSitemap: https://pq.wallstreetdebug.com/sitemap.xml\n",
      {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=86400", ...SECURITY_HEADERS },
      }
    );
  }

  if (isGetOrHead && path === "/api/health") {
    return jsonResponse({
      service: "pqaudit-scanner",
      domain: "pq.wallstreetdebug.com",
      version: env.APP_VERSION ?? "0.1.0",
      status: "ok",
      read_only_guarantee: true,
      author: "Fabien Pierret",
      orcid: "0009-0001-1223-2170",
      lean4_certificate: {
        toolchain: "leanprover/lean4:v4.36.0",
        public_theorems: 35,
        sorry_count: 0,
        warning_as_error: true,
        axioms: ["propext", "Classical.choice", "Quot.sound"],
        sha256: "ece453e90a305b33db9c4f185a977573fb4667026d2542ba55bf9033cdbb5c9f",
      },
      empirical_benchmark_2026_11_27: {
        top100_domains_reachable: 100,
        rfc10024_x25519mlkem768_pct: 71.0,
        crypto_web3_pct: 95.0,
        cloud_bigtech_pct: 85.0,
        dev_saas_pct: 80.0,
        finance_banking_pct: 50.0,
        gov_academia_pct: 45.0,
        wallets_audited_live: 15,
      },
    });
  }

  if (request.method === "POST" && path === "/api/scan") {
    try {
      const body = await readBoundedJson(request);
      if (typeof body.target !== "string" || !body.target.trim()) {
        return jsonResponse({ error: "Provide a non-empty public 'target' string." }, 400);
      }
      const res = await scanTargetEdge(body.target);
      return jsonResponse(res, 200);
    } catch (err) {
      if (err instanceof PrivateKeyRejectedError) {
        return jsonResponse({ error: err.message, code: "PRIVATE_KEY_REJECTED" }, 400);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return jsonResponse({ error: msg }, msg === "PAYLOAD_TOO_LARGE" ? 413 : 400);
    }
  }

  if (request.method === "POST" && path === "/api/portfolio") {
    try {
      const body = await readBoundedJson(request);
      if (!Array.isArray(body.targets) || body.targets.length < 1 || body.targets.length > 10) {
        return jsonResponse({ error: "'targets' must be an array of 1 to 10 public addresses or domains." }, 400);
      }
      const tau = typeof body.tau === "number" && body.tau >= 0 && body.tau <= 1 ? body.tau : 0.55;
      const targets = body.targets.map((t) => String(t));
      const results = await Promise.all(targets.map((t) => scanTargetEdge(t)));
      const agg = await aggregatePortfolioMinimax(results, tau);
      return jsonResponse(agg, 200);
    } catch (err) {
      if (err instanceof PrivateKeyRejectedError) {
        return jsonResponse({ error: err.message, code: "PRIVATE_KEY_REJECTED" }, 400);
      }
      const msg = err instanceof Error ? err.message : String(err);
      return jsonResponse({ error: msg }, msg === "PAYLOAD_TOO_LARGE" ? 413 : 400);
    }
  }

  return jsonResponse({ error: "Not found", path }, 404);
}
