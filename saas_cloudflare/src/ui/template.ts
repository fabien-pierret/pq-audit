/**
 * Strict-CSP HTML Template for pq.wallstreetdebug.com
 * Follows the "Loi de l'Iceberg Mathématique":
 *   - Surface: 1 universal bar -> Grade A to F in 5s + plain-English plan + X Card + SME PDF
 *   - Under the hood: 35 Lean 4.36.0 theorems, RFC 10024 ML-KEM, EIP-7702, Ed25519 curve math
 * Zero inline executable JS, zero onclick= handlers (100% strict CSP via /app.js).
 */

export interface TemplateConfig {
  APP_VERSION: string;
  HUB_URL: string;
  AUDIT_URL: string;
  EVOLVE_URL: string;
  PROOF_URL: string;
  STRIPE_PRO_MONTHLY_URL: string;
  STRIPE_DESK_MONTHLY_URL: string;
  GUMROAD_SUBSCRIBE_URL: string;
  GITHUB_REPO_URL: string;
  PAGES_URL: string;
  ORCID_URL: string;
}

export function renderPQAuditHtml(cfg: TemplateConfig): string {
  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "PQ-Audit — Post-Quantum & Cryptanalysis Survival Scanner",
    url: "https://pq.wallstreetdebug.com",
    codeRepository: cfg.GITHUB_REPO_URL,
    applicationCategory: "SecurityApplication",
    operatingSystem: "Web, macOS, Linux, Windows",
    license: "https://opensource.org/licenses/MIT",
    author: {
      "@type": "Person",
      name: "Fabien Pierret",
      sameAs: [cfg.ORCID_URL, "https://github.com/fabien-pierret", "https://x.com/SiliconDeskHQ", cfg.HUB_URL],
    },
    offers: [
      { "@type": "Offer", name: "Free Public Scanner", price: "0", priceCurrency: "USD" },
      { "@type": "Offer", name: "Pro Monitoring Pass", price: "29", priceCurrency: "USD" },
      { "@type": "Offer", name: "SME & Treasury Compliance Desk", price: "199", priceCurrency: "USD" },
    ],
  });

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>PQ-Audit — Post-Quantum &amp; Cryptanalysis Survival Scanner (BTC / ETH / SOL / TLS)</title>
  <meta name="description" content="Paste any public Bitcoin, Ethereum, or Solana address OR website URL (never private keys). Get a calibrated A-to-F post-quantum survival grade in 5 seconds, plain-English migration plan, and SME compliance PDF. Backed by 35 machine-checked Lean 4 theorems." />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <link rel="canonical" href="https://pq.wallstreetdebug.com/" />
  <link rel="alternate" type="text/plain" title="LLMs AEO Context" href="/llms.txt" />
  <meta property="og:title" content="PQ-Audit — Quantum &amp; Cryptanalysis Survival Scanner" />
  <meta property="og:description" content="100% read-only A-to-F survival grade for BTC/ETH/SOL wallets &amp; HTTPS domains (RFC 10024 ML-KEM, EIP-7702, BIP-360). Zero hype, 35 Lean 4 theorems." />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="https://pq.wallstreetdebug.com/" />
  <meta property="og:image" content="https://pq.wallstreetdebug.com/og-image.png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:site" content="@SiliconDeskHQ" />
  <meta name="twitter:title" content="PQ-Audit — Post-Quantum &amp; Cryptanalysis Survival Scanner" />
  <meta name="twitter:description" content="100% read-only A-to-F survival grade for BTC, ETH, SOL wallets &amp; HTTPS sites (RFC 10024 ML-KEM, EIP-7702, 35 Lean 4 theorems)." />
  <meta name="twitter:image" content="https://pq.wallstreetdebug.com/og-image.png" />
  <script type="application/ld+json">${jsonLd}</script>
  <style>
    :root {
      --bg: #090b10;
      --surface: #111520;
      --surface2: #171c2b;
      --border: #252d42;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --emerald: #10b981;
      --blue: #3b82f6;
      --amber: #f59e0b;
      --orange: #f97316;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at 50% -15%, #162238 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.55;
      min-height: 100vh;
    }
    a { color: #60a5fa; text-decoration: none; }
    a:hover { text-decoration: underline; }
    .wrap { max-width: 1040px; margin: 0 auto; padding: 20px 18px 64px; }
    header.topbar {
      display: flex; align-items: center; justify-content: space-between;
      flex-wrap: wrap; gap: 12px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.08rem; letter-spacing: -0.02em; }
    .brand-badge {
      background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4);
      color: #34d399; padding: 2px 9px; border-radius: 999px; font-size: 0.75rem; font-weight: 700;
    }
    nav.eco { display: flex; gap: 14px; flex-wrap: wrap; font-size: 0.85rem; color: var(--muted); }
    nav.eco a { color: var(--muted); }
    nav.eco a:hover { color: var(--text); }

    .hero { text-align: center; padding: 38px 0 22px; }
    .pill-zero {
      display: inline-flex; align-items: center; gap: 8px; padding: 6px 14px; border-radius: 999px;
      background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.35);
      color: #6ee7b7; font-size: 0.82rem; font-weight: 600; margin-bottom: 16px;
    }
    h1 {
      margin: 0 auto 12px; max-width: 820px; font-size: clamp(1.85rem, 4vw, 2.8rem);
      line-height: 1.12; letter-spacing: -0.03em; font-weight: 850;
    }
    .subtitle { max-width: 680px; margin: 0 auto 24px; color: var(--muted); font-size: 1.02rem; }

    .scanner-box {
      background: var(--surface); border: 1px solid var(--border); border-radius: 18px;
      padding: 20px; box-shadow: 0 20px 60px rgba(0,0,0,0.45); max-width: 860px; margin: 0 auto;
    }
    .mode-tabs { display: flex; gap: 8px; margin-bottom: 14px; justify-content: center; }
    .tab-btn {
      background: transparent; border: 1px solid var(--border); color: var(--muted);
      padding: 7px 16px; border-radius: 999px; cursor: pointer; font-weight: 650; font-size: 0.86rem;
    }
    .tab-btn.active { background: rgba(59,130,246,0.16); border-color: var(--blue); color: #fff; }

    .search-row { display: flex; gap: 10px; flex-wrap: wrap; }
    input[type="text"], textarea {
      flex: 1; min-width: 240px; background: #0a0e17; border: 1.5px solid #303b56;
      color: #fff; border-radius: 12px; padding: 14px 16px; font-size: 0.98rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; outline: none;
    }
    input[type="text"]:focus, textarea:focus { border-color: var(--emerald); }
    textarea { width: 100%; min-height: 104px; resize: vertical; }
    .btn-primary {
      background: linear-gradient(135deg, #10b981, #059669); color: #04130d; border: none;
      border-radius: 12px; padding: 14px 24px; font-weight: 800; font-size: 0.98rem;
      cursor: pointer; white-space: nowrap; transition: transform 0.1s;
    }
    .btn-primary:hover { transform: translateY(-1px); filter: brightness(1.06); }
    .btn-primary:disabled { opacity: 0.55; cursor: wait; transform: none; }
    .btn-secondary {
      background: var(--surface2); border: 1px solid var(--border); color: var(--text);
      border-radius: 10px; padding: 10px 15px; font-weight: 650; font-size: 0.88rem; cursor: pointer;
    }
    .btn-secondary:hover { border-color: #4b5c82; background: #1d2436; }

    .safety-banner {
      margin-top: 12px; font-size: 0.82rem; color: #a7f3d0; background: rgba(16,185,129,0.07);
      border: 1px solid rgba(16,185,129,0.22); border-radius: 10px; padding: 8px 12px; text-align: left;
    }
    .demo-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; justify-content: center; align-items: center; }
    .demo-label { font-size: 0.8rem; color: var(--muted); }
    .demo-pill {
      background: #141a29; border: 1px solid var(--border); color: #cbd5e1;
      padding: 5px 11px; border-radius: 999px; font-size: 0.78rem; cursor: pointer;
    }
    .demo-pill:hover { border-color: var(--emerald); color: #fff; }

    .hidden { display: none !important; }
    .alert-box {
      margin-top: 16px; padding: 14px 16px; border-radius: 12px; font-size: 0.92rem; text-align: left;
      background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.45); color: #fecaca;
    }

    .result-card {
      margin-top: 22px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 18px; padding: 24px; text-align: left;
    }
    .result-head { display: flex; gap: 20px; align-items: center; flex-wrap: wrap; padding-bottom: 18px; border-bottom: 1px solid var(--border); }
    .grade-badge {
      width: 92px; height: 92px; border-radius: 20px; display: flex; flex-direction: column;
      align-items: center; justify-content: center; font-weight: 900; flex-shrink: 0;
      border: 2px solid transparent;
    }
    .grade-letter { font-size: 2.7rem; line-height: 1; }
    .grade-score { font-size: 0.82rem; margin-top: 4px; opacity: 0.92; font-weight: 700; }
    .grade-A { background: rgba(16,185,129,0.16); border-color: var(--emerald); color: #34d399; }
    .grade-B { background: rgba(59,130,246,0.16); border-color: var(--blue); color: #60a5fa; }
    .grade-C { background: rgba(245,158,11,0.16); border-color: var(--amber); color: #fbbf24; }
    .grade-D { background: rgba(249,115,22,0.16); border-color: var(--orange); color: #fb923c; }
    .grade-F { background: rgba(239,68,68,0.18); border-color: var(--red); color: #f87171; }

    .result-meta { flex: 1; min-width: 240px; }
    .result-target { font-family: ui-monospace, monospace; font-size: 0.85rem; color: var(--muted); word-break: break-all; }
    .result-headline { font-size: 1.3rem; font-weight: 800; margin: 4px 0 6px; }
    .result-summary { margin: 0; color: #cbd5e1; font-size: 0.95rem; }

    .reality-box {
      margin: 16px 0; padding: 12px 15px; border-radius: 12px;
      background: rgba(59,130,246,0.09); border: 1px solid rgba(59,130,246,0.3);
      color: #dbeafe; font-size: 0.89rem;
    }
    .action-list { margin: 10px 0 18px; padding-left: 20px; }
    .action-list li { margin-bottom: 8px; color: #e2e8f0; }

    .btn-bar { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 14px; }
    .tech-details {
      margin-top: 16px; border-top: 1px solid var(--border); padding-top: 12px;
    }
    .tech-details summary { cursor: pointer; font-weight: 700; color: var(--muted); font-size: 0.88rem; }
    .kv-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 10px; margin-top: 12px;
    }
    .kv-item { background: #0c101a; border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }
    .kv-k { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kv-v { font-family: ui-monospace, monospace; font-size: 0.85rem; color: #f8fafc; word-break: break-all; margin-top: 2px; }

    .section-title { margin: 44px 0 14px; font-size: 1.35rem; font-weight: 800; letter-spacing: -0.02em; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; }
    .kpi-card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 16px; }
    .kpi-val { font-size: 1.65rem; font-weight: 900; color: #34d399; }
    .kpi-val.warn { color: #fb923c; }
    .kpi-label { font-size: 0.86rem; color: var(--muted); margin-top: 4px; }

    .pricing-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; margin-top: 16px; }
    .price-card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 22px;
      display: flex; flex-direction: column; justify-content: space-between;
    }
    .price-card.featured { border-color: var(--emerald); background: linear-gradient(180deg, rgba(16,185,129,0.08), var(--surface)); }
    .price-tag { font-size: 2rem; font-weight: 900; margin: 8px 0; }
    .price-tag span { font-size: 0.92rem; color: var(--muted); font-weight: 500; }
    .price-list { list-style: none; padding: 0; margin: 12px 0 18px; color: #cbd5e1; font-size: 0.9rem; }
    .price-list li { padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,0.05); }
    .cta-link {
      display: block; text-align: center; padding: 12px 16px; border-radius: 10px;
      font-weight: 800; font-size: 0.94rem;
    }
    .cta-green { background: var(--emerald); color: #04130d; }
    .cta-blue { background: var(--blue); color: #fff; }
    .cta-ghost { background: var(--surface2); border: 1px solid var(--border); color: var(--text); }

    .cert-box {
      margin-top: 32px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 16px; padding: 20px; font-size: 0.89rem; color: #cbd5e1;
    }
    .cert-box code { background: #0a0e17; padding: 2px 6px; border-radius: 6px; color: #6ee7b7; font-size: 0.82rem; }
    .port-table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 0.88rem; }
    .port-table th, .port-table td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
    .port-table th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
    footer {
      margin-top: 46px; padding-top: 18px; border-top: 1px solid var(--border);
      color: var(--muted); font-size: 0.83rem; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <span>PQ-Audit</span>
        <span class="brand-badge">Lean 4 Verified · Read-Only</span>
      </div>
      <nav class="eco">
        <a href="${cfg.HUB_URL}" target="_blank" rel="noopener">WallStreetDebug Hub</a>
        <a href="${cfg.AUDIT_URL}" target="_blank" rel="noopener">Q-DSR Auditor</a>
        <a href="${cfg.EVOLVE_URL}" target="_blank" rel="noopener">EvolveGuard</a>
        <a href="${cfg.PROOF_URL}" target="_blank" rel="noopener">Proof-CI</a>
        <a href="${cfg.GITHUB_REPO_URL}" target="_blank" rel="noopener">GitHub (MIT)</a>
        <a href="/llms.txt">llms.txt</a>
      </nav>
    </header>

    <section class="hero">
      <div class="pill-zero">100% Real Cryptography · Zero Quantum Panic · NIST FIPS 203 &amp; RFC 10024</div>
      <h1>Check If Your Crypto Wallet or Website Is Quantum-Exposed — in 5 Seconds</h1>
      <p class="subtitle">
        Paste any <strong>public</strong> Bitcoin, Ethereum, or Solana address <em>or</em> any HTTPS website URL.
        Instant <strong>A–F Survival Grade</strong>, plain-English fix steps, shareable 𝕏 card, and downloadable SME Compliance PDF.
      </p>

      <div class="scanner-box">
        <div class="mode-tabs">
          <button type="button" id="tab-single" class="tab-btn active">Single Wallet or Website</button>
          <button type="button" id="tab-portfolio" class="tab-btn">Multi-Asset / SME Stack (Minimax L∞)</button>
        </div>

        <form id="scan-form" class="search-row">
          <input
            type="text"
            id="target-input"
            autocomplete="off"
            spellcheck="false"
            placeholder="Paste public BTC / ETH / SOL address OR website URL (e.g. cloudflare.com, 1A1zP1..., 0xd8dA...)"
          />
          <button type="submit" id="scan-btn" class="btn-primary">Scan Now →</button>
        </form>

        <form id="portfolio-form" class="hidden">
          <textarea
            id="portfolio-input"
            spellcheck="false"
            placeholder="Paste 2 to 10 public addresses and/or website domains (one per line)&#10;cloudflare.com&#10;stripe.com&#10;stanford.edu&#10;0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
          ></textarea>
          <div style="margin-top:10px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
            <span style="font-size:0.82rem; color:#94a3b8;">Exposes single-endpoint / single-UTXO blind spots hidden by weighted-average dashboards (Theorem 2F).</span>
            <button type="submit" id="portfolio-btn" class="btn-primary">Audit Full Stack →</button>
          </div>
        </form>

        <div class="safety-banner">
          <strong>READ-ONLY SAFETY GUARD:</strong> NEVER paste private keys, WIF keys, <code>xprv</code>, or 12/24-word seed phrases.
          Our client-side guard blocks secrets locally before any network request is ever sent.
        </div>

        <div class="demo-row">
          <span class="demo-label">Try live in 1 click:</span>
          <button type="button" class="demo-pill" data-demo="cloudflare.com">cloudflare.com (RFC 10024)</button>
          <button type="button" class="demo-pill" data-demo="stripe.com">stripe.com (Classical TLS)</button>
          <button type="button" class="demo-pill" data-demo="stanford.edu">stanford.edu (Non-PFS RSA)</button>
          <button type="button" class="demo-pill" data-demo="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa">Satoshi Genesis (P2PK)</button>
          <button type="button" class="demo-pill" data-demo="bc1qazcm763858nkj2dj986etajv6wquslv8uxwczt">Fresh SegWit bc1q</button>
          <button type="button" class="demo-pill" data-demo="0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045">vitalik.eth (EIP-7702)</button>
          <button type="button" class="demo-pill" data-demo="5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1">Solana Off-Curve PDA</button>
        </div>

        <div id="error-box" class="alert-box hidden"></div>
      </div>

      <div id="single-result" class="result-card hidden">
        <div class="result-head">
          <div id="res-badge" class="grade-badge grade-A">
            <div id="res-grade" class="grade-letter">A</div>
            <div id="res-score" class="grade-score">92/100</div>
          </div>
          <div class="result-meta">
            <div id="res-target" class="result-target"></div>
            <div id="res-headline" class="result-headline"></div>
            <p id="res-summary" class="result-summary"></p>
          </div>
        </div>

        <div id="res-reality" class="reality-box"></div>

        <h3 style="margin:14px 0 6px; font-size:1.02rem;">Step-by-Step Action Plan</h3>
        <ol id="res-actions" class="action-list"></ol>

        <div class="btn-bar">
          <button type="button" id="btn-download-pdf" class="btn-primary">Download SME Compliance PDF</button>
          <button type="button" id="btn-share-x" class="btn-secondary">Share Grade on 𝕏</button>
          <button type="button" id="btn-download-card" class="btn-secondary">Download 𝕏 Card PNG</button>
          <button type="button" id="btn-copy-json" class="btn-secondary">Copy Verified JSON Receipt</button>
        </div>

        <details class="tech-details">
          <summary>Under the Hood — Cryptographic Evidence, Lean 4 Theorem Basis &amp; SHA-256 Receipt</summary>
          <p id="res-basis" style="font-size:0.86rem; color:#94a3b8; margin:10px 0;"></p>
          <div id="res-kv" class="kv-grid"></div>
        </details>
      </div>

      <div id="portfolio-result" class="result-card hidden">
        <div class="result-head">
          <div id="port-badge" class="grade-badge grade-F">
            <div id="port-grade" class="grade-letter">F</div>
            <div id="port-score" class="grade-score">8/100</div>
          </div>
          <div class="result-meta">
            <div class="result-target">MULTI-SURFACE MINIMAX L∞ AUDIT (THEOREM 2D / 2F)</div>
            <div id="port-headline" class="result-headline"></div>
            <p id="port-summary" class="result-summary"></p>
          </div>
        </div>
        <div id="port-blindness" class="reality-box"></div>
        <table class="port-table">
          <thead>
            <tr><th>Target</th><th>Type</th><th>Grade</th><th>Score</th><th>Status</th></tr>
          </thead>
          <tbody id="port-tbody"></tbody>
        </table>
        <div class="btn-bar">
          <button type="button" id="btn-port-pdf" class="btn-primary">Download Full-Stack SME Compliance PDF</button>
        </div>
      </div>
    </section>

    <h2 class="section-title">Live Empirical Findings — 27 November 2026 Benchmark</h2>
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-val">71.0%</div>
        <div class="kpi-label"><strong>71 / 100</strong> global domains already negotiate RFC 10024 <code>X25519MLKEM768</code> (Crypto 95%, Big Tech 85%)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-val warn">50% / 45%</div>
        <div class="kpi-label"><strong>Finance &amp; Banking (50%)</strong> and <strong>Gov &amp; Academia (45%)</strong> lag behind — HNDL exposed today</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-val warn">405,600+ BTC</div>
        <div class="kpi-label">Audited live in reused exchange cold wallets (Grade D) + <code>vitalik.eth</code> caught as EIP-7702 EOA</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-val">100% → 0%</div>
        <div class="kpi-label">Single-endpoint breach miss rate: naive L1/L2/L3 dashboards miss 100%, PQ-Audit Minimax catches 100%</div>
      </div>
    </div>

    <h2 class="section-title">Continuous Protection &amp; SME Compliance Plans</h2>
    <div class="pricing-grid">
      <div class="price-card">
        <div>
          <div style="font-size:0.8rem; color:#94a3b8; font-weight:700;">PUBLIC SELF-CHECK</div>
          <div class="price-tag">\$0 <span>forever</span></div>
          <ul class="price-list">
            <li>✓ Unlimited read-only BTC/ETH/SOL &amp; HTTPS single scans</li>
            <li>✓ Instant A–F Grade + Plain-English Migration Plan</li>
            <li>✓ Shareable 𝕏 Survival Card + Single-Target Compliance PDF</li>
            <li>✓ Open-source MIT Python CLI (<code>pip install pqaudit</code>)</li>
          </ul>
        </div>
        <a class="cta-link cta-ghost" href="${cfg.GUMROAD_SUBSCRIBE_URL}" target="_blank" rel="noopener">Get Free BIP-360 &amp; NIST Alerts</a>
      </div>

      <div class="price-card featured">
        <div>
          <div style="font-size:0.8rem; color:#34d399; font-weight:700;">PRO HOLDER &amp; BUILDER PASS</div>
          <div class="price-tag">\$29 <span>/ month</span></div>
          <ul class="price-list">
            <li>✓ Weekly automated monitoring for up to 25 wallets &amp; domains</li>
            <li>✓ Instant alerts on address reuse, EIP-7702 &amp; TLS drift</li>
            <li>✓ Full WallStreetDebug Pro Suite access (PQ + Proof-CI + Q-DSR + EvolveGuard)</li>
            <li>✓ Priority UTXO zero-leakage migration verification</li>
          </ul>
        </div>
        <a class="cta-link cta-green" href="${cfg.STRIPE_PRO_MONTHLY_URL}" target="_blank" rel="noopener">Activate Pro Pass (\$29/mo via Stripe)</a>
      </div>

      <div class="price-card">
        <div>
          <div style="font-size:0.8rem; color:#60a5fa; font-weight:700;">SME, TREASURY &amp; AGENCY DESK</div>
          <div class="price-tag">\$199 <span>/ month</span></div>
          <ul class="price-list">
            <li>✓ Full-estate minimax TLS edge + origin + subdomain audits</li>
            <li>✓ Board-ready NIST IR 8547 (2030/2035) PDF compliance dossiers</li>
            <li>✓ Multi-treasury BTC/ETH/SOL exposure &amp; ECDSA nonce monitoring</li>
            <li>✓ Dedicated API quota &amp; custom CI/CD compliance gate</li>
          </ul>
        </div>
        <a class="cta-link cta-blue" href="${cfg.STRIPE_DESK_MONTHLY_URL}" target="_blank" rel="noopener">Launch SME Desk (\$199/mo via Stripe)</a>
      </div>
    </div>

    <div class="cert-box">
      <strong>Formal Verification Certificate (Layer 1 — Standalone Lean 4.36.0):</strong>
      Every exposure monotonicity invariant, field-general ECDSA nonce-reuse identity (<code>s1 ± s2</code>), dimension-free minimax IFF score,
      full-wallet UTXO migration check, authority inheritance rule, and assumption-free Fréchet hybrid KEM bound is machine-checked in
      <code>lean/PQAuditCore.lean</code> (<strong>35/35 public theorems</strong>, <code>0 sorry</code>, <code>-DwarningAsError=true</code>,
      standard kernel axioms only, dual-agent audited; SHA-256 <code>ece453e90a305b33...</code>).
      <a href="${cfg.PAGES_URL}" target="_blank" rel="noopener">Read Preprint &amp; Figures →</a>
    </div>

    <footer>
      <div>PQ-Audit v${cfg.APP_VERSION} · Built by <a href="${cfg.ORCID_URL}" target="_blank" rel="noopener">Fabien Pierret</a> (ORCID 0009-0001-1223-2170) · <a href="${cfg.HUB_URL}" target="_blank" rel="noopener">WallStreetDebug Hub</a> · <a href="${cfg.GITHUB_REPO_URL}" target="_blank" rel="noopener">GitHub (MIT)</a> · <a href="https://x.com/SiliconDeskHQ" target="_blank" rel="noopener">@SiliconDeskHQ</a></div>
      <div>100% Read-Only · Never Enter Private Keys · <a href="/api/health">API Health</a> · <a href="/llms.txt">llms.txt</a></div>
    </footer>
  </div>
  <script type="module" src="/app.js"></script>
</body>
</html>`;
}
