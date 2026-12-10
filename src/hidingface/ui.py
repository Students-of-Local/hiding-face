"""Local web console for Hiding Face (127.0.0.1 only, zero external assets).

Provides a clean local dashboard to inspect stored models, run live TRACE Act
policy evaluations across adaptive rulepacks, and audit the zero-PII hash-chained
compliance receipt ledger.
"""

from __future__ import annotations

import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hidingface.attestation import ReceiptLedger, TrustedIssuerRegistry
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    PolicyRulepack,
    evaluate_manifest,
    evaluate_metadata,
    list_bundled_policies,
    load_policy,
)
from hidingface.store import ModelStore
from hidingface.types import ModelMetadata, TransferAction

DONATION_EVM_ADDRESS = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5"

INLINE_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="38" height="38" '
    'role="img" aria-label="Hiding Face logo">'
    '<circle cx="128" cy="128" r="98" fill="#FFD21E" stroke="#F08B00" stroke-width="16"/>'
    '<circle cx="64" cy="178" r="11" fill="#FFA21A"/>'
    '<circle cx="192" cy="178" r="11" fill="#FFA21A"/>'
    '<path fill="#252936" d="M88 174C105 184 151 184 168 174C165 203 149 216 128 216C107 216 91 203 88 174Z"/>'
    '<path fill="#F43F5E" d="M109 205C115 194 123 194 128 200C133 194 141 194 147 205C139 213 117 213 109 205Z"/>'
    '<circle cx="90" cy="82" r="13" fill="#252936"/>'
    '<circle cx="94" cy="77" r="4.5" fill="#FFFFFF"/>'
    '<ellipse cx="70" cy="142" rx="39" ry="33" fill="#F08B00"/>'
    '<path d="M70 142L40 95 M70 142L57 81 M70 142L107 98" fill="none" stroke="#F08B00" stroke-width="38" stroke-linecap="round"/>'
    '<ellipse cx="70" cy="142" rx="31" ry="25" fill="#FFD21E"/>'
    '<path d="M70 142L40 95 M70 142L57 81 M70 142L107 98" fill="none" stroke="#FFD21E" stroke-width="22" stroke-linecap="round"/>'
    '<path d="M63 125L54 101" fill="none" stroke="#F08B00" stroke-width="7" stroke-linecap="round"/>'
    '<ellipse cx="186" cy="142" rx="39" ry="33" fill="#F08B00"/>'
    '<path d="M186 142L162 87 M186 142L186 78 M186 142L209 91" fill="none" stroke="#F08B00" stroke-width="38" stroke-linecap="round"/>'
    '<ellipse cx="186" cy="142" rx="31" ry="25" fill="#FFD21E"/>'
    '<path d="M186 142L162 87 M186 142L186 78 M186 142L209 91" fill="none" stroke="#FFD21E" stroke-width="22" stroke-linecap="round"/>'
    '<path d="M182 124L176 97 M190 124L195 99" fill="none" stroke="#F08B00" stroke-width="7" stroke-linecap="round"/>'
    "</svg>"
)


def _render_html() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Hiding Face Local Console</title>
<style>
  :root {{
    --bg: #F6F4EE;
    --surface: #FFFFFF;
    --ink: #111622;
    --muted: #525B6C;
    --border: #D9D5CA;
    --accent: #D98E00;
    --accent-bg: #F2A900;
    --dark-band: #111622;
    --dark-ink: #F4F6FA;
    --dark-muted: #A9B4C7;
    --ok: #166534;
    --warn: #9A3412;
    --radius-sm: 8px;
    --radius-md: 12px;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: "Liberation Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 16px;
    line-height: 1.5;
    font-variant-numeric: tabular-nums;
  }}
  button, input, select, textarea {{ font: inherit; }}
  a {{ color: var(--ink); }}
  :focus-visible {{
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }}
  .container {{
    max-width: 1120px;
    margin: 0 auto;
    padding: 0 24px;
  }}
  header {{
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }}
  .header-inner {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    min-height: 64px;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 12px;
    text-decoration: none;
    font-weight: 700;
    font-size: 20px;
    letter-spacing: -0.01em;
    min-height: 44px;
  }}
  nav {{
    display: flex;
    align-items: center;
    gap: 16px;
  }}
  .nav-tab {{
    background: transparent;
    border: 0;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    cursor: pointer;
    min-height: 44px;
    padding: 8px 4px;
    font-weight: 600;
  }}
  .nav-tab[aria-selected="true"] {{
    color: var(--ink);
    border-bottom-color: var(--ink);
  }}
  .hero {{
    padding: 40px 0 32px;
  }}
  .hero-grid {{
    display: grid;
    grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr);
    gap: 32px;
    align-items: start;
  }}
  .hero-grid > * {{ min-width: 0; }}
  @media (max-width: 860px) {{
    .hero-grid {{ grid-template-columns: minmax(0, 1fr); }}
  }}
  h1 {{
    margin: 0 0 12px;
    font-size: clamp(32px, 4vw, 48px);
    line-height: 1.1;
    letter-spacing: -0.02em;
  }}
  h2 {{
    margin: 0 0 16px;
    font-size: 24px;
    line-height: 1.25;
  }}
  .lead {{
    margin: 0 0 24px;
    color: var(--muted);
    max-width: 58ch;
  }}
  .hero-actions {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
  }}
  .btn-primary {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: 44px;
    padding: 0 20px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--ink);
    background: var(--ink);
    color: #FFFFFF;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
  }}
  .btn-secondary {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: 44px;
    padding: 0 20px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: transparent;
    color: var(--ink);
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 24px;
    min-width: 0;
  }}
  .facts {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin: 0;
  }}
  .fact-label {{
    font-size: 13px;
    color: var(--muted);
    margin: 0 0 4px;
  }}
  .fact-value {{
    font-size: 20px;
    font-weight: 700;
    margin: 0;
    word-break: break-word;
  }}
  .panel {{
    padding: 0 0 48px;
  }}
  .panel[hidden] {{ display: none; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    text-align: left;
  }}
  th, td {{
    padding: 12px 12px 12px 0;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    font-size: 13px;
    color: var(--muted);
    font-weight: 600;
  }}
  .tier-open {{ color: var(--ok); font-weight: 700; }}
  .tier-covered {{ color: var(--accent); font-weight: 700; }}
  .tier-blocked {{ color: var(--warn); font-weight: 700; }}
  .form-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
    gap: 16px;
    margin-bottom: 20px;
  }}
  label {{
    display: block;
    font-size: 14px;
    font-weight: 600;
    margin-bottom: 4px;
  }}
  input, select {{
    width: 100%;
    min-height: 44px;
    padding: 8px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--ink);
    font-size: 16px;
  }}
  hr {{
    border: 0;
    border-top: 1px solid var(--border);
    margin: 24px 0;
  }}
  .dark-band {{
    background: var(--dark-band);
    color: var(--dark-ink);
    padding: 0;
  }}
  .dark-inner {{
    padding: 48px 24px;
  }}
  .dark-band p {{
    color: var(--dark-muted);
    max-width: 65ch;
  }}
  .arch-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr));
    gap: 24px;
    margin-top: 24px;
  }}
  .arch-item h3 {{
    margin: 0 0 8px;
    font-size: 18px;
    color: var(--accent-bg);
  }}
  .arch-item p {{
    margin: 0;
    font-size: 15px;
  }}
  .donate-row {{
    margin-top: 32px;
    padding-top: 24px;
    border-top: 1px solid #263044;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }}
  .donate-addr {{
    color: var(--dark-ink);
    font-weight: 600;
    word-break: break-all;
  }}
  .btn-dark-outline {{
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: 44px;
    padding: 0 16px;
    border-radius: var(--radius-sm);
    border: 1px solid #4A5670;
    background: transparent;
    color: var(--dark-ink);
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
  }}
  .empty {{
    color: var(--muted);
    margin: 0;
  }}
  @media (max-width: 640px) {{
    .container {{ padding: 0 16px; }}
    .header-inner {{ gap: 8px; }}
    .brand {{ font-size: 16px; gap: 8px; white-space: nowrap; }}
    .brand svg {{ width: 28px; height: 28px; flex-shrink: 0; }}
    nav {{ gap: 8px; }}
    .nav-tab {{ font-size: 14px; padding: 8px 2px; white-space: nowrap; }}
    .facts {{ grid-template-columns: minmax(0, 1fr); }}
    .hero-actions .btn-primary,
    .hero-actions .btn-secondary {{ width: 100%; }}
    table, thead, tbody, tr, th, td {{ display: block; }}
    thead {{ display: none; }}
    tr {{ padding: 12px 0; border-bottom: 1px solid var(--border); }}
    td {{ border: 0; padding: 4px 0; overflow-wrap: anywhere; }}
  }}
</style>
</head>
<body>
<header>
  <div class="container header-inner">
    <a class="brand" href="#top">
      {INLINE_LOGO_SVG}
      <span>Hiding Face</span>
    </a>
    <nav role="tablist" aria-label="Console sections">
      <button class="nav-tab" role="tab" id="tab-models" aria-selected="true" aria-controls="panel-models">Models</button>
      <button class="nav-tab" role="tab" id="tab-policy" aria-selected="false" aria-controls="panel-policy">Policy check</button>
      <button class="nav-tab" role="tab" id="tab-ledger" aria-selected="false" aria-controls="panel-ledger">Receipts</button>
    </nav>
  </div>
</header>

<main id="top">
  <section class="hero">
    <div class="container hero-grid">
      <div>
        <h1>Private P2P weights. Lawful compliance.</h1>
        <p class="lead">Hiding Face verifies every model chunk by SHA-256 Merkle root and gates regulated transfers with zero-PII Ed25519 attestations. Peers never see your name, email, or ID.</p>
        <div class="hero-actions">
          <button class="btn-primary" id="btn-open-policy" type="button">Evaluate a model</button>
          <button class="btn-secondary" id="btn-refresh" type="button">Refresh node state</button>
        </div>
      </div>
      <div class="card" aria-label="Local node summary">
        <div class="facts">
          <div>
            <p class="fact-label">Active policy</p>
            <div class="fact-value" id="stat-policy">Loading...</div>
          </div>
          <div>
            <p class="fact-label">Stored models</p>
            <div class="fact-value" id="stat-models">0</div>
          </div>
          <div>
            <p class="fact-label">Trusted issuers</p>
            <div class="fact-value" id="stat-issuers">0</div>
          </div>
          <div>
            <p class="fact-label">Receipt chain</p>
            <div class="fact-value" id="stat-chain">Verified</div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-models" role="tabpanel" aria-labelledby="tab-models">
    <div class="container">
      <div class="card">
        <h2>Local verified models</h2>
        <div id="models-content"><p class="empty">Loading local model store...</p></div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-policy" role="tabpanel" aria-labelledby="tab-policy" hidden>
    <div class="container">
      <div class="card">
        <h2>Adaptive TRACE Act policy simulator</h2>
        <form id="policy-form">
          <div class="form-grid">
            <div>
              <label for="f-policy">Policy rulepack</label>
              <select id="f-policy" name="policy"></select>
            </div>
            <div>
              <label for="f-model">Model identifier</label>
              <input id="f-model" name="model_id" value="local/qwen-community-7b" required>
            </div>
            <div>
              <label for="f-origin">Origin country (ISO-2)</label>
              <input id="f-origin" name="origin_country" value="US" maxlength="8" required>
            </div>
            <div>
              <label for="f-params">Parameters (billions)</label>
              <input id="f-params" name="parameters_billions" type="number" step="0.1" min="0" value="7.0" required>
            </div>
            <div>
              <label for="f-cat">Category tag (optional)</label>
              <select id="f-cat" name="category">
                <option value="">General local model</option>
                <option value="frontier_dual_use">frontier_dual_use</option>
                <option value="offensive_cyber">offensive_cyber</option>
                <option value="autonomous_agent">autonomous_agent</option>
              </select>
            </div>
            <div>
              <label for="f-action">Transfer direction</label>
              <select id="f-action" name="action">
                <option value="download">Download</option>
                <option value="upload">Upload</option>
              </select>
            </div>
          </div>
          <button class="btn-secondary" type="submit">Run compliance check</button>
        </form>
        <hr>
        <div id="policy-result" aria-live="polite">
          <p class="empty">Submit model metadata to classify tier and attestation requirements.</p>
        </div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-ledger" role="tabpanel" aria-labelledby="tab-ledger" hidden>
    <div class="container">
      <div class="card">
        <h2>Zero-PII compliance receipt ledger</h2>
        <p id="chain-summary" class="empty"></p>
        <hr>
        <div id="ledger-content"><p class="empty">Loading receipts...</p></div>
      </div>
    </div>
  </section>

  <section class="dark-band">
    <div class="container dark-inner">
      <h2>How Hiding Face protects privacy without breaking the law</h2>
      <p>The proposed TRACE Act (H.R. 11301) targets centralized hosting platforms for covered models. Hiding Face separates regulated identity checks from weight distribution using cryptographic attestations.</p>
      <div class="arch-grid">
        <div class="arch-item">
          <h3>Uncovered local models</h3>
          <p>Community models below statutory capability thresholds and outside covered jurisdictions move over P2P with zero account, zero KYC, and zero tracking.</p>
        </div>
        <div class="arch-item">
          <h3>Blinded covered transfers</h3>
          <p>Covered models require a short-lived Ed25519 Compliance Attestation Token carrying a fresh salted commitment. Peers verify compliance offline with zero PII.</p>
        </div>
        <div class="arch-item">
          <h3>Adaptive rulepacks</h3>
          <p>Swap one JSON policy file as Commerce Department rulemaking evolves. Fail-closed verification blocks pickle payloads and poisoned chunks automatically.</p>
        </div>
      </div>
      <div class="donate-row" aria-label="Support Hiding Face via crypto">
        <div>
          <p style="margin: 0 0 4px;">Support open development (ETH, USDC, Base, Arbitrum, Optimism, Polygon)</p>
          <span class="donate-addr" id="donate-addr">{DONATION_EVM_ADDRESS}</span>
        </div>
        <div class="hero-actions">
          <button class="btn-dark-outline" id="btn-copy-donate" type="button">Copy address</button>
          <a class="btn-dark-outline" href="ethereum:{DONATION_EVM_ADDRESS}">Open in wallet</a>
        </div>
      </div>
    </div>
  </section>
</main>

<script>
const tabs = Array.from(document.querySelectorAll('.nav-tab'));
const panels = {{
  'tab-models': document.getElementById('panel-models'),
  'tab-policy': document.getElementById('panel-policy'),
  'tab-ledger': document.getElementById('panel-ledger'),
}};

function activateTab(tabId) {{
  tabs.forEach(btn => {{
    const active = btn.id === tabId;
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    panels[btn.id].hidden = !active;
  }});
}}

tabs.forEach(btn => btn.addEventListener('click', () => activateTab(btn.id)));
document.getElementById('btn-open-policy').addEventListener('click', () => activateTab('tab-policy'));
document.getElementById('btn-refresh').addEventListener('click', loadOverview);
document.getElementById('btn-copy-donate').addEventListener('click', async () => {{
  const btn = document.getElementById('btn-copy-donate');
  const addr = document.getElementById('donate-addr').textContent.trim();
  try {{
    await navigator.clipboard.writeText(addr);
    btn.textContent = 'Copied';
    setTimeout(() => {{ btn.textContent = 'Copy address'; }}, 2000);
  }} catch (_err) {{
    btn.textContent = 'Select address to copy';
  }}
}});

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

async function loadOverview() {{
  const res = await fetch('/api/overview');
  const data = await res.json();

  document.getElementById('stat-policy').textContent = data.active_policy.policy_id;
  document.getElementById('stat-models').textContent = String(data.models.length);
  document.getElementById('stat-issuers').textContent = String(data.trusted_issuers.length);
  document.getElementById('stat-chain').textContent = data.receipt_chain.valid ? 'Intact' : 'Tampered';

  const sel = document.getElementById('f-policy');
  if (sel.options.length === 0) {{
    data.available_policies.forEach(name => {{
      const opt = document.createElement('option');
      opt.value = name;
      opt.textContent = name;
      if (name === data.active_policy_name) opt.selected = true;
      sel.appendChild(opt);
    }});
  }}

  const mBox = document.getElementById('models-content');
  if (data.models.length === 0) {{
    mBox.innerHTML = '<p class="empty">No models packed in this local store yet. Run <code>hidingface publish ./model.gguf --id local/demo --origin US --params 7</code>.</p>';
  }} else {{
    const rows = data.models.map(m => `
      <tr>
        <td><strong>${{esc(m.model_id)}}</strong><br><small>${{esc(m.version)}} · ${{esc(m.origin_country)}}</small></td>
        <td><span class="tier-${{esc(m.tier)}}">${{esc(m.tier.toUpperCase())}}</span></td>
        <td>${{m.attestation_required ? 'Attestation required' : 'Anonymous P2P'}}</td>
        <td>${{esc(m.total_chunks)}} chunks · ${{esc(m.total_bytes)}} B</td>
        <td><code>${{esc(m.merkle_root.slice(0, 16))}}...</code></td>
      </tr>
    `).join('');
    mBox.innerHTML = `<table><thead><tr><th>Model</th><th>Tier</th><th>Gate</th><th>Size</th><th>Merkle root</th></tr></thead><tbody>${{rows}}</tbody></table>`;
  }}

  document.getElementById('chain-summary').textContent = data.receipt_chain.message;
  const lBox = document.getElementById('ledger-content');
  if (data.receipts.length === 0) {{
    lBox.innerHTML = '<p class="empty">No compliance receipts recorded yet. Open-tier transfers require zero receipts.</p>';
  }} else {{
    const rows = data.receipts.map(r => `
      <tr>
        <td><code>${{esc(r.receipt_id)}}</code></td>
        <td>${{esc(r.model_id)}}</td>
        <td>${{esc(r.action)}}</td>
        <td><span class="tier-${{esc(r.tier)}}">${{esc(r.outcome)}}</span></td>
        <td><code>${{r.subject_commitment ? esc(r.subject_commitment.slice(0, 16)) + '...' : 'none (zero PII)'}}</code></td>
      </tr>
    `).join('');
    lBox.innerHTML = `<table><thead><tr><th>Receipt</th><th>Model</th><th>Action</th><th>Outcome</th><th>Blinded commitment</th></tr></thead><tbody>${{rows}}</tbody></table>`;
  }}
}}

document.getElementById('policy-form').addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  const payload = {{
    policy: document.getElementById('f-policy').value,
    model_id: document.getElementById('f-model').value,
    origin_country: document.getElementById('f-origin').value,
    parameters_billions: parseFloat(document.getElementById('f-params').value),
    categories: document.getElementById('f-cat').value ? [document.getElementById('f-cat').value] : [],
    action: document.getElementById('f-action').value,
  }};
  const res = await fetch('/api/evaluate', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify(payload),
  }});
  const out = await res.json();
  const el = document.getElementById('policy-result');
  if (!res.ok) {{
    el.innerHTML = `<p class="tier-blocked">${{esc(out.error || 'Evaluation failed')}}</p>`;
    return;
  }}
  const reasons = (out.reasons || []).map(r => `<li>${{esc(r)}}</li>`).join('');
  el.innerHTML = `
    <p><strong class="tier-${{esc(out.tier)}}">Tier: ${{esc(out.tier.toUpperCase())}}</strong> · Attestation required: <strong>${{out.attestation_required ? 'Yes (' + esc(out.minimum_assurance) + ')' : 'No'}}</strong> · Allowed: <strong>${{out.allowed ? 'Yes' : 'No'}}</strong></p>
    <ul>${{reasons}}</ul>
  `;
}});

loadOverview();
</script>
</body>
</html>
"""


class LocalConsoleServer:
    """Thread-safe local HTTP server for the Hiding Face dashboard (127.0.0.1 only)."""

    def __init__(
        self,
        store: ModelStore,
        policy_name: str = DEFAULT_POLICY_NAME,
        host: str = "127.0.0.1",
        port: int = 8768,
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Local console refuses non-loopback bind addresses for security.")
        self.store = store
        self.policy_name = policy_name
        self.policy: PolicyRulepack = load_policy(policy_name)
        self.host = host
        self.port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _build_overview(self) -> dict[str, Any]:
        registry = TrustedIssuerRegistry.load(self.store.state_dir / "trusted_issuers.json")
        ledger = ReceiptLedger(self.store.state_dir / "receipts.jsonl")
        valid_chain, chain_msg = ledger.verify_chain()

        models_out = []
        for m in self.store.list_manifests():
            decision = evaluate_manifest(m, self.policy, TransferAction.DOWNLOAD)
            models_out.append(
                {
                    "model_id": m.metadata.model_id,
                    "version": m.metadata.version,
                    "origin_country": m.metadata.origin_country,
                    "merkle_root": m.merkle_root,
                    "total_bytes": m.total_bytes,
                    "total_chunks": m.total_chunks,
                    "tier": decision.tier.value,
                    "attestation_required": decision.attestation_required,
                }
            )

        return {
            "active_policy_name": self.policy_name,
            "active_policy": self.policy.to_dict(),
            "available_policies": list_bundled_policies(),
            "models": models_out,
            "trusted_issuers": [k.to_dict() for k in registry.list_keys()],
            "receipt_chain": {"valid": valid_chain, "message": chain_msg},
            "receipts": [r.to_dict() for r in ledger.list_receipts(limit=50)],
        }

    def start(self) -> str:
        console = self
        html_bytes = _render_html().encode("utf-8")

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Never log request metadata/IPs to stderr

            def _write(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:",
                )
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path in ("/", "/index.html"):
                    self._write(HTTPStatus.OK, html_bytes, "text/html; charset=utf-8")
                    return
                if path in ("/favicon.svg", "/favicon.ico"):
                    self._write(HTTPStatus.OK, INLINE_LOGO_SVG.encode("utf-8"), "image/svg+xml")
                    return
                if path == "/api/overview":
                    body = json.dumps(console._build_overview(), sort_keys=True).encode("utf-8")
                    self._write(HTTPStatus.OK, body, "application/json")
                    return
                self._write(HTTPStatus.NOT_FOUND, b'{"error":"NOT_FOUND"}', "application/json")

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                if path != "/api/evaluate":
                    self._write(HTTPStatus.NOT_FOUND, b'{"error":"NOT_FOUND"}', "application/json")
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 16384:
                        raise ValueError("Request body must be between 1 and 16384 bytes.")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    pol = load_policy(str(data.get("policy", console.policy_name)))
                    meta = ModelMetadata(
                        model_id=str(data.get("model_id", "local/model")),
                        version="1.0.0",
                        license="Apache-2.0",
                        origin_country=str(data.get("origin_country", "")),
                        parameters_billions=float(data["parameters_billions"])
                        if data.get("parameters_billions") is not None
                        else None,
                        categories=tuple(str(c) for c in data.get("categories", [])),
                    )
                    action = TransferAction(str(data.get("action", "download")))
                    decision = evaluate_metadata(meta, pol, action=action)
                    body = json.dumps(decision.to_dict(), sort_keys=True).encode("utf-8")
                    self._write(HTTPStatus.OK, body, "application/json")
                except Exception as exc:
                    body = json.dumps({"error": str(exc)}).encode("utf-8")
                    self._write(HTTPStatus.BAD_REQUEST, body, "application/json")

        self._httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
