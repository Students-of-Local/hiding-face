"""Local protocol workbench UI for Hiding Face (127.0.0.1 only, zero external assets).

Distinct obsidian-and-parchment local console for inspecting the operator's own
local node, running live TRACE Act policy simulations, generating EIP-681
crypto quotes for Rainbow/EVM wallets, and auditing the zero-PII receipt chain.
"""

from __future__ import annotations

import json
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from hidingface.arsi import ArsiTaskBoard
from hidingface.attestation import ReceiptLedger, TrustedIssuerRegistry
from hidingface.catalog import ModelTrustRegistry, detect_quant_tag
from hidingface.compute import ComputeMeshRegistry
from hidingface.crypto import (
    post_quantum_native_available,
    supported_hash_algorithms,
    supported_signature_algorithms,
)
from hidingface.payments import DEFAULT_USDC_CONTRACTS, PricingSchedule
from hidingface.policy import (
    DEFAULT_POLICY_NAME,
    PolicyRulepack,
    evaluate_manifest,
    evaluate_metadata,
    list_bundled_policies,
    load_policy,
)
from hidingface.reputation import PseudonymLeaderboard
from hidingface.store import ModelStore
from hidingface.types import ModelMetadata, TransferAction
from hidingface.vcs import HidingFaceVCS

DONATION_EVM_ADDRESS = "0x243eeB1ae280044bcAA675185f1907477dfFd6a5"

INLINE_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="38" height="38" '
    'role="img" aria-label="Hiding Face logo">'
    '<ellipse cx="128" cy="129" rx="93" ry="98" fill="#F5C542" stroke="#161B26" stroke-width="13"/>'
    '<path fill="none" stroke="#161B26" stroke-width="11" stroke-linecap="round" d="M96 184C112 197 146 196 164 180"/>'
    '<path fill="none" stroke="#161B26" stroke-width="6.5" stroke-linecap="round" d="M138 100L158 96"/>'
    '<ellipse cx="149" cy="119" rx="10" ry="11.5" fill="#161B26"/>'
    '<circle cx="146" cy="115" r="3.5" fill="#FFFFFF"/>'
    '<path d="M37 172C23 158 22 142 34 129L43 114C50 104 62 113 55 123L48 132L80 99C87 91 98 102 90 109L64 135'
    'L95 105C102 97 112 106 104 114L74 145L101 117C109 110 118 119 111 127L82 156L103 134C111 127 119 135 112 143'
    'L80 175C67 187 51 187 37 172Z '
    'M219 172C233 158 234 142 222 129L214 115C207 105 195 114 202 124L208 132L182 95C175 87 163 95 170 103'
    'L192 133L168 100C161 91 150 100 157 108L186 143C189 148 186 152 180 152L143 135C133 132 128 145 137 148'
    'L177 161L145 152C135 148 131 160 140 164L176 177C192 185 207 184 219 172Z" '
    'fill="#F5C542" stroke="#161B26" stroke-width="7.5" stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def _render_html() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Hiding Face Local Protocol Workbench</title>
<style>
  :root {{
    --bg: #F3EFE6;
    --surface: #FCFBF8;
    --ink: #161B26;
    --muted: #50596B;
    --border: #D6D0C2;
    --gold: #F5C542;
    --gold-ink: #8A5A00;
    --obsidian: #161B26;
    --obsidian-line: #283145;
    --dark-ink: #F5F7FA;
    --dark-muted: #A9B4C7;
    --ok: #15663C;
    --warn: #9E3314;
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
    outline: 2px solid var(--gold);
    outline-offset: 2px;
  }}
  .container {{
    max-width: 1120px;
    margin: 0 auto;
    padding: 0 24px;
  }}
  header {{
    background: var(--obsidian);
    color: var(--dark-ink);
    border-bottom: 4px solid var(--gold);
  }}
  .header-inner {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    min-height: 68px;
  }}
  .brand {{
    display: inline-flex;
    align-items: center;
    gap: 12px;
    text-decoration: none;
    color: var(--dark-ink);
    font-weight: 700;
    font-size: 20px;
    letter-spacing: -0.01em;
    min-height: 44px;
    white-space: nowrap;
  }}
  nav {{
    display: flex;
    align-items: center;
    gap: 20px;
  }}
  .nav-tab {{
    background: transparent;
    border: 0;
    border-bottom: 2px solid transparent;
    color: var(--dark-muted);
    cursor: pointer;
    min-height: 44px;
    padding: 8px 4px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .nav-tab[aria-selected="true"] {{
    color: var(--gold);
    border-bottom-color: var(--gold);
  }}
  .hero {{
    padding: 40px 0 32px;
  }}
  .hero-grid {{
    display: grid;
    grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr);
    gap: 32px;
    align-items: start;
  }}
  .hero-grid > * {{ min-width: 0; }}
  h1 {{
    margin: 0 0 12px;
    font-size: clamp(32px, 4vw, 48px);
    line-height: 1.08;
    letter-spacing: -0.025em;
  }}
  h2 {{
    margin: 0 0 12px;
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
    gap: 20px;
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
    overflow-wrap: anywhere;
  }}
  .panel {{
    padding: 0 0 48px;
  }}
  .panel[hidden] {{ display: none; }}
  .subnote {{
    margin: 0 0 20px;
    color: var(--muted);
    font-size: 14px;
  }}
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
  .tier-covered {{ color: var(--gold-ink); font-weight: 700; }}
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
  .uri-out {{
    font-size: 14px;
    font-weight: 600;
    overflow-wrap: anywhere;
    margin: 0 0 12px;
  }}
  .dark-band {{
    background: var(--obsidian);
    color: var(--dark-ink);
    padding: 0;
  }}
  .dark-inner {{
    padding: 48px 24px;
  }}
  .dark-band p {{
    color: var(--dark-muted);
    max-width: 68ch;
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
    color: var(--gold);
  }}
  .arch-item p {{
    margin: 0;
    font-size: 15px;
  }}
  .donate-row {{
    margin-top: 32px;
    padding-top: 24px;
    border-top: 1px solid var(--obsidian-line);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }}
  .donate-addr {{
    color: var(--dark-ink);
    font-weight: 600;
    overflow-wrap: anywhere;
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
  .legal-note {{
    margin: 24px 0 0;
    padding-top: 16px;
    border-top: 1px solid var(--obsidian-line);
    font-size: 13px;
    color: var(--dark-muted);
  }}
  .empty {{
    color: var(--muted);
    margin: 0;
  }}
  @media (max-width: 860px) {{
    .hero-grid {{ grid-template-columns: minmax(0, 1fr); }}
  }}
  @media (max-width: 640px) {{
    .container {{ padding: 0 16px; }}
    .header-inner {{ flex-wrap: wrap; gap: 6px; padding: 8px 0; }}
    .brand {{ font-size: 16px; gap: 8px; }}
    .brand svg {{ width: 28px; height: 28px; flex-shrink: 0; }}
    nav {{ width: 100%; justify-content: space-between; gap: 4px; }}
    .nav-tab {{ font-size: 13px; padding: 8px 2px; }}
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
    <nav role="tablist" aria-label="Workbench sections">
      <button class="nav-tab" role="tab" id="tab-models" aria-selected="true" aria-controls="panel-models">Node</button>
      <button class="nav-tab" role="tab" id="tab-policy" aria-selected="false" aria-controls="panel-policy">Policy</button>
      <button class="nav-tab" role="tab" id="tab-quote" aria-selected="false" aria-controls="panel-quote">402 Quote</button>
      <button class="nav-tab" role="tab" id="tab-mesh" aria-selected="false" aria-controls="panel-mesh">Mesh</button>
      <button class="nav-tab" role="tab" id="tab-ledger" aria-selected="false" aria-controls="panel-ledger">Receipts</button>
    </nav>
  </div>
</header>

<main id="top">
  <section class="hero">
    <div class="container hero-grid">
      <div>
        <h1>Local-first P2P protocol. Zero hosted models.</h1>
        <p class="lead">Hiding Face is self-hosted open-source software running strictly on your machine. Verify Merkle artifacts, classify against adaptive TRACE rulepacks, and settle peer inference directly via EIP-681 crypto with zero PII.</p>
        <div class="hero-actions">
          <button class="btn-primary" id="btn-open-policy" type="button">Test policy rulepack</button>
          <button class="btn-secondary" id="btn-open-quote" type="button">Build 402 wallet quote</button>
        </div>
      </div>
      <div class="card" aria-label="Local node summary">
        <div class="facts">
          <div>
            <p class="fact-label">Active policy</p>
            <div class="fact-value" id="stat-policy">Loading...</div>
          </div>
          <div>
            <p class="fact-label">Local manifests</p>
            <div class="fact-value" id="stat-models">0</div>
          </div>
          <div>
            <p class="fact-label">Hosted centrally</p>
            <div class="fact-value">0 (software only)</div>
          </div>
          <div>
            <p class="fact-label">Receipt chain</p>
            <div class="fact-value" id="stat-chain">Intact</div>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-models" role="tabpanel" aria-labelledby="tab-models">
    <div class="container">
      <div class="card">
        <h2>Operator local store (127.0.0.1 only)</h2>
        <p class="subnote">Shows only SHA-256 Merkle manifests indexed on this computer. Hiding Face operates no central hub and hosts zero weights.</p>
        <div id="models-content"><p class="empty">Loading local store...</p></div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-policy" role="tabpanel" aria-labelledby="tab-policy" hidden>
    <div class="container">
      <div class="card">
        <h2>Adaptive TRACE Act policy simulator</h2>
        <p class="subnote">Test how declarative JSON rulepacks classify any local artifact without transmitting metadata over the network.</p>
        <form id="policy-form">
          <div class="form-grid">
            <div>
              <label for="f-policy">Policy rulepack</label>
              <select id="f-policy" name="policy"></select>
            </div>
            <div>
              <label for="f-model">Artifact identifier</label>
              <input id="f-model" name="model_id" value="local/custom-artifact-7b" required>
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
                <option value="">General local artifact</option>
                <option value="frontier_dual_use">frontier_dual_use</option>
                <option value="offensive_cyber">offensive_cyber</option>
                <option value="autonomous_agent">autonomous_agent</option>
              </select>
            </div>
            <div>
              <label for="f-action">Operation direction</label>
              <select id="f-action" name="action">
                <option value="download">Inbound verification</option>
                <option value="upload">Outbound indexing</option>
              </select>
            </div>
          </div>
          <button class="btn-secondary" type="submit">Run compliance check</button>
        </form>
        <hr>
        <div id="policy-result" aria-live="polite">
          <p class="empty">Submit metadata to preview compliance tier and attestation requirement.</p>
        </div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-quote" role="tabpanel" aria-labelledby="tab-quote" hidden>
    <div class="container">
      <div class="card">
        <h2>HTTP 402 peer inference quote builder (EIP-681)</h2>
        <p class="subnote">Generate a direct wallet payment URI compatible with Rainbow Wallet, MetaMask, Rabby, and Coinbase Wallet. Zero middlemen or custodians.</p>
        <form id="quote-form">
          <div class="form-grid">
            <div>
              <label for="q-recipient">Provider EVM address</label>
              <input id="q-recipient" value="{DONATION_EVM_ADDRESS}" required>
            </div>
            <div>
              <label for="q-asset">Settlement asset</label>
              <select id="q-asset">
                <option value="USDC">USDC (ERC-20, 6 decimals)</option>
                <option value="ETH">ETH (native, wei)</option>
              </select>
            </div>
            <div>
              <label for="q-chain">EVM network</label>
              <select id="q-chain">
                <option value="8453">Base (8453)</option>
                <option value="1">Ethereum Mainnet (1)</option>
                <option value="42161">Arbitrum One (42161)</option>
                <option value="10">Optimism (10)</option>
                <option value="137">Polygon PoS (137)</option>
              </select>
            </div>
            <div>
              <label for="q-rate">Atomic units per 1k tokens</label>
              <input id="q-rate" type="number" min="1" value="50000" required>
            </div>
            <div>
              <label for="q-tokens">Requested max tokens</label>
              <input id="q-tokens" type="number" min="1" max="32768" value="512" required>
            </div>
          </div>
          <button class="btn-secondary" type="submit">Generate EIP-681 URI</button>
        </form>
        <hr>
        <div id="quote-result" aria-live="polite">
          <p class="empty">Build a quote to preview the exact EIP-681 payment URI and atomic amount.</p>
        </div>
      </div>
    </div>
  </section>

  <section class="panel" id="panel-mesh" role="tabpanel" aria-labelledby="tab-mesh" hidden>
    <div class="container">
      <div class="card">
        <h2>Decentralized VCS, Compute Mesh, and P-vs-NP ARSI Board</h2>
        <p class="subnote">Live state of this node's GitHub-independent VCS quorum, bounded GPU/LoRA compute slices, pseudonymous seeder leaderboard, and autonomous ARSI task board.</p>
        <div id="mesh-content"><p class="empty">Loading decentralized mesh state...</p></div>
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
      <h2>Extensible software protocol, zero central infrastructure</h2>
      <p>Hiding Face publishes open-source Python code only. Operators control their own hardware, policy files, inference backends, and EVM settlement keys.</p>
      <div class="arch-grid">
        <div class="arch-item">
          <h3>Merkle &amp; post-quantum crypto</h3>
          <p>Every chunk is verified against a domain-separated Merkle root (SHA-256 through SHA3-512) with native NIST FIPS 204 ML-DSA-65 and hybrid Ed25519+ML-DSA-65 signatures.</p>
        </div>
        <div class="arch-item">
          <h3>Blinded attestations</h3>
          <p>Regulated models require an off-band attestation token with a fresh salted commitment and fail-closed revocation checks. Peers never see names, emails, or government IDs.</p>
        </div>
        <div class="arch-item">
          <h3>Peer crypto settlement</h3>
          <p>Serve local llama-server, Ollama, or vLLM backends over HTTP 402 with EIP-681 wallet URIs, on-chain JSON-RPC verification, and replay protection.</p>
        </div>
      </div>
      <div class="donate-row" aria-label="Voluntary donations for framework legal maintenance">
        <div>
          <p style="margin: 0 0 4px;">Voluntary donations strictly for legal maintenance and open-source upkeep of the Hiding Face framework (no hosted models or services; ETH, USDC, Base, Arbitrum, Optimism, Polygon)</p>
          <span class="donate-addr" id="donate-addr">{DONATION_EVM_ADDRESS}</span>
        </div>
        <div class="hero-actions">
          <button class="btn-dark-outline" id="btn-copy-donate" type="button">Copy address</button>
          <a class="btn-dark-outline" href="ethereum:{DONATION_EVM_ADDRESS}">Open in wallet</a>
        </div>
      </div>
      <p class="legal-note">Independent open-source project by Students of Local (MIT License). Hiding Face hosts zero models, collects zero telemetry, and is not affiliated with, endorsed by, or sponsored by Hugging Face, Inc. or any third party.</p>
    </div>
  </section>
</main>

<script>
const tabs = Array.from(document.querySelectorAll('.nav-tab'));
const panels = {{
  'tab-models': document.getElementById('panel-models'),
  'tab-policy': document.getElementById('panel-policy'),
  'tab-quote': document.getElementById('panel-quote'),
  'tab-mesh': document.getElementById('panel-mesh'),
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
document.getElementById('btn-open-quote').addEventListener('click', () => activateTab('tab-quote'));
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
    mBox.innerHTML = '<p class="empty">No local manifests indexed on this machine yet. Index a local safe file with <code>hidingface publish ./artifact.gguf --id local/demo --origin US --params 7</code>.</p>';
  }} else {{
    const rows = data.models.map(m => `
      <tr>
        <td><strong>${{esc(m.model_id)}}</strong><br><small>${{esc(m.version)}} · ${{esc(m.origin_country)}} · ${{esc(m.quant_tag)}}</small></td>
        <td><span class="tier-${{esc(m.tier)}}">${{esc(m.tier.toUpperCase())}}</span><br><small>${{esc(m.trust_tier)}}</small></td>
        <td>${{m.attestation_required ? 'Blinded CAT required' : 'Open local verification'}}</td>
        <td>${{esc(m.total_chunks)}} chunks · ${{esc(m.total_bytes)}} B</td>
        <td><code>${{esc(m.merkle_root.slice(0, 16))}}...</code></td>
      </tr>
    `).join('');
    mBox.innerHTML = `<table><thead><tr><th>Local artifact</th><th>Policy tier</th><th>Gate</th><th>Chunks</th><th>Merkle root</th></tr></thead><tbody>${{rows}}</tbody></table>`;
  }}

  const meshBox = document.getElementById('mesh-content');
  if (meshBox && data.mesh) {{
    const vcsTxt = data.mesh.vcs.initialized
      ? `Head <code>${{esc(data.mesh.vcs.head.slice(0, 16))}}...</code> · ${{esc(data.mesh.vcs.commits)}} verified commits · quorum ${{esc(data.mesh.vcs.quorum_threshold)}}`
      : 'Not initialized locally (run decentralized VCS init or sync from a peer)';
    meshBox.innerHTML = `
      <div class="facts">
        <div><p class="fact-label">Decentralized VCS</p><div class="fact-value" style="font-size:15px;">${{vcsTxt}}</div></div>
        <div><p class="fact-label">Compute &amp; LoRA slices</p><div class="fact-value">${{esc(data.mesh.compute_offers)}} offers · ${{esc(data.mesh.compute_jobs)}} jobs</div></div>
        <div><p class="fact-label">ARSI P-vs-NP tasks</p><div class="fact-value">${{esc(data.mesh.arsi_tasks)}} tasks</div></div>
        <div><p class="fact-label">Pseudonymous seeders</p><div class="fact-value">${{esc(data.mesh.leaderboard_count)}} active masks</div></div>
      </div>
    `;
  }}

  document.getElementById('chain-summary').textContent = data.receipt_chain.message;
  const lBox = document.getElementById('ledger-content');
  if (data.receipts.length === 0) {{
    lBox.innerHTML = '<p class="empty">No compliance receipts recorded yet. Open-tier operations write zero receipts.</p>';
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
    lBox.innerHTML = `<table><thead><tr><th>Receipt</th><th>Artifact</th><th>Action</th><th>Outcome</th><th>Blinded commitment</th></tr></thead><tbody>${{rows}}</tbody></table>`;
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

document.getElementById('quote-form').addEventListener('submit', async (ev) => {{
  ev.preventDefault();
  const payload = {{
    recipient_address: document.getElementById('q-recipient').value.trim(),
    asset: document.getElementById('q-asset').value,
    chain_id: parseInt(document.getElementById('q-chain').value, 10),
    price_per_1k_tokens_atomic: parseInt(document.getElementById('q-rate').value, 10),
    max_tokens: parseInt(document.getElementById('q-tokens').value, 10),
  }};
  const res = await fetch('/api/quote-preview', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify(payload),
  }});
  const out = await res.json();
  const el = document.getElementById('quote-result');
  if (!res.ok) {{
    el.innerHTML = `<p class="tier-blocked">${{esc(out.error || 'Quote failed')}}</p>`;
    return;
  }}
  el.innerHTML = `
    <p><strong>Amount:</strong> ${{esc(out.amount_atomic)}} atomic ${{esc(out.asset)}} on chain ${{esc(out.chain_id)}}</p>
    <p class="uri-out"><code>${{esc(out.eip681_uri)}}</code></p>
    <div class="hero-actions">
      <a class="btn-secondary" href="${{esc(out.eip681_uri)}}">Open EIP-681 in wallet</a>
    </div>
  `;
}});

loadOverview();
</script>
</body>
</html>
"""


class LocalConsoleServer:
    """Thread-safe local HTTP server for the Hiding Face workbench (127.0.0.1 only)."""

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
        vcs = HidingFaceVCS(self.store.state_dir / "vcs")
        mesh_reg = ComputeMeshRegistry(self.store.state_dir / "compute_mesh.json")
        arsi_board = ArsiTaskBoard(self.store.state_dir / "arsi_tasks.json")
        lb = PseudonymLeaderboard(self.store.state_dir / "leaderboard.json")
        trust_reg = ModelTrustRegistry(self.store.state_dir / "model_trust.json")

        models_out = []
        for m in self.store.list_manifests():
            decision = evaluate_manifest(m, self.policy, TransferAction.DOWNLOAD)
            trec = trust_reg.get_record(m.merkle_root)
            models_out.append(
                {
                    "model_id": m.metadata.model_id,
                    "version": m.metadata.version,
                    "origin_country": m.metadata.origin_country,
                    "quant_tag": detect_quant_tag(m),
                    "trust_tier": trec.tier.value,
                    "trust_score": trec.trust_score,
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
            "capabilities": {
                "hash_algorithms": list(supported_hash_algorithms()),
                "signature_algorithms": list(supported_signature_algorithms()),
                "post_quantum_native": post_quantum_native_available(),
            },
            "mesh": {
                "vcs": {
                    "initialized": vcs.is_initialized(),
                    "head": vcs.head if vcs.is_initialized() else "",
                    "commits": len(vcs.list_commits()) if vcs.is_initialized() else 0,
                    "quorum_threshold": vcs.governance.quorum_threshold if vcs.is_initialized() else 0,
                },
                "compute_offers": len(mesh_reg.list_offers()),
                "compute_jobs": len(mesh_reg.list_jobs()),
                "arsi_tasks": len(arsi_board.list_tasks()),
                "leaderboard_count": len(lb.ranked(limit=50)),
            },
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
                self.send_header("Referrer-Policy", "no-referrer")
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
                if path not in ("/api/evaluate", "/api/quote-preview"):
                    self._write(HTTPStatus.NOT_FOUND, b'{"error":"NOT_FOUND"}', "application/json")
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 16384:
                        raise ValueError("Request body must be between 1 and 16384 bytes.")
                    data = json.loads(self.rfile.read(length).decode("utf-8"))

                    if path == "/api/evaluate":
                        pol = load_policy(str(data.get("policy", console.policy_name)))
                        meta = ModelMetadata(
                            model_id=str(data.get("model_id", "local/artifact")),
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
                        return

                    sched = PricingSchedule(
                        recipient_address=str(data["recipient_address"]),
                        asset=str(data.get("asset", "USDC")),
                        chain_id=int(data.get("chain_id", 8453)),
                        price_per_1k_tokens_atomic=int(data.get("price_per_1k_tokens_atomic", 50_000)),
                    )
                    max_tok = int(data.get("max_tokens", 512))
                    amount = sched.quote_amount_atomic(max_tok)
                    contract = sched.resolved_token_contract
                    if sched.asset.upper() == "ETH" or not contract:
                        uri = f"ethereum:{sched.recipient_address}@{sched.chain_id}?value={amount}"
                    else:
                        uri = (
                            f"ethereum:{contract}@{sched.chain_id}/transfer"
                            f"?address={sched.recipient_address}&uint256={amount}"
                        )
                    body = json.dumps(
                        {
                            "asset": sched.asset.upper(),
                            "chain_id": sched.chain_id,
                            "amount_atomic": amount,
                            "token_contract": contract or DEFAULT_USDC_CONTRACTS.get(sched.chain_id, ""),
                            "eip681_uri": uri,
                        },
                        sort_keys=True,
                    ).encode("utf-8")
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
