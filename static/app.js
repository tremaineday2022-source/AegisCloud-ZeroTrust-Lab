'use strict';

(function () {
  const state = {
    mode: 'hardened',
    engineFilter: 'all',
    scenarios: [],
    resultsById: new Map(),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
    return node;
  }

  async function api(path, opts) {
    const res = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...opts,
    });
    if (!res.ok) throw new Error(await res.text());
    return res.json();
  }

  function switchView(name) {
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
    const target = document.getElementById('view-' + name);
    if (target) target.classList.add('active');
    if (name === 'diffs') loadDiff('http_edge');
    if (name === 'audit') loadAudit();
  }

  function setMode(mode) {
    state.mode = mode;
    document.getElementById('modeHardened').classList.toggle('active', mode === 'hardened');
    document.getElementById('modeVulnerable').classList.toggle('active', mode === 'vulnerable');
    document.getElementById('kpiMode').textContent = mode.toUpperCase();
  }

  function renderScenarios() {
    const grid = document.getElementById('scenarioGrid');
    grid.replaceChildren();
    const visible = state.scenarios.filter((s) => state.engineFilter === 'all' || s.engine === state.engineFilter);
    for (const sc of visible) {
      const card = el('article', 'sc-card');
      const top = el('div', 'sc-top');
      top.appendChild(el('span', 'badge badge-live', 'Skill #' + sc.skill_id + ' · ' + sc.engine));
      const res = state.resultsById.get(sc.scenario_id);
      let badgeCls = sc.kind === 'attack' ? 'badge badge-warn' : 'badge badge-low';
      let badgeTxt = sc.kind.toUpperCase();
      if (res) {
        if (sc.kind === 'attack') {
          badgeCls = res.blocked ? 'badge badge-low' : 'badge badge-high';
          badgeTxt = res.blocked ? 'BLOCKED' : 'BYPASSED';
        } else {
          badgeCls = !res.blocked ? 'badge badge-low' : 'badge badge-high';
          badgeTxt = !res.blocked ? 'CLEAN (0% FP)' : 'FALSE POSITIVE';
        }
      }
      top.appendChild(el('span', badgeCls, badgeTxt));
      card.appendChild(top);
      card.appendChild(el('div', 'sc-title', sc.title));
      card.appendChild(el('p', 'sc-desc', sc.description));
      if (res && res.findings && res.findings.length > 0) {
        card.appendChild(el('div', 'mono-box', res.findings[0].rule_id + ': ' + res.findings[0].detail));
      }
      const btn = el('button', 'btn btn-ghost', 'Run in ' + state.mode);
      btn.type = 'button';
      btn.addEventListener('click', () => runOne(sc.scenario_id));
      card.appendChild(btn);
      grid.appendChild(card);
    }
  }

  function renderVisualizers(rows) {
    const iamRow = rows.find((r) => r.scenario.scenario_id === 'atk-066-iam-privesc');
    if (iamRow && iamRow.result.graph) {
      const g = iamRow.result.graph;
      const svg = document.getElementById('iamGraphSvg');
      svg.replaceChildren();
      const coords = new Map();
      const step = Math.max(150, Math.floor(540 / Math.max(1, g.nodes.length)));
      g.nodes.forEach((n, idx) => coords.set(n.id, { x: 80 + idx * step, y: idx % 2 === 0 ? 110 : 155 }));
      for (const e of g.edges) {
        const a = coords.get(e.source);
        const b = coords.get(e.target);
        if (!a || !b) continue;
        svg.appendChild(
          svgEl('line', {
            x1: a.x, y1: a.y, x2: b.x, y2: b.y,
            stroke: e.risky === 'true' ? '#F43F5E' : '#10B981',
            'stroke-width': e.risky === 'true' ? 3 : 2,
          }),
        );
      }
      for (const n of g.nodes) {
        const pt = coords.get(n.id);
        svg.appendChild(
          svgEl('circle', {
            cx: pt.x, cy: pt.y, r: 22,
            fill: n.is_admin ? '#4C121D' : '#1B1633',
            stroke: n.is_admin ? '#F43F5E' : '#A855F7',
            'stroke-width': 2,
          }),
        );
        const lbl = svgEl('text', { x: pt.x, y: pt.y + 42, fill: '#F5F3FF', 'font-size': 12, 'text-anchor': 'middle' });
        lbl.textContent = n.id;
        svg.appendChild(lbl);
      }
      const pathTxt = g.escalation_paths.length
        ? 'Detected escalation chain: ' + g.escalation_paths.map((p) => p.join(' -> ')).join(' | ')
        : 'No privilege escalation path detected.';
      document.getElementById('iamPathSummary').textContent = pathTxt;
    }

    const httpRow = rows.find((r) => r.scenario.scenario_id === 'atk-055-smuggle');
    if (httpRow && httpRow.result.visualizer) {
      document.getElementById('httpFrameBox').textContent = JSON.stringify(httpRow.result.visualizer, null, 2);
    }
  }

  async function runOne(id) {
    const data = await api('/api/run/' + encodeURIComponent(id), {
      method: 'POST',
      body: JSON.stringify({ mode: state.mode }),
    });
    state.resultsById.set(id, data.result);
    renderScenarios();
    await loadAudit();
  }

  async function runAll() {
    const data = await api('/api/run-all', {
      method: 'POST',
      body: JSON.stringify({ mode: state.mode }),
    });
    for (const r of data.rows) state.resultsById.set(r.scenario.scenario_id, r.result);
    const m = data.metrics;
    document.getElementById('kpiAttacks').textContent = m.attacks_blocked + ' / ' + m.attacks_total;
    document.getElementById('kpiBenign').textContent = m.benign_clean + ' / ' + m.benign_total;
    document.getElementById('kpiFpr').textContent = 'FPR: ' + (m.fpr * 100).toFixed(1) + '%';
    document.getElementById('kpiRecallCi').textContent =
      '95% Wilson CI: [' + (m.recall_wilson_95[0] * 100).toFixed(1) + '%, ' + (m.recall_wilson_95[1] * 100).toFixed(1) + '%]';
    renderScenarios();
    renderVisualizers(data.rows);
    await loadAudit();
  }

  async function loadDiff(mod) {
    document.querySelectorAll('#diffButtons .chip').forEach((c) => c.classList.toggle('active', c.dataset.diff === mod));
    const data = await api('/api/diff/' + encodeURIComponent(mod));
    document.getElementById('diffBox').textContent = data.diff;
  }

  async function loadAudit() {
    const data = await api('/api/audit');
    document.getElementById('kpiLedger').textContent = data.valid ? 'VERIFIED' : 'TAMPERED';
    document.getElementById('kpiLedgerCount').textContent = data.signed_tree_head.tree_size + ' signed entries';
    document.getElementById('sthBox').textContent = JSON.stringify(data.signed_tree_head, null, 2);
    const list = document.getElementById('auditList');
    list.replaceChildren();
    for (const e of data.entries.slice().reverse().slice(0, 15)) {
      list.appendChild(el('div', 'audit-row', '#' + e.seq + ' · ' + e.event + ' — ' + e.detail + ' (' + e.entry_hash.slice(0, 12) + ')'));
    }
  }

  async function runCustom() {
    const engine = document.getElementById('customEngine').value;
    const format = document.getElementById('customFormat').value;
    const content = document.getElementById('customInput').value;
    try {
      const data = await api('/api/audit/custom', {
        method: 'POST',
        body: JSON.stringify({ engine, format, content, mode: state.mode }),
      });
      document.getElementById('customOutput').textContent = JSON.stringify(data.result, null, 2);
      await loadAudit();
    } catch (err) {
      document.getElementById('customOutput').textContent = 'Error: ' + err.message;
    }
  }

  async function downloadExport(endpoint, filename) {
    const data = await api(endpoint, { method: 'POST' });
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  let activeDrillId = null;

  async function runMutator() {
    const engine = document.getElementById('mutatorEngine').value;
    const format = document.getElementById('mutatorFormat').value;
    const content = document.getElementById('mutatorInput').value;
    try {
      const data = await api('/api/redteam/mutate', {
        method: 'POST',
        body: JSON.stringify({ engine, format, content }),
      });
      const s = data.summary;
      document.getElementById('mutatorSummary').textContent =
        'Engine: ' + data.engine +
        ' | Variants: ' + s.variants_tested +
        ' | Vuln Exposed: ' + s.vulnerable_exposed +
        ' | Hardened Caught: ' + s.hardened_caught +
        ' | Bypasses Found: ' + s.bypasses_found +
        ' | Resilience: ' + (s.resilience_score * 100).toFixed(1) + '%';
      document.getElementById('mutatorPytest').textContent = data.generated_pytest;
      const list = document.getElementById('mutatorList');
      list.replaceChildren();
      for (const v of data.variants) {
        const card = el('article', 'sc-card');
        const top = el('div', 'sc-top');
        top.appendChild(el('span', 'badge badge-live', 'Skill #' + v.skill_target + ' · ' + v.variant_id));
        top.appendChild(
          el(
            'span',
            v.bypass_discovered ? 'badge badge-high' : 'badge badge-low',
            v.bypass_discovered ? 'BYPASS DISCOVERED' : 'HARDENED CAUGHT',
          ),
        );
        card.appendChild(top);
        card.appendChild(el('div', 'sc-title', v.technique));
        card.appendChild(el('p', 'sc-desc', 'Rules: ' + (v.rule_ids.length ? v.rule_ids.join(', ') : 'none') + ' · ' + v.hardened_summary));
        card.appendChild(el('pre', 'mono-box', v.payload_preview));
        list.appendChild(card);
      }
      await loadAudit();
    } catch (err) {
      document.getElementById('mutatorSummary').textContent = 'Error: ' + err.message;
    }
  }

  async function startDrill() {
    const engine = document.getElementById('drillEngine').value;
    const data = await api('/api/drill/start', {
      method: 'POST',
      body: JSON.stringify({ engine }),
    });
    activeDrillId = data.drill_id;
    document.getElementById('drillArtifact').textContent = data.raw_artifact;
    document.getElementById('drillResult').textContent = data.instructions;
    document.getElementById('drillStats').textContent =
      'Drills Completed: ' + data.session_stats.drills_completed +
      ' · Avg Score: ' + data.session_stats.average_score + '%';
    const skSel = document.getElementById('drillSkill');
    skSel.replaceChildren();
    for (const opt of data.skill_options) {
      const o = el('option', '', opt.label);
      o.value = String(opt.skill_id);
      skSel.appendChild(o);
    }
    const remSel = document.getElementById('drillRemediation');
    remSel.replaceChildren();
    for (const opt of data.remediation_options) {
      const o = el('option', '', opt.label);
      o.value = opt.key;
      remSel.appendChild(o);
    }
  }

  async function gradeDrill() {
    if (!activeDrillId) {
      document.getElementById('drillResult').textContent = 'Start a Blind Drill first.';
      return;
    }
    const verdict = document.getElementById('drillVerdict').value;
    const suspected_skill_id = Number(document.getElementById('drillSkill').value);
    const remediation_key = document.getElementById('drillRemediation').value;
    const data = await api('/api/drill/grade', {
      method: 'POST',
      body: JSON.stringify({ drill_id: activeDrillId, verdict, suspected_skill_id, remediation_key }),
    });
    activeDrillId = null;
    document.getElementById('drillStats').textContent =
      'Drills Completed: ' + data.session_stats.drills_completed +
      ' · Avg Score: ' + data.session_stats.average_score + '%';
    document.getElementById('drillResult').textContent = JSON.stringify(data, null, 2);
    await loadAudit();
  }

  let lastEnterpriseReport = null;

  function downloadTextFile(text, filename, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function loadSampleSarif() {
    const data = await api('/api/enterprise/sample-sarif');
    document.getElementById('sarifInput').value = JSON.stringify(data.sarif_documents, null, 2);
    await ingestEnterpriseSarif();
  }

  async function ingestEnterpriseSarif() {
    const raw = document.getElementById('sarifInput').value.trim();
    if (!raw) {
      document.getElementById('sarifSummary').textContent = 'Paste a SARIF 2.1.0 or OWASP ZAP JSON document first.';
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      let data;
      if (!Array.isArray(parsed) && parsed && Array.isArray(parsed.site)) {
        data = await api('/api/enterprise/ingest-zap', {
          method: 'POST',
          body: JSON.stringify({ zap_report: parsed, include_local_results: false }),
        });
      } else {
        const docs = Array.isArray(parsed) ? parsed : [parsed];
        data = await api('/api/enterprise/ingest-sarif', {
          method: 'POST',
          body: JSON.stringify({ sarif_documents: docs, include_local_results: false }),
        });
      }
      lastEnterpriseReport = data;
      document.getElementById('sarifSummary').textContent = data.markdown_report;
      const list = document.getElementById('sarifFindingsList');
      list.replaceChildren();
      for (const f of data.findings || []) {
        const card = el('article', 'sc-card');
        const top = el('div', 'sc-top');
        top.appendChild(el('span', 'badge badge-live', f.vrt_category + ' · ' + f.cwe_id));
        top.appendChild(el('span', f.severity === 'critical' || f.severity === 'high' ? 'badge badge-high' : 'badge badge-warn', f.severity.toUpperCase()));
        card.appendChild(top);
        card.appendChild(el('div', 'sc-title', f.title));
        card.appendChild(el('p', 'sc-desc', f.location + ' — ' + f.remediation_summary));
        list.appendChild(card);
      }
      await loadAudit();
    } catch (err) {
      document.getElementById('sarifSummary').textContent = 'Error: ' + err.message;
    }
  }

  const COMMANDS = [
    { label: 'Run All 38 Scenarios', action: () => runAll() },
    { label: 'Switch to Hardened Mode', action: () => { setMode('hardened'); runAll(); } },
    { label: 'Switch to Vulnerable Mode', action: () => { setMode('vulnerable'); runAll(); } },
    { label: 'Open IAM Graph & HTTP Smuggling Visualizer', action: () => switchView('visualizers') },
    { label: 'Open Paste Your Own Config Auditor', action: () => switchView('custom') },
    { label: 'Open Red-Team Evasion Mutator & Bypass Lab', action: () => switchView('mutator') },
    { label: 'Start Blind Purple-Team Triage Drill', action: () => { switchView('drill'); startDrill(); } },
    { label: 'Open Enterprise Multi-Tool SARIF Hub', action: () => switchView('enterprise') },
    { label: 'Open Vulnerable vs. Hardened Diffs', action: () => switchView('diffs') },
    { label: 'Open Ed25519 Audit Ledger', action: () => switchView('audit') },
  ];

  function openPalette() {
    const dlg = document.getElementById('cmdDialog');
    const inp = document.getElementById('cmdSearch');
    inp.value = '';
    renderCommands('');
    dlg.showModal();
    inp.focus();
  }

  function renderCommands(q) {
    const res = document.getElementById('cmdResults');
    res.replaceChildren();
    const ql = q.trim().toLowerCase();
    for (const c of COMMANDS.filter((x) => !ql || x.label.toLowerCase().includes(ql))) {
      const btn = el('button', 'cmd-item', c.label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        document.getElementById('cmdDialog').close();
        c.action();
      });
      res.appendChild(btn);
    }
  }

  async function init() {
    document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
    document.querySelectorAll('#view-scoreboard .chip').forEach((c) =>
      c.addEventListener('click', () => {
        state.engineFilter = c.dataset.engine;
        document.querySelectorAll('#view-scoreboard .chip').forEach((x) => x.classList.toggle('active', x === c));
        renderScenarios();
      }),
    );
    document.querySelectorAll('#diffButtons .chip').forEach((c) => c.addEventListener('click', () => loadDiff(c.dataset.diff)));
    document.getElementById('modeHardened').addEventListener('click', () => setMode('hardened'));
    document.getElementById('modeVulnerable').addEventListener('click', () => setMode('vulnerable'));
    document.getElementById('runAllBtn').addEventListener('click', () => runAll());
    document.getElementById('runCustomBtn').addEventListener('click', () => runCustom());
    document.getElementById('runMutatorBtn').addEventListener('click', () => runMutator());
    document.getElementById('startDrillBtn').addEventListener('click', () => startDrill());
    document.getElementById('gradeDrillBtn').addEventListener('click', () => gradeDrill());
    document.getElementById('loadSampleSarifBtn').addEventListener('click', () => loadSampleSarif());
    document.getElementById('ingestSarifBtn').addEventListener('click', () => ingestEnterpriseSarif());
    document.getElementById('dlExecMdBtn').addEventListener('click', () => {
      if (lastEnterpriseReport) downloadTextFile(lastEnterpriseReport.markdown_report, 'aegis-executive-report.md', 'text/markdown');
    });
    document.getElementById('dlFindingV1Btn').addEventListener('click', () => {
      if (lastEnterpriseReport) downloadTextFile(JSON.stringify(lastEnterpriseReport, null, 2), 'aegis-findings.v1.json', 'application/json');
    });
    document.getElementById('exportBundleBtn').addEventListener('click', () => downloadExport('/api/export/aegis-bundle', 'aegis-cloud-bundle.v1.json'));
    document.getElementById('exportSarifBtn').addEventListener('click', () => downloadExport('/api/export/sarif', 'aegis-cloud.sarif.json'));
    document.getElementById('cmdPaletteBtn').addEventListener('click', openPalette);
    document.getElementById('cmdSearch').addEventListener('input', (e) => renderCommands(e.target.value));
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openPalette();
      }
    });

    const data = await api('/api/scenarios');
    state.scenarios = data.scenarios;
    renderScenarios();
    await runAll();
  }

  window.addEventListener('DOMContentLoaded', () => { init().catch(console.error); });
})();
