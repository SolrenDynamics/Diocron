/**
 * Diocron Standalone Report Exporter
 * Builds a clean, self-contained HTML Change-Control Audit Report or JSON inventory
 * completely offline in the browser.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.DiocronExport = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function escHtml(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function redactString(str) {
    if (!str) return '';
    return String(str)
      .replace(/\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._$-]+/g, '\\\\[REDACTED-HOST]\\[SHARE]')
      .replace(/\b[A-Za-z]:\\[^\s"'<>]+/g, '[REDACTED-PATH]')
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED-EMAIL]')
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '[REDACTED-IP]');
  }

  function sanitizeAnalysis(analysis, redact) {
    if (!redact) return analysis;
    return {
      ...analysis,
      filesAnalyzed: analysis.filesAnalyzed.map((_, i) => `export-file-${i + 1}`),
      jobs: analysis.jobs.map((j, idx) => ({
        ...j,
        name: `Job #${idx + 1} (${j.source})`,
        group: j.group ? 'Redacted Group' : '',
        sourceFile: 'redacted',
        triggers: j.triggers.map((t) => ({ ...t, detail: redactString(t.detail) })),
        tasks: j.tasks.map((tk, kIdx) => ({
          ...tk,
          name: `Step ${kIdx + 1}`,
          rawType: redactString(tk.rawType),
        })),
        notes: j.notes.map(redactString),
        hazards: j.hazards.map(redactString),
      })),
    };
  }

  function buildStandaloneHtmlReport(rawAnalysis, redact) {
    const data = sanitizeAnalysis(rawAnalysis, redact);
    const s = data.summary;

    const statusBadge = (status) => {
      const label =
        status === 'ready'
          ? 'Ready (v1.0 Native)'
          : status === 'partial'
            ? 'Needs Wrapper / Config'
            : 'Manual Review';
      const cls = status === 'ready' ? 'ready' : status === 'partial' ? 'partial' : 'manual';
      return `<span class="pill ${cls}">${label}</span>`;
    };

    const jobRows = data.jobs
      .map((j) => {
        const trigHtml = j.triggers.map((t) => `<code>${escHtml(t.category)}</code>`).join(' ');
        const taskHtml = j.tasks.map((t) => `<code>${escHtml(t.category)}</code>`).join(' ');
        const notesHtml = j.notes.length
          ? `<ul>${j.notes.map((n) => `<li>${escHtml(n)}</li>`).join('')}</ul>`
          : '<span class="muted">Direct native mapping</span>';
        return `<tr>
          <td><strong>${escHtml(j.name)}</strong><div class="sub">${escHtml(j.group)} · ${j.enabled ? 'Active' : 'Disabled'}</div></td>
          <td>${statusBadge(j.readiness)}</td>
          <td>${trigHtml}</td>
          <td>${taskHtml}</td>
          <td>${notesHtml}</td>
        </tr>`;
      })
      .join('\n');

    const hazardHtml = data.hazards.length
      ? `<h2>Detected Migration Hazards</h2><ul>${data.hazards
          .map((h) => `<li><strong>[${h.severity.toUpperCase()} · ${h.count} job(s)]</strong> ${escHtml(h.message)}</li>`)
          .join('')}</ul>`
      : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Diocron Migration Readiness Report — ${escHtml(data.sourceLabel)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #11161d; background: #f6f7f9; margin: 0; padding: 32px 24px; line-height: 1.5; }
  .wrap { max-width: 1080px; margin: 0 auto; background: #fff; border: 1px solid #d8dee6; border-radius: 8px; padding: 28px 32px; }
  h1 { margin: 0 0 6px; font-size: 24px; }
  h2 { margin: 26px 0 10px; font-size: 16px; border-bottom: 1px solid #dde2ea; padding-bottom: 6px; }
  .meta { font-family: monospace; font-size: 12px; color: #5c6878; margin-bottom: 20px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #dde2ea; border-radius: 6px; padding: 12px; background: #f8f9fb; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; color: #5c6878; font-family: monospace; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid #dde2ea; padding: 9px 10px; text-align: left; vertical-align: top; }
  th { background: #edf0f4; font-family: monospace; font-size: 11px; text-transform: uppercase; }
  .sub { font-size: 11.5px; color: #5c6878; font-family: monospace; margin-top: 2px; }
  .muted { color: #5c6878; }
  code { font-family: monospace; font-size: 11px; background: #eef1f5; padding: 2px 5px; border-radius: 3px; display: inline-block; margin: 1px 2px 1px 0; }
  .pill { font-family: monospace; font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 3px; white-space: nowrap; }
  .pill.ready { background: #e7f6ed; color: #146c3a; }
  .pill.partial { background: #fef4e6; color: #9a4b06; }
  .pill.manual { background: #fdecec; color: #9f1d22; }
  ul { margin: 0; padding-left: 18px; }
  .footer { margin-top: 24px; font-size: 12px; color: #5c6878; border-top: 1px solid #dde2ea; padding-top: 12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Diocron Migration Readiness Audit</h1>
  <div class="meta">Source: ${escHtml(data.sourceLabel)} · Generated: ${escHtml(data.generatedAt)} · Privacy Mode: ${redact ? 'Redacted (Zero Hostnames/Names)' : 'Full Local Inventory'}</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Readiness Score</div><div class="val">${s.readinessScore}%</div></div>
    <div class="kpi"><div class="lbl">Total Jobs</div><div class="val">${s.totalJobs}</div></div>
    <div class="kpi"><div class="lbl">Native v1.0 Ready</div><div class="val" style="color:#146c3a">${s.readyJobs}</div></div>
    <div class="kpi"><div class="lbl">Wrapper / Config</div><div class="val" style="color:#9a4b06">${s.partialJobs}</div></div>
    <div class="kpi"><div class="lbl">Manual Review</div><div class="val" style="color:#9f1d22">${s.manualJobs}</div></div>
    <div class="kpi"><div class="lbl">AD/Credential Refs</div><div class="val">${s.credentialReferences}</div></div>
  </div>
  ${hazardHtml}
  <h2>Job-by-Job Migration Matrix (${data.jobs.length} Jobs)</h2>
  <table>
    <thead>
      <tr><th>Job</th><th>Readiness</th><th>Triggers</th><th>Tasks</th><th>Migration Notes</th></tr>
    </thead>
    <tbody>
      ${jobRows}
    </tbody>
  </table>
  <div class="footer">Generated 100% client-side offline by Diocron Migration Analyzer (Solren Dynamics). Zero data was uploaded to any server.</div>
</div>
</body>
</html>`;
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return {
    sanitizeAnalysis,
    buildStandaloneHtmlReport,
    triggerDownload,
  };
});
