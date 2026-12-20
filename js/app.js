/**
 * Diocron Phase 0 Interactive Controller
 * Handles file/ZIP drops, sample loading, readiness dashboard,
 * VisualCron Jan 1, 2027 Renewal Savings Calculator, and Waitlist submission.
 */
(function () {
  'use strict';

  // Web3Forms public client-side form identifier (routes Early Access leads to SolrenDynamics@gmail.com)
  const WEB3FORMS_ACCESS_KEY = '6151f682-fb3d-4a1a-9ec8-d0a9632f158e';
  const WAITLIST_ENDPOINT = '';
  const SUPPORT_EMAIL = 'SolrenDynamics@gmail.com';

  // Verified VisualCron Jan 1, 2027 renewal pricing (SparkDynamic Nov 24, 2026 notice)
  const VC_EDITIONS = {
    essentials: { label: 'VisualCron Essentials', price2027: 3499, perServer: true },
    advanced: { label: 'VisualCron Advanced', price2027: 5269, perServer: true },
    pro: { label: 'VisualCron Pro', price2027: 7029, perServer: true },
    legacy_maint: { label: 'VisualCron Legacy Pro Maintenance', price2027: 3469, perServer: true },
    site: { label: 'VisualCron Site License', price2027: 20999, perServer: false },
  };

  let currentAnalysis = null;
  let activeFilter = 'all';
  let searchQuery = '';

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showNotice(msg, kind) {
    const el = $('analyzer-notice');
    if (!msg) {
      el.className = 'notice-banner';
      el.textContent = '';
      return;
    }
    el.className = `notice-banner is-visible ${kind === 'error' ? 'is-error' : 'is-warning'}`;
    el.textContent = msg;
  }

  /* ========================================================================
     1. File, Folder & ZIP Ingestion (100% Client-Side)
     ======================================================================== */
  function isSecretFilename(filePath) {
    const base = (filePath || '').split(/[\\/]/).pop().toLowerCase();
    return (
      base.includes('credential') ||
      base.includes('connection') ||
      base.includes('certificate') ||
      base.includes('pgp') ||
      base.includes('ssh') ||
      base.includes('license')
    );
  }

  function isSupportedFilename(filePath) {
    const lower = (filePath || '').toLowerCase();
    return (
      lower.endsWith('.zip') ||
      lower.endsWith('.xml') ||
      lower.endsWith('.tsk') ||
      lower.endsWith('.cron') ||
      lower.endsWith('.txt') ||
      lower.split(/[\\/]/).pop() === 'crontab'
    );
  }

  function readDirectoryEntries(dirReader) {
    return new Promise((resolve, reject) => {
      const all = [];
      const readBatch = () => {
        dirReader.readEntries((batch) => {
          if (!batch || batch.length === 0) resolve(all);
          else {
            all.push(...batch);
            readBatch();
          }
        }, reject);
      };
      readBatch();
    });
  }

  async function collectDroppedFiles(dataTransfer) {
    if (!dataTransfer) return [];
    const items = dataTransfer.items ? Array.from(dataTransfer.items) : [];
    const hasEntries = items.some((it) => typeof it.webkitGetAsEntry === 'function');
    if (!hasEntries) {
      return dataTransfer.files ? Array.from(dataTransfer.files) : [];
    }

    const outFiles = [];
    const walkEntry = async (entry) => {
      if (!entry) return;
      if (entry.isFile) {
        const file = await new Promise((res, rej) => entry.file(res, rej));
        outFiles.push(file);
      } else if (entry.isDirectory) {
        const children = await readDirectoryEntries(entry.createReader());
        for (const child of children) {
          await walkEntry(child);
        }
      }
    };

    for (const item of items) {
      const entry = item.webkitGetAsEntry();
      if (entry) await walkEntry(entry);
    }
    return outFiles;
  }

  async function ingestFileList(fileList) {
    showNotice('', '');
    const inputs = [];
    const warnings = [];
    let directIgnoredSecrets = 0;

    for (const file of Array.from(fileList)) {
      const displayName = file.webkitRelativePath || file.name;
      const lower = displayName.toLowerCase();

      if (!isSupportedFilename(displayName)) continue;

      if (!lower.endsWith('.zip') && isSecretFilename(displayName)) {
        directIgnoredSecrets++;
        continue;
      }

      try {
        const buffer = await file.arrayBuffer();
        if (lower.endsWith('.zip')) {
          const entries = await window.DiocronZip.extractZip(buffer);
          const relevant = entries.filter((e) => {
            if (e.encrypted) return false;
            return isSupportedFilename(e.name) && !e.name.toLowerCase().endsWith('.zip');
          });

          let ignoredSecrets = 0;
          for (const entry of relevant) {
            if (isSecretFilename(entry.name)) {
              ignoredSecrets++;
              continue;
            }
            inputs.push({ name: entry.name, text: entry.text() });
          }
          if (ignoredSecrets > 0) {
            warnings.push(
              `Skipped ${ignoredSecrets} credential/connection/key file(s) inside ${file.name} — only job definitions were parsed.`
            );
          }
        } else {
          const text = window.DiocronZip.decodeTextBuffer(buffer);
          inputs.push({ name: displayName, text });
        }
      } catch (err) {
        showNotice(`Could not read ${file.name}: ${err.message}`, 'error');
        return;
      }
    }

    if (directIgnoredSecrets > 0) {
      warnings.push(
        `Skipped ${directIgnoredSecrets} credential/connection/key file(s) for privacy — only job definitions were parsed.`
      );
    }

    if (inputs.length === 0) {
      showNotice(
        'No readable VisualCron (.zip / jobs.xml), Windows Task Scheduler (.xml), RoboTask (.tsk), or Crontab files found in your selection.',
        'error'
      );
      return;
    }

    runAnalysis(inputs, warnings);
  }

  function runAnalysis(inputs, warnings) {
    try {
      const report = window.DiocronParsers.parseMultipleInputs(inputs);
      currentAnalysis = report;
      activeFilter = 'all';
      searchQuery = '';
      const searchInput = $('job-search');
      if (searchInput) searchInput.value = '';

      const allNotices = [...(warnings || [])];
      if (report.companionFiles && report.companionFiles.length > 0) {
        allNotices.push(
          `Also detected VisualCron companion config(s): ${report.companionFiles.slice(0, 6).join(', ')}.`
        );
      }
      if (report.parseErrors && report.parseErrors.length > 0) {
        allNotices.push(
          `Could not parse ${report.parseErrors.length} file(s): ${report.parseErrors.slice(0, 2).join('; ')}`
        );
      }
      if (report.skippedFiles && report.skippedFiles.length > 0) {
        allNotices.push(
          `Skipped ${report.skippedFiles.length} non-scheduler file(s): ${report.skippedFiles.slice(0, 4).join(', ')}`
        );
      }

      if (allNotices.length > 0) {
        showNotice(allNotices.join(' '), 'warning');
      } else {
        showNotice('', '');
      }

      renderReport(report);
      syncTelemetryToWaitlist(report);

      const shell = $('results-shell');
      shell.classList.add('is-visible');
      shell.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } catch (err) {
      showNotice(err.message, 'error');
    }
  }

  /* ========================================================================
     2. Render Readiness Report
     ======================================================================== */
  function renderReport(report) {
    const s = report.summary;
    $('results-source-title').textContent = `${report.sourceLabel} — Migration Readiness Report`;
    $('results-source-meta').textContent =
      `${report.filesAnalyzed.length} ${report.filesAnalyzed.length === 1 ? 'file' : 'files'} parsed locally · ${s.totalJobs} ${s.totalJobs === 1 ? 'job' : 'jobs'} (${s.activeJobs} active, ${s.inactiveJobs} disabled) · ${s.totalTasks} ${s.totalTasks === 1 ? 'step' : 'steps'} · Zero bytes uploaded`;

    // KPI Strip
    $('kpi-score').textContent = `${s.readinessScore}%`;
    $('kpi-score').className = `kpi-value ${s.readinessScore >= 75 ? 'ready' : s.readinessScore >= 45 ? 'partial' : 'manual'}`;
    $('kpi-total').textContent = String(s.totalJobs);
    $('kpi-total-sub').textContent = `${s.totalTasks} total task steps`;
    $('kpi-ready').textContent = String(s.readyJobs);
    $('kpi-partial').textContent = String(s.partialJobs);
    $('kpi-manual').textContent = String(s.manualJobs);
    $('kpi-creds').textContent = String(s.credentialReferences);

    // Readiness Bar
    const total = Math.max(1, s.totalJobs);
    const pReady = ((s.readyJobs / total) * 100).toFixed(1);
    const pPartial = ((s.partialJobs / total) * 100).toFixed(1);
    const pManual = ((s.manualJobs / total) * 100).toFixed(1);

    $('seg-ready').style.width = `${pReady}%`;
    $('seg-partial').style.width = `${pPartial}%`;
    $('seg-manual').style.width = `${pManual}%`;
    $('readiness-pct-label').textContent = `${pReady}% native v1.0 · ${pPartial}% wrapper/config · ${pManual}% manual`;

    // Frequency Bars
    renderFreqList('trigger-freq-list', report.triggers);
    renderFreqList('task-freq-list', report.tasks);

    // Hazards
    const hazEl = $('hazard-list');
    if (report.hazards.length === 0) {
      hazEl.innerHTML = '';
      hazEl.style.display = 'none';
    } else {
      hazEl.style.display = 'flex';
      hazEl.innerHTML = report.hazards
        .map(
          (h) => `
          <div class="hazard-item ${h.severity === 'critical' ? 'is-critical' : ''}">
            <span class="hazard-badge">${h.severity === 'critical' ? 'Critical' : 'Check'} · ${h.count}×</span>
            <span>${esc(h.message)}</span>
          </div>`
        )
        .join('');
    }

    // Update filter tab counts
    document.querySelectorAll('.filter-tab').forEach((btn) => {
      const f = btn.dataset.filter;
      btn.classList.toggle('is-active', f === activeFilter);
      if (f === 'all') btn.textContent = `All (${s.totalJobs})`;
      if (f === 'ready') btn.textContent = `Ready (${s.readyJobs})`;
      if (f === 'partial') btn.textContent = `Wrapper (${s.partialJobs})`;
      if (f === 'manual') btn.textContent = `Manual (${s.manualJobs})`;
    });

    renderJobTable(report);
  }

  function renderFreqList(containerId, items) {
    const el = $(containerId);
    if (!items || items.length === 0) {
      el.innerHTML = '<div class="field-hint">None detected</div>';
      return;
    }
    const max = Math.max(1, ...items.map((i) => i.count));
    el.innerHTML = items
      .slice(0, 10)
      .map((item) => {
        const pct = Math.max(6, Math.round((item.count / max) * 100));
        return `
        <div class="freq-row">
          <span class="freq-name" title="${esc(item.name)}">${esc(item.name)}</span>
          <div class="freq-bar-track"><div class="freq-bar-fill ${item.status}" style="width:${pct}%"></div></div>
          <span class="freq-count">${item.count}</span>
        </div>`;
      })
      .join('');
  }

  function renderJobTable(report) {
    const tbody = $('job-table-body');
    const q = searchQuery.trim().toLowerCase();

    const filtered = report.jobs.filter((j) => {
      if (activeFilter !== 'all' && j.readiness !== activeFilter) return false;
      if (!q) return true;
      const hay = `${j.name} ${j.group} ${j.triggers.map((t) => t.category).join(' ')} ${j.tasks.map((t) => t.category).join(' ')}`.toLowerCase();
      return hay.includes(q);
    });

    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;color:var(--ink-muted);padding:20px;">No jobs match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .map((j) => {
        const statusLabel =
          j.readiness === 'ready'
            ? 'Ready (v1.0)'
            : j.readiness === 'partial'
              ? 'Wrapper / Config'
              : 'Manual Review';

        const trigChips = j.triggers
          .map(
            (t) =>
              `<span class="chip ${t.status === 'manual' ? 'is-gap' : t.status === 'partial' ? 'is-partial' : ''}" title="${esc(t.detail)}">${esc(t.category)}</span>`
          )
          .join('');

        const taskChips = j.tasks
          .map(
            (tk) =>
              `<span class="chip ${tk.status === 'manual' ? 'is-gap' : tk.status === 'partial' ? 'is-partial' : ''}" title="${esc(tk.name)}">${esc(tk.category)}</span>`
          )
          .join('');

        const notesHtml =
          j.notes.length > 0
            ? `<ul class="notes-list">${j.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>`
            : `<span style="color:var(--status-ready);font-size:12.5px;">Direct native mapping in Diocron v1.0</span>`;

        return `<tr>
          <td>
            <div class="job-name-cell">${esc(j.name)}</div>
            <div class="job-group-sub">${esc(j.group)} · ${j.enabled ? 'Active' : 'Disabled'}${j.credentialsCount ? ` · ${j.credentialsCount} AD/Cred ref` : ''}</div>
          </td>
          <td><span class="status-pill ${j.readiness}">${statusLabel}</span></td>
          <td><div class="chip-list">${trigChips}</div></td>
          <td><div class="chip-list">${taskChips}</div></td>
          <td>${notesHtml}</td>
        </tr>`;
      })
      .join('');
  }

  function syncTelemetryToWaitlist(report) {
    const summaryText = window.DiocronParsers.buildRedactedSummary(report);
    const preview = $('telemetry-preview');
    const hidden = $('wl-telemetry');
    if (preview) preview.textContent = summaryText;
    if (hidden) hidden.value = summaryText;

    const srcSelect = $('wl-current-scheduler');
    if (srcSelect) {
      if (report.sourceLabel.includes('VisualCron')) srcSelect.value = 'VisualCron';
      else if (report.sourceLabel.includes('Windows Task Scheduler')) srcSelect.value = 'Windows Task Scheduler';
      else if (report.sourceLabel.includes('RoboTask')) srcSelect.value = 'RoboTask';
      else if (report.sourceLabel.includes('Crontab')) srcSelect.value = 'Crontab';
    }
  }

  /* ========================================================================
     3. VisualCron Jan 1, 2027 Renewal Savings Calculator
     ======================================================================== */
  function recommendDiocronTier(prodServers) {
    if (prodServers <= 1) return { name: 'Single Server (1 Prod + 1 Non-Prod)', price: 249 };
    if (prodServers <= 3) return { name: 'Pro Pack (3 Prod + 3 Non-Prod)', price: 499 };
    if (prodServers <= 10) return { name: 'Business Pack (Up to 10 Servers)', price: 999 };
    return { name: 'Site License (Unlimited Servers)', price: 1999 };
  }

  function fmtUsd(amount) {
    return '$' + Math.round(amount).toLocaleString('en-US');
  }

  function updateCalculator() {
    const editionKey = $('calc-edition').value;
    const servers = Math.max(1, Math.min(200, parseInt($('calc-servers').value, 10) || 1));
    const includeMaint = $('calc-maint').checked;
    const ed = VC_EDITIONS[editionKey] || VC_EDITIONS.pro;

    const vcYr1 = ed.perServer ? ed.price2027 * servers : ed.price2027;
    // Assume modest 5%/yr vendor inflation for Years 2 & 3 (matching Jan 2027 +5–6.5% hike)
    const vcYr2 = vcYr1 * 1.05;
    const vcYr3 = vcYr2 * 1.05;
    const vcTotal3Yr = vcYr1 + vcYr2 + vcYr3;

    const tier = recommendDiocronTier(servers);
    const dioYr1 = tier.price;
    const dioMaint = includeMaint ? Math.round(tier.price * 0.4) : 0;
    const dioTotal3Yr = dioYr1 + dioMaint * 2;

    const savings3Yr = Math.max(0, vcTotal3Yr - dioTotal3Yr);
    const pctSaved = vcTotal3Yr > 0 ? Math.round((savings3Yr / vcTotal3Yr) * 100) : 0;

    $('calc-savings-headline').textContent = fmtUsd(savings3Yr);
    $('calc-savings-pct').textContent = `${pctSaved}% 3-year savings · Recommended: ${tier.name}`;

    $('tco-vc-label').textContent = `${ed.label}${ed.perServer ? ` × ${servers}` : ''}`;
    $('tco-vc-y1').textContent = fmtUsd(vcYr1);
    $('tco-vc-y2').textContent = fmtUsd(vcYr2);
    $('tco-vc-y3').textContent = fmtUsd(vcYr3);
    $('tco-vc-total').textContent = fmtUsd(vcTotal3Yr);

    $('tco-dio-label').textContent = `Diocron ${tier.name.split('(')[0].trim()} (Perpetual)`;
    $('tco-dio-y1').textContent = fmtUsd(dioYr1);
    $('tco-dio-y2').textContent = includeMaint ? fmtUsd(dioMaint) : '$0 (Perpetual)';
    $('tco-dio-y3').textContent = includeMaint ? fmtUsd(dioMaint) : '$0 (Perpetual)';
    $('tco-dio-total').textContent = fmtUsd(dioTotal3Yr);

    $('tco-net-y1').textContent = fmtUsd(vcYr1 - dioYr1);
    $('tco-net-total').textContent = fmtUsd(savings3Yr);
  }

  /* ========================================================================
     4. Waitlist / Founding Access Form
     ======================================================================== */
  async function handleWaitlistSubmit(evt) {
    evt.preventDefault();
    const statusEl = $('waitlist-status');
    const email = $('wl-email').value.trim();
    const scheduler = $('wl-current-scheduler').value;
    const servers = $('wl-servers').value;
    const mustHave = $('wl-must-have').value.trim();
    const includeSummary = $('wl-include-telemetry').checked;
    const telemetry = includeSummary ? $('wl-telemetry').value : '(Not attached)';

    if (!email) return;

    const payload = {
      email,
      current_scheduler: scheduler,
      server_count: servers,
      must_have_features: mustHave,
      redacted_analyzer_summary: telemetry,
      product: 'Diocron Early Access',
    };

    const submitBtn = $('btn-submit-waitlist');
    const origBtnText = submitBtn ? submitBtn.textContent : '';
    const endpoint = WEB3FORMS_ACCESS_KEY
      ? 'https://api.web3forms.com/submit'
      : WAITLIST_ENDPOINT;

    if (endpoint) {
      try {
        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = 'Submitting...';
        }
        const bodyObj = WEB3FORMS_ACCESS_KEY
          ? {
              access_key: WEB3FORMS_ACCESS_KEY,
              subject: `[Diocron Early Access] ${scheduler} (${servers} servers)`,
              from_name: 'Diocron Migration Analyzer',
              botcheck: '',
              ...payload,
            }
          : payload;
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify(bodyObj),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || (WEB3FORMS_ACCESS_KEY && data.success === false)) {
          throw new Error(data.message || `HTTP ${res.status}`);
        }
        statusEl.className = 'form-status is-visible is-ok';
        statusEl.textContent =
          'Confirmed — you are on the Diocron Early Access & Founding License list. We will email you before the beta MSI drops.';
        evt.target.reset();
        return;
      } catch (err) {
        // Fall through to mailto backup so the user is never stuck
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = origBtnText;
        }
      }
    }

    const subject = encodeURIComponent(`[Diocron Early Access] ${scheduler} (${servers} servers)`);
    const body = encodeURIComponent(
      `Work Email: ${email}\nCurrent Scheduler: ${scheduler}\nServer Count: ${servers}\nMust-Have Integrations/Tasks:\n${mustHave || '(None specified)'}\n\n--- Redacted Analyzer Summary (Zero Credentials/Hostnames) ---\n${telemetry}`
    );
    window.location.href = `mailto:${SUPPORT_EMAIL}?subject=${subject}&body=${body}`;

    statusEl.className = 'form-status is-visible is-info';
    statusEl.innerHTML = `Opening your email client to send your early-access request to <strong>${SUPPORT_EMAIL}</strong>. Prefer to send it manually? Email us your must-have task types anytime.`;
  }

  /* ========================================================================
     5. Event Wiring
     ======================================================================== */
  function init() {
    const dropzone = $('dropzone');
    const fileInput = $('file-input');
    const folderInput = $('folder-input');

    dropzone.addEventListener('click', (e) => {
      if (e.target.tagName !== 'BUTTON') fileInput.click();
    });

    dropzone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        fileInput.click();
      }
    });

    $('btn-browse-files').addEventListener('click', (e) => {
      e.stopPropagation();
      fileInput.click();
    });

    if ($('btn-browse-folder') && folderInput) {
      $('btn-browse-folder').addEventListener('click', (e) => {
        e.stopPropagation();
        folderInput.click();
      });

      folderInput.addEventListener('change', (e) => {
        if (e.target.files && e.target.files.length > 0) {
          ingestFileList(e.target.files);
          e.target.value = '';
        }
      });
    }

    fileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files.length > 0) {
        ingestFileList(e.target.files);
        e.target.value = '';
      }
    });

    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.classList.add('is-dragover');
    });

    dropzone.addEventListener('dragleave', () => {
      dropzone.classList.remove('is-dragover');
    });

    dropzone.addEventListener('drop', async (e) => {
      e.preventDefault();
      dropzone.classList.remove('is-dragover');
      try {
        const files = await collectDroppedFiles(e.dataTransfer);
        if (files.length > 0) {
          ingestFileList(files);
        }
      } catch (err) {
        showNotice(`Could not read dropped files: ${err.message}`, 'error');
      }
    });

    if ($('btn-clear-report')) {
      $('btn-clear-report').addEventListener('click', () => {
        currentAnalysis = null;
        $('results-shell').classList.remove('is-visible');
        showNotice('', '');
        const preview = $('telemetry-preview');
        const hidden = $('wl-telemetry');
        if (preview) preview.textContent = 'Run the analyzer above (or load a sample) to populate redacted task counts here.';
        if (hidden) hidden.value = '';
      });
    }

    // Sample buttons
    document.querySelectorAll('[data-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.sample;
        const sample = window.DiocronParsers.SAMPLES[key];
        if (!sample) return;
        const inputs = Array.isArray(sample.files) && sample.files.length > 0
          ? sample.files
          : [{ name: sample.fileName, text: sample.text }];
        runAnalysis(inputs, []);
      });
    });

    // Paste crontab / raw XML button
    $('btn-parse-paste').addEventListener('click', () => {
      const txt = $('paste-input').value.trim();
      if (!txt) {
        showNotice('Paste a crontab, VisualCron XML, Task Scheduler XML, or RoboTask .tsk snippet first.', 'error');
        return;
      }
      runAnalysis([{ name: 'pasted-input.txt', text: txt }], []);
    });

    // Filter tabs & search
    document.querySelectorAll('.filter-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeFilter = btn.dataset.filter;
        document.querySelectorAll('.filter-tab').forEach((b) => b.classList.toggle('is-active', b === btn));
        if (currentAnalysis) renderJobTable(currentAnalysis);
      });
    });

    $('job-search').addEventListener('input', (e) => {
      searchQuery = e.target.value;
      if (currentAnalysis) renderJobTable(currentAnalysis);
    });

    // Export actions
    $('btn-export-html').addEventListener('click', () => {
      if (!currentAnalysis) return;
      const redact = $('toggle-redact').checked;
      const html = window.DiocronExport.buildStandaloneHtmlReport(currentAnalysis, redact);
      window.DiocronExport.triggerDownload('diocron-migration-report.html', html, 'text/html;charset=utf-8');
    });

    $('btn-export-json').addEventListener('click', () => {
      if (!currentAnalysis) return;
      const redact = $('toggle-redact').checked;
      const data = window.DiocronExport.sanitizeAnalysis(currentAnalysis, redact);
      window.DiocronExport.triggerDownload(
        'diocron-migration-inventory.json',
        JSON.stringify(data, null, 2),
        'application/json;charset=utf-8'
      );
    });

    $('btn-copy-summary').addEventListener('click', async () => {
      if (!currentAnalysis) return;
      const summary = window.DiocronParsers.buildRedactedSummary(currentAnalysis);
      try {
        await navigator.clipboard.writeText(summary);
        const btn = $('btn-copy-summary');
        const old = btn.textContent;
        btn.textContent = 'Copied Redacted Summary ✓';
        setTimeout(() => (btn.textContent = old), 2000);
      } catch (_) {
        showNotice('Clipboard blocked by browser — see the redacted summary inside the Early Access section below.', 'warning');
      }
    });

    // Calculator listeners
    $('calc-edition').addEventListener('change', updateCalculator);
    $('calc-servers').addEventListener('input', updateCalculator);
    $('calc-maint').addEventListener('change', updateCalculator);
    updateCalculator();

    // Hero Control Plane preview tabs
    document.querySelectorAll('.console-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        const targetId = tab.dataset.pane;
        document.querySelectorAll('.console-tab').forEach((t) => {
          const active = t === tab;
          t.classList.toggle('is-active', active);
          t.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        document.querySelectorAll('.console-pane').forEach((pane) => {
          pane.classList.toggle('is-active', pane.id === targetId);
        });
      });
    });

    // Waitlist listener
    $('waitlist-form').addEventListener('submit', handleWaitlistSubmit);
  }

  document.addEventListener('DOMContentLoaded', init);
})();
