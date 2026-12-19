/**
 * Diocron Multi-Scheduler Migration Parser & Readiness Classifier
 * Unified Pipeline: Source Export -> Adapter -> Canonical IR -> Readiness & Hazard Analysis
 *
 * Supported Tier-1 Formats:
 *  1. VisualCron (VC-Settings.zip or jobs.xml / exported job XML)
 *  2. Windows Task Scheduler (.xml, UTF-16 or UTF-8, single or batch)
 *  3. RoboTask (.tsk INI format, single or batch)
 *  4. Linux/Unix Crontab (.cron, .txt, or pasted text)
 *
 * 100% client-side. Zero network calls.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.DiocronParsers = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /* ========================================================================
     1. Diocron v1.0 Compatibility Catalog (Honest Scope Mapping)
     ======================================================================== */
  // status: 'ready' (native v1.0) | 'partial' (wrapper / manual config) | 'manual' (out of v1.0 scope)
  const TRIGGER_CATALOG = {
    'Time / Cron Schedule': { status: 'ready', note: 'Native cron & calendar schedule trigger in Diocron v1.0' },
    'File / Folder Watcher (Local/SMB)': { status: 'ready', note: 'Native recursive SMB/UNC FileSystemWatcher + settle-delay debounce' },
    'Remote File Watcher (SFTP/FTPS)': { status: 'ready', note: 'Native stateful SFTP/FTPS remote folder polling trigger' },
    'HTTP / Webhook Trigger': { status: 'ready', note: 'Native authenticated local/LAN webhook trigger' },
    'Windows Event Log Trigger': { status: 'ready', note: 'Native Windows Event Log subscription trigger' },
    'Windows Service State Trigger': { status: 'ready', note: 'Native Windows Service Manager state-change trigger' },
    'Boot / Startup Trigger': { status: 'ready', note: 'Runs automatically on Diocron Windows Service startup' },
    'SQL Query Trigger': { status: 'partial', note: 'Supported via scheduled SQL poll job + state variable in v1.0' },
    'Email / IMAP Trigger': { status: 'partial', note: 'Mail-poll trigger planned for v1.1; scriptable via PowerShell in v1.0' },
    'Process / WMI Trigger': { status: 'partial', note: 'Replaceable with scheduled PowerShell WMI check in v1.0' },
    'Interactive User Logon / Idle': { status: 'manual', note: 'Desktop session trigger — Diocron runs as a headless Windows Server service' },
    'Hotkey / Window / GUI Event': { status: 'manual', note: 'Desktop RPA UI trigger — outside headless server scope' },
  };

  const TASK_CATALOG = {
    'Execute Program / Batch': { status: 'ready', note: 'Native process runner with per-step AD Run-As impersonation' },
    'PowerShell Script': { status: 'ready', note: 'Native Windows PowerShell 5.1 & PowerShell 7 runner with stdout/exit-code capture' },
    'SQL Query / Stored Proc (MSSQL/ODBC)': { status: 'ready', note: 'Native MSSQL (Integrated Auth & SQL Auth) + ODBC step' },
    'SFTP / FTPS / FTP Transfer': { status: 'ready', note: 'Native managed file transfer step with DPAPI-encrypted SSH keys' },
    'File Operations (Copy/Move/Delete/List)': { status: 'ready', note: 'Native UNC/SMB file operations with wildcard & age filters' },
    'Archive (ZIP / Unzip)': { status: 'ready', note: 'Native archive compression & extraction step' },
    'HTTP / REST API Request': { status: 'ready', note: 'Native HTTP client with custom headers, TLS, and status assertions' },
    'Email Notification (SMTP)': { status: 'ready', note: 'Native SMTP (STARTTLS + port 465 implicit TLS) notification step' },
    'Windows Service Control': { status: 'ready', note: 'Native Windows Service start/stop/restart step' },
    'SSH Remote Command': { status: 'ready', note: 'Native SSH command execution with key vault' },
    'PGP Encrypt / Decrypt': { status: 'ready', note: 'Native OpenPGP step (BouncyCastle) for partner MFT pipelines' },
    'Flow / Loop / Job Control': { status: 'ready', note: 'Native DAG step chaining, retries, and conditional branching' },
    'SSIS Package (dtexec)': { status: 'partial', note: 'Runs cleanly via Execute/PowerShell wrapper calling dtexec.exe or sp_start_job' },
    'Inline .NET / C# Code': { status: 'partial', note: 'Compile to lightweight .NET CLI or convert to PowerShell step' },
    'Cloud Storage (S3 / Azure Blob / SharePoint)': { status: 'partial', note: 'Native S3/Azure planned for v1.1; use PowerShell/AzCopy/AWS CLI in v1.0' },
    'XML / JSON / CSV / Text Transform': { status: 'partial', note: 'Use PowerShell step in v1.0; native transforms planned for v1.1' },
    'Active Directory / LDAP Task': { status: 'partial', note: 'Run via PowerShell ActiveDirectory module with AD Run-As credential' },
    'SSRS Report Export': { status: 'manual', note: 'Requires SSRS URL-access script or dedicated reporting tool' },
    'Excel / Office / PDF Automation': { status: 'manual', note: 'COM/Office automation requires interactive desktop or custom PowerShell module (ImportExcel)' },
    'Desktop GUI / Mouse / Keystroke Macro': { status: 'manual', note: 'Interactive desktop RPA (clicks/windows/dialogs) — outside Diocron headless server scope' },
    'Legacy COM / Custom Plugin': { status: 'manual', note: 'Vendor-specific COM handler or custom plugin requires manual review' },
  };

  /* ========================================================================
     2. Lightweight Cross-Environment XML Helper
     ======================================================================== */
  function parseXmlString(xmlText) {
    // Strip XML declaration encoding conflicts & leading garbage before '<'
    const firstTag = xmlText.indexOf('<');
    const clean = firstTag > 0 ? xmlText.slice(firstTag) : xmlText;

    if (typeof DOMParser !== 'undefined') {
      const doc = new DOMParser().parseFromString(clean, 'application/xml');
      const errNode = doc.querySelector('parsererror');
      if (errNode) {
        throw new Error('Invalid XML syntax: ' + errNode.textContent.slice(0, 140));
      }
      return { mode: 'dom', root: doc.documentElement, doc };
    }
    // Lightweight fallback XML tree for Node.js unit tests (no jsdom required)
    return { mode: 'lite', root: parseLiteXml(clean) };
  }

  function decodeXmlEntities(str) {
    if (!str) return '';
    return str
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, '&');
  }

  /**
   * Minimal dependency-free XML parser used strictly in Node.js CLI tests.
   * Browser always uses native DOMParser.
   */
  function parseLiteXml(xml) {
    const stripped = xml
      .replace(/<\?[\s\S]*?\?>/g, '')
      .replace(/<!--[\s\S]*?-->/g, '')
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, c) => c.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));

    const stack = [{ tag: '__root__', attrs: {}, children: [], text: '' }];
    const tokenRe = /<(\/?)([A-Za-z_][\w:.-]*)([^>]*?)(\/?)>|([^<]+)/g;
    let m;
    while ((m = tokenRe.exec(stripped)) !== null) {
      if (m[5] !== undefined) {
        stack[stack.length - 1].text += decodeXmlEntities(m[5]);
      } else {
        const isClose = m[1] === '/';
        const rawTag = m[2];
        const tag = rawTag.includes(':') ? rawTag.split(':').pop() : rawTag;
        const attrStr = m[3] || '';
        const isSelfClose = m[4] === '/';

        if (isClose) {
          if (stack.length > 1) stack.pop();
        } else {
          const attrs = {};
          const attrRe = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
          let am;
          while ((am = attrRe.exec(attrStr)) !== null) {
            attrs[am[1]] = decodeXmlEntities(am[2] !== undefined ? am[2] : am[3]);
          }
          const node = { tag, attrs, children: [], text: '' };
          stack[stack.length - 1].children.push(node);
          if (!isSelfClose) stack.push(node);
        }
      }
    }
    return stack[0].children[0] || stack[0];
  }

  function xmlTagName(node) {
    if (!node) return '';
    if (node.localName) return node.localName;
    if (node.tagName) return node.tagName.includes(':') ? node.tagName.split(':').pop() : node.tagName;
    return node.tag || '';
  }

  function xmlChildren(node) {
    if (!node) return [];
    if (node.children && !Array.isArray(node.children)) {
      return Array.from(node.children);
    }
    return node.children || [];
  }

  function xmlAttr(node, name) {
    if (!node) return '';
    if (typeof node.getAttribute === 'function') {
      return node.getAttribute(name) || '';
    }
    return (node.attrs && node.attrs[name]) || '';
  }

  function xmlText(node) {
    if (!node) return '';
    if (typeof node.textContent === 'string') return node.textContent.trim();
    const gather = (n) => (n.text || '') + (n.children || []).map(gather).join('');
    return gather(node).trim();
  }

  function xmlFindAll(node, targetTagLower) {
    const out = [];
    const walk = (n) => {
      if (!n) return;
      if (xmlTagName(n).toLowerCase() === targetTagLower) {
        out.push(n);
      }
      for (const ch of xmlChildren(n)) walk(ch);
    };
    walk(node);
    return out;
  }

  function xmlDirectChildText(node, targetTagLower) {
    for (const ch of xmlChildren(node)) {
      if (xmlTagName(ch).toLowerCase() === targetTagLower) {
        return xmlText(ch);
      }
    }
    return '';
  }

  function xmlDirectChild(node, targetTagLower) {
    for (const ch of xmlChildren(node)) {
      if (xmlTagName(ch).toLowerCase() === targetTagLower) {
        return ch;
      }
    }
    return null;
  }

  /* ========================================================================
     3. Adapter 1: VisualCron (VC-Settings.zip or jobs.xml)
     ======================================================================== */
  function mapVisualCronTrigger(rawType, nodeText) {
    const s = `${rawType} ${nodeText}`.toLowerCase();
    if (s.includes('remotefile') || s.includes('sftp') || s.includes('ftp')) return 'Remote File Watcher (SFTP/FTPS)';
    if (s.includes('file') || s.includes('folder')) return 'File / Folder Watcher (Local/SMB)';
    if (s.includes('eventlog') || s.includes('event_log')) return 'Windows Event Log Trigger';
    if (s.includes('service')) return 'Windows Service State Trigger';
    if (s.includes('http') || s.includes('rest') || s.includes('webhook')) return 'HTTP / Webhook Trigger';
    if (s.includes('mail') || s.includes('imap') || s.includes('pop3') || s.includes('email')) return 'Email / IMAP Trigger';
    if (s.includes('sql') || s.includes('database')) return 'SQL Query Trigger';
    if (s.includes('process') || s.includes('wmi') || s.includes('registry')) return 'Process / WMI Trigger';
    if (s.includes('startup') || s.includes('boot')) return 'Boot / Startup Trigger';
    return 'Time / Cron Schedule';
  }

  function mapVisualCronTask(rawType, taskNode) {
    const t = (rawType || '').toLowerCase();
    const xmlHint = xmlChildren(taskNode).map((c) => xmlTagName(c).toLowerCase()).join(' ');
    const s = `${t} ${xmlHint}`;

    if (s.includes('powershell')) return 'PowerShell Script';
    if (s.includes('ssis')) return 'SSIS Package (dtexec)';
    if (s.includes('ssrs')) return 'SSRS Report Export';
    if (s.includes('sql') || s.includes('oledb') || s.includes('odbc')) return 'SQL Query / Stored Proc (MSSQL/ODBC)';
    if (s.includes('sftp') || s.includes('ftp') || s.includes('ftps')) return 'SFTP / FTPS / FTP Transfer';
    if (s.includes('pgp')) return 'PGP Encrypt / Decrypt';
    if (s.includes('ssh')) return 'SSH Remote Command';
    if (s.includes('http') || s.includes('rest') || s.includes('webservice') || s.includes('soap')) return 'HTTP / REST API Request';
    if (s.includes('email') || s.includes('mail') || s.includes('smtp')) return 'Email Notification (SMTP)';
    if (s.includes('archive') || s.includes('zip') || s.includes('compress') || s.includes('decompress')) return 'Archive (ZIP / Unzip)';
    if (s.includes('service')) return 'Windows Service Control';
    if (s.includes('dotnet') || s.includes('assembly') || s.includes('csharp') || s.includes('vbnet')) return 'Inline .NET / C# Code';
    if (s.includes('excel') || s.includes('office') || s.includes('pdf') || s.includes('word')) return 'Excel / Office / PDF Automation';
    if (s.includes('s3') || s.includes('azure') || s.includes('blob') || s.includes('sharepoint') || s.includes('gcs') || s.includes('cloud')) return 'Cloud Storage (S3 / Azure Blob / SharePoint)';
    if (s.includes('activedirectory') || s.includes('ldap')) return 'Active Directory / LDAP Task';
    if (s.includes('xml') || s.includes('json') || s.includes('csv') || s.includes('readfile') || s.includes('writefile')) return 'XML / JSON / CSV / Text Transform';
    if (s.includes('file') || s.includes('copy') || s.includes('delete') || s.includes('rename') || s.includes('listfiles')) return 'File Operations (Copy/Move/Delete/List)';
    if (s.includes('jobcontrol') || s.includes('wait') || s.includes('loop') || s.includes('variable') || s.includes('setvariable')) return 'Flow / Loop / Job Control';
    if (s.includes('execute') || s.includes('cmd') || s.includes('batch') || s.includes('script')) return 'Execute Program / Batch';
    return 'Execute Program / Batch';
  }

  function parseVisualCronXml(rawXml, fileName) {
    const parsed = parseXmlString(rawXml);
    const root = parsed.root;
    const jobNodes = [
      ...xmlFindAll(root, 'jobclass'),
      ...xmlFindAll(root, 'job'),
    ];
    // Deduplicate in case a <Job> sits inside a <JobClass>
    const uniqueJobs = [];
    const seen = new Set();
    for (const node of jobNodes) {
      // Ignore tiny <Job> reference tags inside Flow/JobControl tasks
      const hasName = xmlDirectChildText(node, 'name') || xmlAttr(node, 'name');
      const hasTasks = xmlDirectChild(node, 'tasks') || xmlFindAll(node, 'taskclass').length > 0 || xmlFindAll(node, 'task').length > 0;
      if (!hasName && !hasTasks) continue;
      if (!seen.has(node)) {
        seen.add(node);
        uniqueJobs.push(node);
      }
    }

    const jobs = [];
    for (let i = 0; i < uniqueJobs.length; i++) {
      const jn = uniqueJobs[i];
      const name = xmlDirectChildText(jn, 'name') || xmlAttr(jn, 'name') || `VisualCron Job #${i + 1}`;
      const group = xmlDirectChildText(jn, 'group') || xmlAttr(jn, 'group') || 'Default';
      const activeRaw = xmlDirectChildText(jn, 'active') || xmlDirectChildText(jn, 'enabled') || 'true';
      const enabled = activeRaw.toLowerCase() !== 'false' && activeRaw !== '0';

      // Extract triggers
      const triggersContainer = xmlDirectChild(jn, 'triggers') || jn;
      const triggerNodes = [
        ...xmlFindAll(triggersContainer, 'triggerclass'),
        ...xmlFindAll(triggersContainer, 'trigger'),
      ].filter((n) => xmlTagName(n).toLowerCase() !== 'triggers');

      const triggers = [];
      for (const tn of triggerNodes) {
        const rawT =
          xmlDirectChildText(tn, 'triggertype') ||
          xmlDirectChildText(tn, 'type') ||
          xmlAttr(tn, 'type') ||
          xmlChildren(tn).map((c) => xmlTagName(c)).join(' ');
        const desc = xmlDirectChildText(tn, 'description') || xmlDirectChildText(tn, 'name') || '';
        triggers.push({
          rawType: rawT || 'Time',
          category: mapVisualCronTrigger(rawT, desc),
          detail: desc || rawT || 'Scheduled',
        });
      }
      if (triggers.length === 0) {
        triggers.push({ rawType: 'Manual/Unscheduled', category: 'Time / Cron Schedule', detail: 'Manual / On-demand only' });
      }

      // Extract tasks
      const tasksContainer = xmlDirectChild(jn, 'tasks') || jn;
      const taskNodes = [
        ...xmlFindAll(tasksContainer, 'taskclass'),
        ...xmlFindAll(tasksContainer, 'task'),
      ].filter((n) => xmlTagName(n).toLowerCase() !== 'tasks');

      const tasks = [];
      const credentialRefs = new Set();
      const connectionRefs = new Set();
      const jobHazards = [];

      const jobCred = xmlDirectChildText(jn, 'credentialid');
      if (jobCred && jobCred !== '00000000-0000-0000-0000-000000000000') credentialRefs.add(jobCred);

      for (const kn of taskNodes) {
        const kName = xmlDirectChildText(kn, 'name') || xmlAttr(kn, 'name') || 'Task';
        const rawType =
          xmlDirectChildText(kn, 'tasktype') ||
          xmlDirectChildText(kn, 'type') ||
          xmlAttr(kn, 'type') ||
          '';
        const cat = mapVisualCronTask(rawType, kn);
        tasks.push({
          name: kName,
          rawType: rawType || cat,
          category: cat,
        });

        const tCred = xmlDirectChildText(kn, 'credentialid') || xmlDirectChildText(kn, 'impersonatecredentialid');
        if (tCred && tCred !== '00000000-0000-0000-0000-000000000000') credentialRefs.add(tCred);

        const tConn = xmlDirectChildText(kn, 'connectionid');
        if (tConn && tConn !== '00000000-0000-0000-0000-000000000000') connectionRefs.add(tConn);

        const fullTaskText = xmlText(kn);
        if (/\b[d-z]:\\/i.test(fullTaskText) && !/c:\\/i.test(fullTaskText)) {
          jobHazards.push('References non-C: drive letter — verify mapped drives vs. UNC path (\\\\server\\share) under service context.');
        }
        if (/\{TASK\(|{JOB\(|{USERVAR\(/i.test(fullTaskText)) {
          jobHazards.push('Uses VisualCron dynamic variable syntax ({TASK(...) / {USERVAR(...)}) — mapped to Diocron step output variables.');
        }
      }

      const flowNodes = xmlFindAll(jn, 'flowclass').concat(xmlFindAll(jn, 'flow'));
      if (flowNodes.length > 0) {
        jobHazards.push(`Contains ${flowNodes.length} VisualCron Flow rule(s) — verify On-Error / On-Success branching order.`);
      }

      jobs.push({
        id: `vc-${i + 1}`,
        source: 'VisualCron',
        sourceFile: fileName,
        name,
        group,
        enabled,
        triggers,
        tasks,
        credentialsCount: credentialRefs.size,
        connectionsCount: connectionRefs.size,
        credentialLabels: Array.from(credentialRefs).map((_, idx) => `AD/Credential Ref #${idx + 1}`),
        hazards: Array.from(new Set(jobHazards)),
      });
    }

    return jobs;
  }

  /* ========================================================================
     4. Adapter 2: Windows Task Scheduler (.xml)
     ======================================================================== */
  function parseWindowsTaskXml(rawXml, fileName) {
    const parsed = parseXmlString(rawXml);
    const root = parsed.root;
    const taskNodes = xmlTagName(root).toLowerCase() === 'task' ? [root] : xmlFindAll(root, 'task');
    const jobs = [];

    for (let i = 0; i < taskNodes.length; i++) {
      const tn = taskNodes[i];
      const regInfo = xmlDirectChild(tn, 'registrationinfo');
      const uri = regInfo ? xmlDirectChildText(regInfo, 'uri') : '';
      const desc = regInfo ? xmlDirectChildText(regInfo, 'description') : '';
      const cleanUri = uri ? uri.replace(/^\\+/, '') : '';
      const baseFileName = fileName.replace(/\.xml$/i, '');
      const name = cleanUri ? cleanUri.split('\\').pop() : baseFileName || `Scheduled Task #${i + 1}`;
      const group = cleanUri && cleanUri.includes('\\')
        ? cleanUri.split('\\').slice(0, -1).join('\\')
        : 'Task Scheduler Library';

      const settings = xmlDirectChild(tn, 'settings');
      const enabledRaw = settings ? xmlDirectChildText(settings, 'enabled') : 'true';
      const enabled = enabledRaw.toLowerCase() !== 'false';

      const hazards = [];

      // Principals (AD Run-As / LogonType)
      const principalsNode = xmlDirectChild(tn, 'principals');
      const principals = principalsNode ? xmlFindAll(principalsNode, 'principal') : [];
      const credLabels = [];
      for (const p of principals) {
        const userId = xmlDirectChildText(p, 'userid') || xmlDirectChildText(p, 'groupid');
        const logonType = xmlDirectChildText(p, 'logontype');
        if (userId) credLabels.push(userId);
        if (logonType && logonType.toLowerCase() === 'interactivetoken') {
          hazards.push('LogonType=InteractiveToken: task breaks when user logs off. Diocron runs headless via AD Run-As service account.');
        }
      }

      // Triggers
      const triggersNode = xmlDirectChild(tn, 'triggers');
      const triggers = [];
      if (triggersNode) {
        for (const ch of xmlChildren(triggersNode)) {
          const tag = xmlTagName(ch).toLowerCase();
          if (tag === 'calendartrigger' || tag === 'timetrigger') {
            triggers.push({ rawType: xmlTagName(ch), category: 'Time / Cron Schedule', detail: xmlDirectChildText(ch, 'startboundary') || 'Calendar schedule' });
          } else if (tag === 'boottrigger') {
            triggers.push({ rawType: 'BootTrigger', category: 'Boot / Startup Trigger', detail: 'At system startup' });
          } else if (tag === 'eventtrigger') {
            triggers.push({ rawType: 'EventTrigger', category: 'Windows Event Log Trigger', detail: 'Windows Event subscription' });
          } else if (tag === 'logontrigger' || tag === 'idletrigger' || tag === 'sessionstatechangetrigger') {
            triggers.push({ rawType: xmlTagName(ch), category: 'Interactive User Logon / Idle', detail: xmlTagName(ch) });
          } else {
            triggers.push({ rawType: xmlTagName(ch), category: 'Time / Cron Schedule', detail: xmlTagName(ch) });
          }
        }
      }
      if (triggers.length === 0) {
        triggers.push({ rawType: 'On-Demand', category: 'Time / Cron Schedule', detail: 'No trigger defined' });
      }

      // Actions
      const actionsNode = xmlDirectChild(tn, 'actions');
      const tasks = [];
      if (actionsNode) {
        for (const ch of xmlChildren(actionsNode)) {
          const tag = xmlTagName(ch).toLowerCase();
          if (tag === 'exec') {
            const cmd = xmlDirectChildText(ch, 'command');
            const args = xmlDirectChildText(ch, 'arguments');
            const combined = `${cmd} ${args}`.toLowerCase();
            let cat = 'Execute Program / Batch';
            if (combined.includes('powershell') || combined.includes('pwsh') || combined.includes('.ps1')) {
              cat = 'PowerShell Script';
            } else if (combined.includes('sqlcmd') || combined.includes('invoke-sqlcmd')) {
              cat = 'SQL Query / Stored Proc (MSSQL/ODBC)';
            } else if (combined.includes('dtexec')) {
              cat = 'SSIS Package (dtexec)';
            } else if (combined.includes('winscp') || combined.includes('sftp') || combined.includes('psftp')) {
              cat = 'SFTP / FTPS / FTP Transfer';
            } else if (combined.includes('robocopy') || combined.includes('xcopy')) {
              cat = 'File Operations (Copy/Move/Delete/List)';
            }

            if (/\b[e-z]:\\/i.test(`${cmd} ${args}`)) {
              hazards.push('References mapped drive letter (e.g. M:\\) — convert to UNC path (\\\\server\\share) for reliable headless execution.');
            }
            if (combined.includes(' -executionpolicy bypass') || combined.includes('.ps1')) {
              // Helpful note only if using PowerShell 5.1 legacy quirks
            }
            tasks.push({ name: cmd ? cmd.split(/[\\/]/).pop() : 'Exec', rawType: `Exec (${cmd || 'command'})`, category: cat });
          } else if (tag === 'comhandler') {
            tasks.push({ name: 'COM Handler', rawType: 'ComHandler', category: 'Legacy COM / Custom Plugin' });
            hazards.push('Uses Windows ComHandler CLSID — requires manual inspection or executable wrapper.');
          } else if (tag === 'sendemail') {
            tasks.push({ name: 'Deprecated SendEmail', rawType: 'SendEmail', category: 'Email Notification (SMTP)' });
            hazards.push('Uses deprecated Task Scheduler SendEmail action — cleanly replaced by Diocron native SMTP.');
          } else if (tag === 'showmessage') {
            tasks.push({ name: 'Deprecated ShowMessage', rawType: 'ShowMessage', category: 'Desktop GUI / Mouse / Keystroke Macro' });
            hazards.push('Uses deprecated ShowMessage desktop popup — replace with SMTP/Webhook alert.');
          }
        }
      }

      if (settings) {
        const limit = xmlDirectChildText(settings, 'executiontimelimit');
        if (limit === 'PT0S') {
          hazards.push('ExecutionTimeLimit is disabled (PT0S) — recommend configuring a watchdog timeout in Diocron to prevent hung processes.');
        }
      }

      jobs.push({
        id: `wts-${i + 1}-${fileName}`,
        source: 'Windows Task Scheduler',
        sourceFile: fileName,
        name,
        group: desc ? `${group}` : group,
        enabled,
        triggers,
        tasks,
        credentialsCount: credLabels.length,
        connectionsCount: 0,
        credentialLabels: credLabels.map((c) => (c.includes('\\') ? 'Domain/Local Account' : c)),
        hazards: Array.from(new Set(hazards)),
      });
    }

    return jobs;
  }

  /* ========================================================================
     5. Adapter 3: RoboTask (.tsk INI format)
     ======================================================================== */
  function mapRoboTaskAction(actionId) {
    const a = (actionId || '').toUpperCase();
    if (a.startsWith('A_MOUSE') || a.startsWith('A_WINDOW') || a.startsWith('A_DIALOG') || a.includes('SENDKEYS') || a.includes('SCREENSHOT') || a.includes('COLOR')) {
      return 'Desktop GUI / Mouse / Keystroke Macro';
    }
    if (a.startsWith('A_SFTP') || a.startsWith('A_FTP') || a.startsWith('A_SSLFTP')) return 'SFTP / FTPS / FTP Transfer';
    if (a.startsWith('A_FILE') || a.startsWith('A_FOLDER') || a.startsWith('A_SYNCHRONIZE')) return 'File Operations (Copy/Move/Delete/List)';
    if (a.startsWith('A_ZIP') || a.includes('PACK') || a.includes('UNPACK')) return 'Archive (ZIP / Unzip)';
    if (a.startsWith('A_SQL') || a.startsWith('A_DB')) return 'SQL Query / Stored Proc (MSSQL/ODBC)';
    if (a.startsWith('A_EMAIL') || a.startsWith('A_SMTP') || a.startsWith('A_INET_SENDMAIL')) return 'Email Notification (SMTP)';
    if (a.startsWith('A_INET') || a.startsWith('A_REST') || a.startsWith('A_HTTP') || a.startsWith('A_WEB')) return 'HTTP / REST API Request';
    if (a.startsWith('A_SERVICE')) return 'Windows Service Control';
    if (a.startsWith('A_POWERSHELL') || a.startsWith('A_SCRIPT_PS')) return 'PowerShell Script';
    if (a.startsWith('A_EXCEL') || a.startsWith('A_PDF')) return 'Excel / Office / PDF Automation';
    if (a.startsWith('A_FLOW') || a.startsWith('A_LOOP') || a.startsWith('A_VARIABLES') || a.startsWith('A_TASK')) return 'Flow / Loop / Job Control';
    if (a.startsWith('A_GENERAL_RUN') || a.startsWith('A_MISC_RUN')) return 'Execute Program / Batch';
    return 'Execute Program / Batch';
  }

  function mapRoboTaskEvent(eventId) {
    const e = (eventId || '').toUpperCase();
    if (e.includes('FILE') || e.includes('FOLDER')) return 'File / Folder Watcher (Local/SMB)';
    if (e.includes('HOTKEY') || e.includes('WINDOW') || e.includes('IDLE') || e.includes('TRAY')) return 'Hotkey / Window / GUI Event';
    if (e.includes('SERVICE')) return 'Windows Service State Trigger';
    if (e.includes('MAIL') || e.includes('IMAP')) return 'Email / IMAP Trigger';
    if (e.includes('WEBHOOK') || e.includes('HTTP')) return 'HTTP / Webhook Trigger';
    return 'Time / Cron Schedule';
  }

  function parseRoboTaskValue(raw) {
    if (!raw) return '';
    const pipeIdx = raw.indexOf('|');
    let val = pipeIdx >= 0 ? raw.slice(pipeIdx + 1) : raw;
    val = val.trim();
    if (val.startsWith('"') && val.endsWith('"')) {
      val = val.slice(1, -1);
    }
    return val;
  }

  function parseRoboTaskTsk(text, fileName) {
    const lines = text.split(/\r?\n/);
    const sections = {};
    let current = '';

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith(';') || line.startsWith('#')) continue;
      if (line.startsWith('[') && line.endsWith(']')) {
        current = line.slice(1, -1).trim();
        if (!sections[current]) sections[current] = {};
      } else if (current) {
        const eq = line.indexOf('=');
        if (eq > 0) {
          const k = line.slice(0, eq).trim();
          const v = line.slice(eq + 1).trim();
          sections[current][k] = v;
        }
      }
    }

    const root = sections['Root'] || {};
    const name = parseRoboTaskValue(root.Name) || fileName.replace(/\.tsk$/i, '') || 'RoboTask Job';
    const enabledVal = parseRoboTaskValue(root.Enabled);
    const enabled = enabledVal !== '0' && enabledVal.toLowerCase() !== 'false';

    const tasks = [];
    const triggers = [];
    const hazards = [];

    for (const [secName, kv] of Object.entries(sections)) {
      if (/^Actions\\Action\d+$/i.test(secName)) {
        const actionId = parseRoboTaskValue(kv.ActionID || kv.ActionId);
        const stepName = parseRoboTaskValue(kv.Name) || actionId || secName;
        if (actionId) {
          const cat = mapRoboTaskAction(actionId);
          tasks.push({ name: stepName, rawType: actionId, category: cat });
          if (cat === 'Desktop GUI / Mouse / Keystroke Macro') {
            hazards.push(`Action "${actionId}" requires interactive desktop GUI session — not supported in headless Windows Server mode.`);
          }
        }
      } else if (/^Events\\Event\d+$/i.test(secName)) {
        const eventId = parseRoboTaskValue(kv.EventID || kv.EventId);
        if (eventId) {
          triggers.push({
            rawType: eventId,
            category: mapRoboTaskEvent(eventId),
            detail: eventId,
          });
        }
      }
    }

    if (triggers.length === 0) {
      triggers.push({ rawType: 'Manual/Schedule', category: 'Time / Cron Schedule', detail: 'Scheduled or on-demand' });
    }

    return [
      {
        id: `rt-${fileName}`,
        source: 'RoboTask',
        sourceFile: fileName,
        name,
        group: parseRoboTaskValue(root.Folder) || 'RoboTask Tasks',
        enabled,
        triggers,
        tasks,
        credentialsCount: 0,
        connectionsCount: 0,
        credentialLabels: [],
        hazards: Array.from(new Set(hazards)),
      },
    ];
  }

  /* ========================================================================
     6. Adapter 4: Crontab (.cron / .txt / pasted text)
     ======================================================================== */
  function parseCrontabText(text, fileName) {
    const lines = text.split(/\r?\n/);
    const jobs = [];
    let mailto = '';
    let idx = 0;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;

      const envMatch = line.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
      if (envMatch) {
        if (envMatch[1].toUpperCase() === 'MAILTO') {
          mailto = envMatch[2].replace(/^["']|["']$/g, '').trim();
        }
        continue;
      }

      let schedule = '';
      let command = '';
      if (line.startsWith('@')) {
        const parts = line.split(/\s+/);
        schedule = parts[0];
        command = parts.slice(1).join(' ');
      } else {
        const parts = line.split(/\s+/);
        if (parts.length < 6) continue;
        schedule = parts.slice(0, 5).join(' ');
        command = parts.slice(5).join(' ');
      }

      idx++;
      const lower = command.toLowerCase();
      let cat = 'Execute Program / Batch';
      if (lower.includes('pwsh') || lower.includes('powershell') || lower.includes('.ps1')) cat = 'PowerShell Script';
      else if (lower.includes('sftp') || lower.includes('scp ') || lower.includes('lftp') || lower.includes('rsync')) cat = 'SFTP / FTPS / FTP Transfer';
      else if (lower.includes('sqlcmd') || lower.includes('psql') || lower.includes('mysql') || lower.includes('bcp ')) cat = 'SQL Query / Stored Proc (MSSQL/ODBC)';
      else if (lower.includes('curl ') || lower.includes('wget ')) cat = 'HTTP / REST API Request';
      else if (lower.includes('tar ') || lower.includes('zip ') || lower.includes('gzip ')) cat = 'Archive (ZIP / Unzip)';
      else if (lower.includes('ssh ')) cat = 'SSH Remote Command';

      const hazards = [];
      if (/>\s*\/dev\/null\s*2>&1|2>&1\s*>\s*\/dev\/null/i.test(command)) {
        hazards.push('Silently discards stderr (> /dev/null 2>&1) — Diocron captures full stdout/stderr & alerts on non-zero exit codes.');
      }
      if (/\/usr\/|\/var\/|\/opt\/|\/etc\//.test(command)) {
        hazards.push('Contains Linux/POSIX paths — adjust script paths or target via Diocron SSH step when running on Windows Server.');
      }
      if (!mailto) {
        hazards.push('No MAILTO configured in crontab — failures currently go un-alerted.');
      }

      const triggerCat = schedule.toLowerCase() === '@reboot' ? 'Boot / Startup Trigger' : 'Time / Cron Schedule';
      const shortCmd = command.split(/[|;&]/)[0].trim().slice(0, 48);

      jobs.push({
        id: `cron-${idx}`,
        source: 'Crontab',
        sourceFile: fileName || 'crontab',
        name: shortCmd || `Cron Job #${idx}`,
        group: 'Crontab',
        enabled: true,
        triggers: [{ rawType: schedule, category: triggerCat, detail: schedule }],
        tasks: [{ name: shortCmd || 'Command', rawType: 'Shell Command', category: cat }],
        credentialsCount: 0,
        connectionsCount: 0,
        credentialLabels: [],
        hazards,
      });
    }

    return jobs;
  }

  /* ========================================================================
     7. Format Auto-Detector & Readiness Classifier
     ======================================================================== */
  function detectFormat(text, fileName) {
    const lowerName = (fileName || '').toLowerCase();
    const head = text.slice(0, 2000);

    if (lowerName.endsWith('.tsk') || (/\[Root\]/i.test(head) && /ActionID=|RoboTask/i.test(text))) {
      return 'robotask';
    }
    if (/schemas\.microsoft\.com\/windows\/2004\/02\/mit\/task/i.test(head) || (/<Task[\s>]/i.test(head) && /<Actions[\s>]/i.test(text))) {
      return 'windows_task_scheduler';
    }
    if (/<ArrayOfJobClass|<JobClass|<VisualCron|jobs\.xml/i.test(head) || lowerName.includes('jobs.xml') || (/<Jobs[\s>]/i.test(head) && /<Task/i.test(text))) {
      return 'visualcron';
    }
    if (lowerName.endsWith('.cron') || lowerName.includes('crontab') || /^\s*(@(reboot|yearly|annually|monthly|weekly|daily|hourly)|[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+)\s+\S+/m.test(text)) {
      return 'crontab';
    }
    return 'unknown';
  }

  function classifyJob(job) {
    let worst = 'ready'; // ready < partial < manual
    const notes = [...(job.hazards || [])];

    const bump = (status) => {
      if (status === 'manual') worst = 'manual';
      else if (status === 'partial' && worst === 'ready') worst = 'partial';
    };

    const annotatedTriggers = job.triggers.map((tr) => {
      const info = TRIGGER_CATALOG[tr.category] || { status: 'partial', note: 'Verify trigger behavior during import' };
      bump(info.status);
      if (info.status !== 'ready') notes.push(`Trigger [${tr.category}]: ${info.note}`);
      return { ...tr, status: info.status, note: info.note };
    });

    const annotatedTasks = job.tasks.map((tk) => {
      const info = TASK_CATALOG[tk.category] || { status: 'partial', note: 'Verify task parameters during import' };
      bump(info.status);
      if (info.status !== 'ready') notes.push(`Task [${tk.category}]: ${info.note}`);
      return { ...tk, status: info.status, note: info.note };
    });

    return {
      ...job,
      triggers: annotatedTriggers,
      tasks: annotatedTasks,
      readiness: worst,
      notes: Array.from(new Set(notes)),
    };
  }

  function analyzeJobs(rawJobs, sourceLabel, filesAnalyzed) {
    const jobs = rawJobs.map(classifyJob);
    const total = jobs.length;
    const readyCount = jobs.filter((j) => j.readiness === 'ready').length;
    const partialCount = jobs.filter((j) => j.readiness === 'partial').length;
    const manualCount = jobs.filter((j) => j.readiness === 'manual').length;
    const activeCount = jobs.filter((j) => j.enabled).length;

    const triggerCounts = {};
    const taskCounts = {};
    const hazardMap = {};
    let totalTasks = 0;
    let totalCredRefs = 0;
    let totalConnRefs = 0;

    for (const j of jobs) {
      totalTasks += j.tasks.length;
      totalCredRefs += j.credentialsCount || 0;
      totalConnRefs += j.connectionsCount || 0;

      for (const tr of j.triggers) {
        if (!triggerCounts[tr.category]) triggerCounts[tr.category] = { count: 0, status: tr.status };
        triggerCounts[tr.category].count++;
      }
      for (const tk of j.tasks) {
        if (!taskCounts[tk.category]) taskCounts[tk.category] = { count: 0, status: tk.status };
        taskCounts[tk.category].count++;
      }
      for (const h of j.hazards) {
        hazardMap[h] = (hazardMap[h] || 0) + 1;
      }
    }

    const readinessScore = total > 0
      ? Math.round(((readyCount + partialCount * 0.55) / total) * 100)
      : 0;

    const sortCounts = (obj) =>
      Object.entries(obj)
        .map(([name, meta]) => ({ name, count: meta.count, status: meta.status }))
        .sort((a, b) => b.count - a.count);

    const topHazards = Object.entries(hazardMap)
      .map(([message, count]) => ({
        message,
        count,
        severity: /InteractiveToken|desktop GUI|ComHandler/i.test(message) ? 'critical' : 'warning',
      }))
      .sort((a, b) => (b.severity === 'critical' ? 1 : 0) - (a.severity === 'critical' ? 1 : 0) || b.count - a.count);

    return {
      generatedAt: new Date().toISOString(),
      sourceLabel,
      filesAnalyzed: filesAnalyzed || [],
      summary: {
        totalJobs: total,
        activeJobs: activeCount,
        inactiveJobs: total - activeCount,
        totalTasks,
        readyJobs: readyCount,
        partialJobs: partialCount,
        manualJobs: manualCount,
        readinessScore,
        credentialReferences: totalCredRefs,
        connectionReferences: totalConnRefs,
      },
      triggers: sortCounts(triggerCounts),
      tasks: sortCounts(taskCounts),
      hazards: topHazards,
      jobs,
    };
  }

  /**
   * Produces a strictly redacted summary containing ZERO job names, paths,
   * usernames, or hostnames — safe to paste into change tickets or feature voting.
   */
  function buildRedactedSummary(analysis) {
    const s = analysis.summary;
    const topTasks = analysis.tasks.slice(0, 6).map((t) => `${t.name}: ${t.count}`).join(', ');
    const topTriggers = analysis.triggers.slice(0, 5).map((t) => `${t.name}: ${t.count}`).join(', ');
    const gaps = analysis.tasks
      .filter((t) => t.status !== 'ready')
      .map((t) => `${t.name} (${t.count})`)
      .join(', ');

    return [
      `Source: ${analysis.sourceLabel}`,
      `Jobs: ${s.totalJobs} (${s.activeJobs} active) | Tasks: ${s.totalTasks} | Readiness: ${s.readinessScore}%`,
      `Breakdown: ${s.readyJobs} Native v1.0, ${s.partialJobs} Wrapper/Config, ${s.manualJobs} Manual`,
      `Triggers: ${topTriggers || 'None'}`,
      `Top Tasks: ${topTasks || 'None'}`,
      `Non-v1.0 Gaps: ${gaps || 'None'}`,
    ].join('\n');
  }

  /**
   * Parses an array of { name: string, text: string } files and runs unified analysis.
   */
  function parseMultipleInputs(inputs) {
    const allJobs = [];
    const detectedSources = new Set();
    const skippedFiles = [];

    for (const item of inputs) {
      const fmt = detectFormat(item.text, item.name);
      if (fmt === 'visualcron') {
        detectedSources.add('VisualCron');
        allJobs.push(...parseVisualCronXml(item.text, item.name));
      } else if (fmt === 'windows_task_scheduler') {
        detectedSources.add('Windows Task Scheduler');
        allJobs.push(...parseWindowsTaskXml(item.text, item.name));
      } else if (fmt === 'robotask') {
        detectedSources.add('RoboTask');
        allJobs.push(...parseRoboTaskTsk(item.text, item.name));
      } else if (fmt === 'crontab') {
        detectedSources.add('Crontab');
        allJobs.push(...parseCrontabText(item.text, item.name));
      } else {
        skippedFiles.push(item.name);
      }
    }

    if (allJobs.length === 0) {
      throw new Error(
        'No recognized jobs found. Supported formats: VisualCron (VC-Settings.zip or jobs.xml), Windows Task Scheduler (.xml), RoboTask (.tsk), or Crontab (.cron/.txt).'
      );
    }

    const label = Array.from(detectedSources).join(' + ');
    const report = analyzeJobs(
      allJobs,
      label,
      inputs.map((i) => i.name)
    );
    report.skippedFiles = skippedFiles;
    return report;
  }

  /* ========================================================================
     8. Built-in Realistic Sample Exports (Zero-Friction Evaluation)
     ======================================================================== */
  const SAMPLES = {
    visualcron: {
      fileName: 'sample-visualcron-jobs.xml',
      text: `<?xml version="1.0" encoding="utf-8"?>
<ArrayOfJobClass>
  <JobClass><Name>ERP Nightly Invoice SFTP Pull</Name><Group>Finance MFT</Group><Active>true</Active><CredentialId>a1111111-1111-1111-1111-111111111111</CredentialId>
    <Triggers><TriggerClass><TriggerType>RemoteFile</TriggerType><Description>Watch /outbound/*.csv on Bank SFTP</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Download Bank CSVs</Name><TaskType>FTP</TaskType><ConnectionId>c1001</ConnectionId></TaskClass>
      <TaskClass><Name>Decrypt PGP Payload</Name><TaskType>PGP</TaskType></TaskClass>
      <TaskClass><Name>Bulk Insert Staging</Name><TaskType>SQL</TaskType><ConnectionId>c1002</ConnectionId></TaskClass>
      <TaskClass><Name>Notify AP Desk</Name><TaskType>Email</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>EDI 850 Order Drop Watcher</Name><Group>Supply Chain</Group><Active>true</Active><CredentialId>a2222222-2222-2222-2222-222222222222</CredentialId>
    <Triggers><TriggerClass><TriggerType>File</TriggerType><Description>Recursive UNC watch \\\\filesrv01\\edi\\inbox\\*.edi</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Validate &amp; Stage EDI</Name><TaskType>PowerShell</TaskType><CredentialId>a2222222-2222-2222-2222-222222222222</CredentialId></TaskClass>
      <TaskClass><Name>Archive Processed Files</Name><TaskType>Archive</TaskType></TaskClass>
      <TaskClass><Name>Move to Processed Share</Name><TaskType>FileCopy</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>SQL Warehouse Nightly ETL</Name><Group>Data Ops</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Daily 02:15 AM</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Run SSIS Billing Package</Name><TaskType>SSIS</TaskType></TaskClass>
      <TaskClass><Name>Rebuild Warehouse Indexes</Name><TaskType>SQL</TaskType><ConnectionId>c1003</ConnectionId></TaskClass>
    </Tasks>
    <Flows><FlowClass><OnError>NotifyOps</OnError></FlowClass></Flows>
  </JobClass>
  <JobClass><Name>AD Stale User Offboarding</Name><Group>IT Infrastructure</Group><Active>true</Active><CredentialId>a3333333-3333-3333-3333-333333333333</CredentialId>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Weekdays 06:00 AM</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Disable 90-Day Inactive AD Accounts</Name><TaskType>ActiveDirectory</TaskType></TaskClass>
      <TaskClass><Name>Post Audit Webhook</Name><TaskType>HTTP</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Print Spooler Auto-Heal</Name><Group>IT Infrastructure</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Service</TriggerType><Description>Trigger when Spooler stops</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Restart Spooler Service</Name><TaskType>Service</TaskType></TaskClass>
      <TaskClass><Name>Alert Helpdesk</Name><TaskType>Email</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Legacy Mapped-Drive Export</Name><Group>Finance MFT</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Hourly</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Export Payroll Batch</Name><TaskType>Execute</TaskType><Command>M:\\Payroll\\export_batch.exe {USERVAR(BatchDate)}</Command></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Executive Monthly SSRS Board Pack</Name><Group>Reporting</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>1st of Month 05:00 AM</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Render SSRS Executive PDF</Name><TaskType>SSRS</TaskType></TaskClass>
      <TaskClass><Name>Email Board Pack</Name><TaskType>Email</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>S3 Offsite Log Archival</Name><Group>Compliance</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Sunday 01:00 AM</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Compress IIS Logs</Name><TaskType>Archive</TaskType></TaskClass>
      <TaskClass><Name>Upload Archive to S3</Name><TaskType>S3Upload</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Security Event 4740 Lockout Alert</Name><Group>Security</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>EventLog</TriggerType><Description>Security Log Event ID 4740</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Enrich Lockout Source</Name><TaskType>PowerShell</TaskType></TaskClass>
      <TaskClass><Name>Send SOC Webhook</Name><TaskType>HTTP</TaskType></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Linux App Server Cache Purge</Name><Group>IT Infrastructure</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>HTTP</TriggerType><Description>Webhook from CI deploy</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Run Remote SSH Flush</Name><TaskType>SSH</TaskType><ConnectionId>c1004</ConnectionId></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Partner FTPS Inventory Sync</Name><Group>Supply Chain</Group><Active>true</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Every 30 minutes</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Query Inventory SQL</Name><TaskType>SQL</TaskType><ConnectionId>c1002</ConnectionId></TaskClass>
      <TaskClass><Name>Push via FTPS</Name><TaskType>FTPS</TaskType><ConnectionId>c1005</ConnectionId></TaskClass>
    </Tasks>
  </JobClass>
  <JobClass><Name>Legacy Macro Spreadsheet Rollup</Name><Group>Reporting</Group><Active>false</Active>
    <Triggers><TriggerClass><TriggerType>Time</TriggerType><Description>Disabled legacy job</Description></TriggerClass></Triggers>
    <Tasks>
      <TaskClass><Name>Refresh Excel Workbook</Name><TaskType>Excel</TaskType></TaskClass>
    </Tasks>
  </JobClass>
</ArrayOfJobClass>`,
    },

    windows_task_scheduler: {
      fileName: 'Nightly_ERP_Sync.xml',
      text: `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\\Finance\\Nightly_ERP_Sync</URI>
    <Description>Exports GL journal and uploads via WinSCP</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T02:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>CORP\\svc_erp_batch</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-File M:\\Scripts\\Sync-ERP.ps1</Arguments>
    </Exec>
    <Exec>
      <Command>C:\\Program Files (x86)\\WinSCP\\WinSCP.com</Command>
      <Arguments>/script=C:\\Scripts\\upload.txt</Arguments>
    </Exec>
  </Actions>
</Task>`,
    },

    robotask: {
      fileName: 'Partner_MFT_and_Invoice_Monitor.tsk',
      text: `;*****************************
;* RoboTask Task file
;* Do not edit in text editor!
;*****************************
[Root]
Name=STRING|"Partner MFT Watch & GUI Alert"
Enabled=INTEGER|1
Folder=STRING|"Operations"

[Events]
Event1=FOLDER

[Events\\Event1]
EventID=STRING|"E_FILE_MONITOR"
Enabled=INTEGER|1

[Actions]
Action1=FOLDER
Action2=FOLDER
Action3=FOLDER
Action4=FOLDER

[Actions\\Action1]
ActionID=STRING|"A_SFTP_DOWNLOAD"
Name=STRING|"Pull Partner Manifests"

[Actions\\Action2]
ActionID=STRING|"A_ZIP_UNPACK"
Name=STRING|"Extract Daily Zip"

[Actions\\Action3]
ActionID=STRING|"A_SQL_QUERY"
Name=STRING|"Load Staging Table"

[Actions\\Action4]
ActionID=STRING|"A_DIALOG_MESSAGE"
Name=STRING|"Popup Completion Alert"
`,
    },

    crontab: {
      fileName: 'ops-server.crontab',
      text: `# Production Ops Crontab (Sample)
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

0 2 * * * /usr/local/bin/backup-db.sh | gzip > /var/backups/db.sql.gz 2>&1 >/dev/null
*/15 * * * * sftp -b /opt/mft/fetch.batch partner@sftp.example.com
30 4 * * 1-5 /usr/bin/pwsh -File /opt/scripts/reconcile_gl.ps1
0 * * * * curl -fsS https://internal.corp.local/api/health-ping
@reboot /opt/agents/start-watchdog.sh
`,
    },
  };

  return {
    TRIGGER_CATALOG,
    TASK_CATALOG,
    detectFormat,
    parseVisualCronXml,
    parseWindowsTaskXml,
    parseRoboTaskTsk,
    parseCrontabText,
    parseMultipleInputs,
    analyzeJobs,
    buildRedactedSummary,
    SAMPLES,
  };
});
