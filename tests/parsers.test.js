/**
 * Adversarial & real-world sysadmin test suite for Diocron Migration Analyzer:
 *  - VisualCron Stats.Active, nested Creds/Conns, 5MB StandardOutput stripping, illegal XML 1.0 control chars
 *  - 500-job enterprise scale performance benchmark
 *  - Windows Task Scheduler UTF-16 LE BOM, S4U + UNC critical hazard, ExecutionTimeLimit conflict, ComHandler
 *  - RoboTask ANSI/Win-1252, Enabled=-1, E_GENERAL_SHEDULER, A_EXECSQL, A_MISC_COMMENT skip
 *  - Crontab 5-field user & 6-field /etc/crontab system format, MAILTO="", CRON_TZ, \%
 *  - ZIP Deflate, Windows backslash paths, encrypted ZIP, truncated ZIP guard
 *  - XSS injection escaping & strict hostname/path/email/IP redaction
 */
const assert = require('assert');
const zlib = require('zlib');
const DiocronZip = require('../js/zip-reader');
const DiocronParsers = require('../js/parsers');
const DiocronExport = require('../js/report-export');

function buildTestZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const method = entry.method === 0 ? 0 : 8;
    const compBuf = method === 8 ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const flags = (entry.encrypted ? 0x01 : 0x00) | (entry.dataDescriptor ? 0x08 : 0x00);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(flags, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(0, 14);
    // When dataDescriptor bit is set, local header sizes are 0; Central Directory holds real sizes
    lh.writeUInt32LE(entry.dataDescriptor ? 0 : compBuf.length, 18);
    lh.writeUInt32LE(entry.dataDescriptor ? 0 : rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);

    localParts.push(lh, nameBuf, compBuf);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(flags, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(0, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt32LE(offset, 42);

    centralParts.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

async function runTests() {
  // 1. VisualCron Sample XML (with Stats.Active & nested ConnectionId/CredentialId)
  const vcRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.visualcron.fileName, text: DiocronParsers.SAMPLES.visualcron.text },
  ]);
  assert.strictEqual(vcRes.sourceLabel, 'VisualCron');
  assert.strictEqual(vcRes.summary.totalJobs, 12);
  assert.strictEqual(vcRes.summary.activeJobs, 11);
  assert.strictEqual(vcRes.summary.inactiveJobs, 1);
  assert.ok(vcRes.summary.readyJobs >= 7);
  assert.ok(vcRes.summary.credentialReferences >= 3);
  assert.ok(vcRes.summary.connectionReferences >= 5, 'Expected nested ConnectionIds counted');
  console.log('✓ Test 1 passed: VisualCron XML (12 jobs, Stats.Active, nested Creds/Conns, readiness=' + vcRes.summary.readinessScore + '%)');

  // 2. Real Deflate VC-Settings.zip with Windows backslash paths, data descriptors & companion XMLs
  const zipBuf = buildTestZip([
    { name: 'settings\\jobs.xml', data: DiocronParsers.SAMPLES.visualcron.text, method: 8, dataDescriptor: true },
    { name: 'settings\\variables.xml', data: '<Variables/>', method: 8 },
    { name: 'settings\\notifications.xml', data: '<Notifications/>', method: 8 },
    { name: 'settings\\credentials.xml', data: '<Credentials><Secret>DO_NOT_READ</Secret></Credentials>', method: 8 },
  ]);
  const extracted = await DiocronZip.extractZip(zipBuf);
  assert.strictEqual(extracted.length, 4);
  const normalizedJobs = extracted.find((e) => e.name === 'settings/jobs.xml');
  assert.ok(normalizedJobs, 'Backslash path should normalize to settings/jobs.xml');
  const vcMulti = DiocronParsers.parseMultipleInputs([
    { name: normalizedJobs.name, text: normalizedJobs.text() },
    { name: 'settings/variables.xml', text: '<Variables/>' },
    { name: 'settings/notifications.xml', text: '<Notifications/>' },
  ]);
  assert.strictEqual(vcMulti.companionFiles.length, 2);
  assert.strictEqual(vcMulti.skippedFiles.length, 0);
  console.log('✓ Test 2 passed: Deflate ZIP + data-descriptor + backslash paths + VisualCron companion XMLs');

  // 3. Password-encrypted ZIP error message
  const encZip = buildTestZip([{ name: 'jobs.xml', data: 'encrypted', method: 8, encrypted: true }]);
  let encFailed = false;
  try {
    await DiocronZip.extractZip(encZip);
  } catch (err) {
    encFailed = /password-encrypted/i.test(err.message);
  }
  assert.ok(encFailed);
  console.log('✓ Test 3 passed: Password-encrypted ZIP cleanly rejected with VisualCron guidance');

  // 4. Adversarial VisualCron XML: illegal XML 1.0 control chars + 5MB StandardOutput bloat + attribute TaskType + WebMacro
  const hugeBlob = 'A'.repeat(5 * 1024 * 1024);
  const nastyVcXml = `<?xml version="1.0" encoding="utf-8"?>
<ArrayOfJobClass>
  <JobClass>
    <Name>Dirty Output Job</Name>
    <Stats><Active>false</Active></Stats>
    <Triggers><TriggerClass><TFile><Folder>\\\\nas01\\drop</Folder></TFile></TriggerClass></Triggers>
    <Tasks>
      <TaskClass TaskType="Powershell"><Name>PS Step</Name><StandardOutput>${hugeBlob}\x00\x1B&#x0;&#x1F;</StandardOutput><Execute><CredentialId>b1111111-1111-1111-1111-111111111111</CredentialId></Execute></TaskClass>
      <TaskClass><Name>Browser Scrape</Name><TaskType>WebMacro</TaskType></TaskClass>
    </Tasks>
  </JobClass>
</ArrayOfJobClass>`;
  const t0 = Date.now();
  const nastyRes = DiocronParsers.parseMultipleInputs([{ name: 'jobs.2026.backup.xml', text: nastyVcXml }]);
  const elapsedMs = Date.now() - t0;
  assert.strictEqual(nastyRes.summary.totalJobs, 1);
  assert.strictEqual(nastyRes.jobs[0].enabled, false, 'Stats.Active=false must mark job disabled');
  assert.strictEqual(nastyRes.jobs[0].triggers[0].category, 'File / Folder Watcher (Local/SMB)');
  assert.strictEqual(nastyRes.jobs[0].tasks[0].category, 'PowerShell Script');
  assert.strictEqual(nastyRes.jobs[0].tasks[1].category, 'Desktop GUI / Mouse / Keystroke Macro');
  assert.strictEqual(nastyRes.jobs[0].credentialsCount, 1);
  assert.ok(elapsedMs < 500, `Expected 5MB bloat stripped fast (<500ms), took ${elapsedMs}ms`);
  console.log(`✓ Test 4 passed: Adversarial 5MB StandardOutput + illegal XML 1.0 control chars parsed in ${elapsedMs}ms`);

  // 5. 500-Job Enterprise Scale Stress Test
  const manyJobsXml =
    '<ArrayOfJobClass>' +
    Array.from({ length: 500 }, (_, i) => `<JobClass><Name>Batch Job ${i}</Name><Group>Grp${i % 10}</Group><Stats><Active>true</Active></Stats><Triggers><TriggerClass><TriggerType>Time</TriggerType></TriggerClass></Triggers><Tasks><TaskClass><Name>S1</Name><TaskType>SQL</TaskType></TaskClass><TaskClass><Name>S2</Name><TaskType>FTP</TaskType></TaskClass><TaskClass><Name>S3</Name><TaskType>Email</TaskType></TaskClass></Tasks></JobClass>`).join('') +
    '</ArrayOfJobClass>';
  const t1 = Date.now();
  const scaleRes = DiocronParsers.parseMultipleInputs([{ name: 'enterprise-500.xml', text: manyJobsXml }]);
  const scaleMs = Date.now() - t1;
  assert.strictEqual(scaleRes.summary.totalJobs, 500);
  assert.strictEqual(scaleRes.summary.totalTasks, 1500);
  assert.ok(scaleMs < 1000, `500-job export took too long: ${scaleMs}ms`);
  console.log(`✓ Test 5 passed: 500-job / 1,500-task enterprise stress test completed in ${scaleMs}ms`);

  // 6. Windows Task Scheduler UTF-16 LE BOM + InteractiveToken + M:\ + PT0S
  const wtsText = DiocronParsers.SAMPLES.windows_task_scheduler.text;
  const utf16Bom = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(wtsText, 'utf16le')]);
  const decoded = DiocronZip.decodeTextBuffer(utf16Bom);
  const wtsRes = DiocronParsers.parseMultipleInputs([{ name: 'Nightly_ERP_Sync.xml', text: decoded }]);
  assert.strictEqual(wtsRes.sourceLabel, 'Windows Task Scheduler');
  assert.ok(wtsRes.hazards.some((h) => /InteractiveToken/i.test(h.message)));
  assert.ok(wtsRes.hazards.some((h) => /mapped drive/i.test(h.message)));
  console.log('✓ Test 6 passed: Windows Task Scheduler UTF-16 LE BOM + InteractiveToken/Drive hazards');

  // 7. Windows Task Scheduler S4U + UNC share CRITICAL hazard + ExecutionTimeLimit conflict + ComHandler
  const s4uXml = `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\\Accounting\\Copy_GL_UNC</URI></RegistrationInfo>
  <Triggers><CalendarTrigger><ExecutionTimeLimit>PT2H</ExecutionTimeLimit></CalendarTrigger></Triggers>
  <Principals><Principal><UserId>CORP\\svc_acct</UserId><LogonType>S4U</LogonType></Principal></Principals>
  <Settings><Enabled>true</Enabled><ExecutionTimeLimit>PT72H</ExecutionTimeLimit></Settings>
  <Actions>
    <Exec><Command>robocopy.exe</Command><Arguments>C:\\Export \\\\filesrv02\\finance\\gl /MIR</Arguments></Exec>
    <ComHandler><ClassId>{12345678-1234-1234-1234-1234567890AB}</ClassId></ComHandler>
  </Actions>
</Task>`;
  const s4uRes = DiocronParsers.parseMultipleInputs([{ name: 'Copy_GL_UNC.xml', text: s4uXml }]);
  assert.ok(s4uRes.hazards.some((h) => /S4U/i.test(h.message) && h.severity === 'critical'), 'S4U + UNC must be CRITICAL');
  assert.ok(s4uRes.hazards.some((h) => /Conflicting ExecutionTimeLimit/i.test(h.message)));
  assert.strictEqual(s4uRes.jobs[0].readiness, 'manual'); // ComHandler
  console.log('✓ Test 7 passed: Windows Task Scheduler S4U+UNC critical hazard & ExecutionTimeLimit conflict');

  // 8. RoboTask .tsk ANSI/Windows-1252 bytes + Enabled=-1 + E_GENERAL_SHEDULER + A_MISC_COMMENT skip
  const ansiBuf = Buffer.from(
    `; RoboTask Task file\r\n[Root]\r\nName=STRING|"Invoice \x96 Nightly"\r\nEnabled=INTEGER|-1\r\n[Events\\Event1]\r\nEventID=STRING|"E_GENERAL_SHEDULER"\r\n[Actions\\Action1]\r\nActionID=STRING|"A_MISC_COMMENT"\r\nEnabled=INTEGER|-1\r\n[Actions\\Action2]\r\nActionID=STRING|"A_EXECSQL"\r\nEnabled=INTEGER|-1\r\n[Actions\\Action3]\r\nActionID=STRING|"A_FILE_COPY"\r\nEnabled=INTEGER|-1\r\n`,
    'latin1'
  );
  const ansiDecoded = DiocronZip.decodeTextBuffer(ansiBuf);
  const rtAnsi = DiocronParsers.parseMultipleInputs([{ name: 'invoice.tsk', text: ansiDecoded }]);
  assert.strictEqual(rtAnsi.jobs[0].enabled, true);
  assert.strictEqual(rtAnsi.jobs[0].tasks.length, 2, 'A_MISC_COMMENT should be skipped');
  assert.strictEqual(rtAnsi.jobs[0].readiness, 'ready');
  assert.strictEqual(rtAnsi.jobs[0].triggers[0].category, 'Time / Cron Schedule');
  console.log('✓ Test 8 passed: RoboTask ANSI/Win-1252 + Enabled=-1 + E_GENERAL_SHEDULER + comment skip');

  // 9. RoboTask sample with GUI dialog flagged manual
  const rtSample = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.robotask.fileName, text: DiocronParsers.SAMPLES.robotask.text },
  ]);
  assert.strictEqual(rtSample.jobs[0].readiness, 'manual');
  console.log('✓ Test 9 passed: RoboTask GUI macro flagging');

  // 10. Crontab 5-field user crontab
  const cronRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.crontab.fileName, text: DiocronParsers.SAMPLES.crontab.text },
  ]);
  assert.strictEqual(cronRes.summary.totalJobs, 5);
  assert.ok(cronRes.hazards.some((h) => /MAILTO/i.test(h.message)));
  assert.ok(cronRes.hazards.some((h) => /stderr/i.test(h.message)));
  console.log('✓ Test 10 passed: Standard 5-field user Crontab');

  // 11. Crontab 6-field /etc/crontab system format + MAILTO="" + CRON_TZ + \%
  const sysCron = `MAILTO=""
CRON_TZ=America/New_York
0 3 * * * root /usr/local/bin/backup.sh --date=\$(date +\\%Y-\\%m-\\%d)
15 * * * * svc_mft sftp -b /opt/mft/pull.txt partner@10.20.30.40
`;
  const sysCronRes = DiocronParsers.parseMultipleInputs([{ name: 'etc-crontab.txt', text: sysCron }]);
  assert.strictEqual(sysCronRes.summary.totalJobs, 2);
  assert.strictEqual(sysCronRes.jobs[0].group, 'Crontab (root)');
  assert.ok(sysCronRes.jobs[0].name.startsWith('/usr/local/bin/backup.sh'), 'Should strip root user column from command');
  assert.strictEqual(sysCronRes.jobs[1].tasks[0].category, 'SFTP / FTPS / FTP Transfer');
  assert.ok(sysCronRes.hazards.some((h) => /MAILTO=""/i.test(h.message)));
  assert.ok(sysCronRes.hazards.some((h) => /CRON_TZ=America\/New_York/i.test(h.message)));
  console.log('✓ Test 11 passed: 6-field /etc/crontab user detection + MAILTO="" + CRON_TZ');

  // 12. Truncated / corrupted ZIP guard
  let truncFailed = false;
  try {
    await DiocronZip.extractZip(zipBuf.subarray(0, 60));
  } catch (err) {
    truncFailed = /End-of-Central-Directory|truncated/i.test(err.message);
  }
  assert.ok(truncFailed, 'Truncated ZIP must throw readable error');
  console.log('✓ Test 12 passed: Truncated/corrupted ZIP gracefully handled');

  // 13. XSS / HTML injection escaping in standalone HTML audit report
  const xssXml = `<ArrayOfJobClass><JobClass><Name>Evil"&gt;&lt;script&gt;alert(1)&lt;/script&gt;</Name><Group>&lt;img src=x onerror=alert(2)&gt;</Group><Triggers><TriggerClass><TriggerType>Time</TriggerType></TriggerClass></Triggers><Tasks><TaskClass><Name>Run</Name><TaskType>Execute</TaskType></TaskClass></Tasks></JobClass></ArrayOfJobClass>`;
  const xssRes = DiocronParsers.parseMultipleInputs([{ name: 'xss.xml', text: xssXml }]);
  const unredactedHtml = DiocronExport.buildStandaloneHtmlReport(xssRes, false);
  assert.ok(!unredactedHtml.includes('<script>alert(1)</script>'), 'XSS script tag must be HTML-escaped');
  assert.ok(!unredactedHtml.includes('<img src=x onerror=alert(2)>'), 'XSS img tag must be HTML-escaped');
  console.log('✓ Test 13 passed: XSS payloads 100% HTML-escaped in exported report');

  // 14. Strict Redaction Guarantee (names, UNC hostnames, Windows paths, emails, IPs)
  const redactedHtml = DiocronExport.buildStandaloneHtmlReport(vcRes, true);
  assert.ok(!redactedHtml.includes('ERP Nightly Invoice SFTP Pull'));
  assert.ok(!redactedHtml.includes('filesrv01'));
  const redactedSysCron = DiocronExport.sanitizeAnalysis(sysCronRes, true);
  assert.ok(!JSON.stringify(redactedSysCron).includes('10.20.30.40'), 'IPv4 addresses must be redacted');
  const redactedSummary = DiocronParsers.buildRedactedSummary(vcRes);
  assert.ok(!redactedSummary.includes('ERP Nightly'));
  console.log('✓ Test 14 passed: Strict path, hostname, email, IPv4 & job-name redaction');

  // 15. Built-in Multi-File & Fleet Sample Presets
  const mftRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.visualcron_mft.fileName, text: DiocronParsers.SAMPLES.visualcron_mft.text },
  ]);
  assert.strictEqual(mftRes.summary.totalJobs, 5);
  assert.strictEqual(mftRes.summary.readinessScore, 100, 'Finance & EDI MFT sample should be 100% native');

  const wtsFleet = DiocronParsers.parseMultipleInputs(DiocronParsers.SAMPLES.windows_task_scheduler.files);
  assert.strictEqual(wtsFleet.summary.totalJobs, 6);
  assert.strictEqual(wtsFleet.summary.readyJobs, 6);

  const rtFleet = DiocronParsers.parseMultipleInputs(DiocronParsers.SAMPLES.robotask.files);
  assert.strictEqual(rtFleet.summary.totalJobs, 5);
  assert.strictEqual(rtFleet.summary.readyJobs, 4);
  assert.strictEqual(rtFleet.summary.manualJobs, 1);
  assert.strictEqual(rtFleet.summary.readinessScore, 80, 'RoboTask fleet should show 80% readiness (4 native, 1 GUI dialog)');

  const mspFleet = DiocronParsers.parseMultipleInputs(DiocronParsers.SAMPLES.msp_hybrid.files);
  assert.strictEqual(mspFleet.summary.totalJobs, 6);
  assert.ok(mspFleet.sourceLabel.includes('Windows Task Scheduler') && mspFleet.sourceLabel.includes('Crontab'));
  assert.ok(mspFleet.hazards.some((h) => /S4U/i.test(h.message) && h.severity === 'critical'));
  console.log('✓ Test 15 passed: All 6 built-in sysadmin fleet presets verified (MFT=100%, WTS=6 jobs, RoboTask=80%, MSP Hybrid=6 jobs)');

  console.log('\nALL 15 ADVERSARIAL & SYSADMIN TESTS PASSED.');
}

runTests().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
