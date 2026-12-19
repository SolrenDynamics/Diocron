/**
 * Offline unit tests for Diocron ZIP reader, UTF-16 BOM decoder,
 * all 4 scheduler parsers, readiness classifier, and redacted HTML report exporter.
 */
const assert = require('assert');
const zlib = require('zlib');
const DiocronZip = require('../js/zip-reader');
const DiocronParsers = require('../js/parsers');
const DiocronExport = require('../js/report-export');

/**
 * Helper: build a valid real Deflate-compressed ZIP buffer in memory (no external deps)
 */
function buildTestZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const method = entry.method === 0 ? 0 : 8;
    const compBuf = method === 8 ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const flags = entry.encrypted ? 0x01 : 0x00;

    // Local file header (30 bytes + name)
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(flags, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(0, 14); // crc (not checked by extractor)
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);

    localParts.push(lh, nameBuf, compBuf);

    // Central directory header (46 bytes + name)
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
  // 1. VisualCron Sample XML
  const vcRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.visualcron.fileName, text: DiocronParsers.SAMPLES.visualcron.text },
  ]);
  assert.strictEqual(vcRes.sourceLabel, 'VisualCron');
  assert.strictEqual(vcRes.summary.totalJobs, 12);
  assert.strictEqual(vcRes.summary.activeJobs, 11);
  assert.strictEqual(vcRes.summary.inactiveJobs, 1);
  assert.ok(vcRes.summary.readyJobs >= 6, 'Expected at least 6 native ready VC jobs');
  assert.ok(vcRes.summary.partialJobs >= 2, 'Expected SSIS/AD/S3 partial VC jobs');
  assert.ok(vcRes.summary.manualJobs >= 2, 'Expected SSRS/Excel manual VC jobs');
  assert.ok(vcRes.summary.credentialReferences >= 3, 'Expected AD/Credential references counted');
  console.log('✓ Test 1 passed: VisualCron XML (12 jobs, readiness=' + vcRes.summary.readinessScore + '%)');

  // 2. Real Deflate ZIP Extraction (VC-Settings.zip)
  const zipBuf = buildTestZip([
    { name: 'jobs.xml', data: DiocronParsers.SAMPLES.visualcron.text, method: 8 },
    { name: 'credentials.xml', data: '<Credentials><Secret>DO_NOT_READ</Secret></Credentials>', method: 8 },
  ]);
  const extracted = await DiocronZip.extractZip(zipBuf);
  assert.strictEqual(extracted.length, 2);
  const jobsEntry = extracted.find((e) => e.name === 'jobs.xml');
  assert.ok(jobsEntry && jobsEntry.text().includes('ERP Nightly Invoice SFTP Pull'));
  console.log('✓ Test 2 passed: Deflate ZIP extraction (VC-Settings.zip)');

  // 3. Encrypted ZIP Error Message
  const encZip = buildTestZip([
    { name: 'jobs.xml', data: 'encrypted-bytes', method: 8, encrypted: true },
  ]);
  let encFailed = false;
  try {
    await DiocronZip.extractZip(encZip);
  } catch (err) {
    encFailed = /password-encrypted/i.test(err.message);
  }
  assert.ok(encFailed, 'Expected clear password-encrypted ZIP error');
  console.log('✓ Test 3 passed: Password-encrypted ZIP cleanly rejected with guidance');

  // 4. Windows Task Scheduler UTF-16 LE with BOM
  const wtsText = DiocronParsers.SAMPLES.windows_task_scheduler.text;
  const utf16Bom = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(wtsText, 'utf16le')]);
  const decoded = DiocronZip.decodeTextBuffer(utf16Bom);
  assert.ok(decoded.includes('Nightly_ERP_Sync'));
  const wtsRes = DiocronParsers.parseMultipleInputs([{ name: 'Nightly_ERP_Sync.xml', text: decoded }]);
  assert.strictEqual(wtsRes.sourceLabel, 'Windows Task Scheduler');
  assert.strictEqual(wtsRes.summary.totalJobs, 1);
  assert.ok(
    wtsRes.hazards.some((h) => /InteractiveToken/i.test(h.message)),
    'Expected InteractiveToken hazard detected'
  );
  assert.ok(
    wtsRes.hazards.some((h) => /mapped drive/i.test(h.message)),
    'Expected M:\\ mapped drive hazard detected'
  );
  console.log('✓ Test 4 passed: Windows Task Scheduler UTF-16 LE BOM + InteractiveToken/Drive hazards');

  // 5. RoboTask .tsk INI format
  const rtRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.robotask.fileName, text: DiocronParsers.SAMPLES.robotask.text },
  ]);
  assert.strictEqual(rtRes.sourceLabel, 'RoboTask');
  assert.strictEqual(rtRes.summary.totalJobs, 1);
  assert.strictEqual(rtRes.jobs[0].tasks.length, 4);
  assert.strictEqual(rtRes.jobs[0].readiness, 'manual'); // because of A_DIALOG_MESSAGE
  console.log('✓ Test 5 passed: RoboTask .tsk INI parser + GUI macro flagging');

  // 6. Crontab parser
  const cronRes = DiocronParsers.parseMultipleInputs([
    { name: DiocronParsers.SAMPLES.crontab.fileName, text: DiocronParsers.SAMPLES.crontab.text },
  ]);
  assert.strictEqual(cronRes.sourceLabel, 'Crontab');
  assert.strictEqual(cronRes.summary.totalJobs, 5);
  assert.ok(cronRes.hazards.some((h) => /MAILTO/i.test(h.message)));
  assert.ok(cronRes.hazards.some((h) => /stderr/i.test(h.message)));
  console.log('✓ Test 6 passed: Crontab parser (5 jobs + MAILTO/stderr hazards)');

  // 7. Standalone HTML Report & Redaction Guarantee
  const redactedHtml = DiocronExport.buildStandaloneHtmlReport(vcRes, true);
  assert.ok(redactedHtml.includes('Diocron Migration Readiness Audit'));
  assert.ok(!redactedHtml.includes('ERP Nightly Invoice SFTP Pull'), 'Redacted report must strip job names');
  assert.ok(!redactedHtml.includes('filesrv01'), 'Redacted report must strip UNC hostnames');
  const redactedSummary = DiocronParsers.buildRedactedSummary(vcRes);
  assert.ok(!redactedSummary.includes('ERP Nightly'), 'Redacted summary must contain zero job names');
  console.log('✓ Test 7 passed: Standalone HTML report & strict path/name redaction');

  console.log('\nALL 7 DIOCRON PARSER & EXPORT TESTS PASSED.');
}

runTests().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
