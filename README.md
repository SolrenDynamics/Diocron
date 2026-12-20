# Diocron — Windows Server Job Scheduler & Offline Migration Analyzer

**Built by [Solren Dynamics](https://github.com/SolrenDynamics)** · **Live Offline Analyzer:** https://solrendynamics.github.io/Diocron/

Diocron is a modern `.NET 10 LTS` Windows Server job and file-watcher scheduler designed as a clean, perpetually licensed alternative to VisualCron, legacy Task Scheduler sprawl, and desktop macro tools.

This repository hosts **Phase 0**: the free, 100% client-side offline **Multi-Scheduler Migration Readiness Analyzer**, read-only PowerShell bulk exporter (`scripts/Export-SchedulerAudit.ps1`), **VisualCron Jan 1, 2027 Renewal TCO Calculator**, and **Early Access** portal.

## Supported Migration Analyzer Formats (100% Client-Side)
- **VisualCron:** `VC-Settings.zip` (Store & Deflate) or raw `jobs.xml` *(automatically ignores credential, connection, certificate, PGP, and SSH key files)*
- **Windows Task Scheduler:** `.xml` exports (UTF-16 LE/BE with BOM or UTF-8, single/multi-file or folder drop) — plus `scripts/Export-SchedulerAudit.ps1` for read-only bulk export
- **RoboTask:** `.tsk` INI task exports (detects headless server steps vs. interactive desktop GUI macros)
- **Linux / Unix Crontab:** `.cron` / `.txt` files or direct text paste

## Air-Gap & Zero-Upload Architecture
- Zero external JavaScript libraries or CDNs
- Zero cookies, analytics trackers, or file uploads
- Downloads standalone HTML Change-Control Audit Reports (`diocron-migration-report.html`) and JSON inventories with optional hostname/path redaction

## Running Offline Tests
```bash
node tests/parsers.test.js
```

## Contact
Support & early-access inquiries: `SolrenDynamics@gmail.com`
