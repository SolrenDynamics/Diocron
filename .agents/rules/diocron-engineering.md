---
trigger: always_on
---
# Diocron Engineering Constitution (Solren Dynamics)

All code, installers, docs, and architectural decisions in this repository MUST obey these non-negotiable guardrails:

1. **Runtime & Lifecycle:**
   - Phase 2+ Windows Server Engine MUST target **`.NET 10 LTS`** (`net10.0-windows`, supported through Nov 14, 2028). NEVER target `.NET 8` or `.NET 9` (both reached End of Support on Nov 10, 2026).
   - Embedded state uses **SQLite in WAL mode** (zero external SQL Server/Postgres dependency required to install Diocron).
   - Zero Docker, zero Linux sidecars, zero Node.js runtime requirement on customer Windows Servers.

2. **Installer & Code Signing Cost Guardrails:**
   - Use **WiX Toolset v5.0.2** (free MS-RL license) or **Inno Setup 6** for installer packaging. NEVER upgrade to **WiX v6+** (which requires FireGiant's paid Open Source Maintenance Fee).
   - Code signing uses **Azure Artifact Signing** (Basic plan, $9.99/mo) via `windows-latest` GitHub Actions OIDC—never ship unsigned binaries to production Windows Servers.

3. **Security & Competitive Moat (Why Diocron Beats Dagu & Legacy Tools):**
   - **Per-Step AD Run-As:** Support per-step Windows credential impersonation (`LogonUser` + `WindowsIdentity.RunImpersonated`)—never force all steps under `LocalSystem`.
   - **DPAPI Secret Isolation:** Encrypt stored credentials/SSH keys with Windows DPAPI (`DataProtectionScope.LocalMachine` + entropy); never expose raw secrets to UI operators or job logs.
   - **Offline Air-Gap Ed25519 Licensing:** License keys MUST validate 100% locally via Ed25519 public key embedded in the binary. ZERO phone-home checks, ZERO subscription kill switches.
   - **Phase 1 Analyzer Zero-Upload Rule:** The browser Migration Analyzer must stay 100% client-side with zero third-party CDN JS dependencies and must automatically skip credential/connection/key XMLs inside uploaded ZIP archives.

4. **Licensing & Commercial Stack:**
   - Merchant of Record: **Polar.sh** (Solren Dynamics).
   - Support contact: `SolrenDynamics@gmail.com`.
   - Pricing ladder: Single (`$249`, 1 prod + 1 non-prod), Pro (`$499`, 3+3), Business (`$999`, 10 servers), Site (`$1,999`, unlimited), optional 40%/yr update maintenance.
