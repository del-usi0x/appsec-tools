# appsec-tools

One PowerShell command that runs a full application-security check on a Node.js / Next.js
project before it ships: leaked secrets, vulnerable dependencies, static analysis, runtime (usually what sloppers need)
security-header checks and an OWASP ZAP scan against the locally running production build.

The output is a single `SUMMARY.txt` with PASS/FAIL per stage plus the detailed report of
every tool, so the result can be reviewed like a SOC ticket: what was checked, what failed,
where the evidence is.

## Pipeline

| Stage | Tool | What it catches |
|---|---|---|
| 1. Secrets | [Gitleaks](https://github.com/gitleaks/gitleaks) | API keys, tokens and passwords committed to the source tree |
| 2. Dependencies | `npm audit` + [OSV-Scanner](https://github.com/google/osv-scanner) | Known-vulnerable packages, checked against two independent databases |
| 3. Static analysis | [Semgrep](https://semgrep.dev) (`p/typescript`, `p/react`, `p/nextjs`, `p/owasp-top-ten`, `p/secrets`) | XSS sinks, injection, insecure React/Next.js patterns, OWASP Top 10 |
| 4. Runtime checks | project script `scripts/security-check.mjs` | Security headers, CSP and nonce uniqueness, Trusted Types, exposed source maps, hidden files, error pages |
| 5. Dynamic scan | [OWASP ZAP](https://www.zaproxy.org) quick scan | Spider plus active attacks (XSS, injection, path traversal) |

The scan fails, if any stage fails, so it can gate a release or a CI job.

## Usage

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-AppSecScan.ps1 -ProjectPath "C:\path\to\your-nextjs-project"

# options
-Port 3010
-SkipZap
-JavaPath <path>
```

Reports are written to `<project>\security-reports\<timestamp>\` and that folder should be
GIT-IGNORED!!!, because reports can contain sensitive details.

## Requirements

- PowerShell 5.1+, Node.js and npm
- `gitleaks` and `osv-scanner` on PATH
- Semgrep in a virtual environment next to the script: `.venv\Scripts\semgrep.exe`
- OWASP ZAP 2.17 extracted to `zap\ZAP_2.17.0\` next to the script, and Java 17+
- in the target project: a `build` npm script and `scripts/security-check.mjs` for stage 4

Download every tool from its official source and verify the published SHA-256/SHA-512
checksum before use, sometimes it can be buggy.

## Safety

- ZAP only attacks `http://127.0.0.1:<Port>`, the build started by the script itself and bound
  to the loopback interface only, never
  an external host. Only scan applications you own or are authorized to test. But ofc you can setup it, also use it on your own risk if you want to check it on real infrastructure, the tool is not weak and at the same time it is not strong, you gotta be careful anyway.
- Semgrep downloads rules from the registry but runs with `--metrics=off`; source code does
  not leave the machine.
- Gitleaks runs with `--redact`, so findings in the report do not reprint the secret.

## Not covered

- TLS configuration and certificate on the real domain
- DNS and email security: SPF, DKIM, DMARC, CAA
- hosting account settings and MFA
- business-logic flaws (authorization, IDOR, race conditions), which need manual testing

If you have any suggestion or want to unlock the max potential of this tool, you can dm me. 
