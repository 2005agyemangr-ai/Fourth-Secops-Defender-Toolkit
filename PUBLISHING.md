# Publishing checklist

## GitHub "About" description (paste into the gear icon next to About)
```
Five defensive security tools in Python: phishing URL detector, YARA-style file scanner, SOC dashboard generator, vulnerability report builder, and an offline AWS config auditor. Zero dependencies, 176 tests, CI security gate.
```
**Topics:** `security` `blue-team` `devsecops` `python` `yara` `phishing-detection` `soc` `aws-security` `threat-detection`

## First-time publish
1. Create an **empty** public repo named `Fourth-Secops-Defender-Toolkit` at https://github.com/new
   (leave README / .gitignore / license **unchecked**; they are already here). Creating the repo on the website is a required step: git commands cannot create it.
2. In this folder:
```bash
git init -b main
git add 01-phishing-url-detector && git commit -m "feat(01): phishing URL detector with homograph and typosquat detection"
git add 02-yara-lite-scanner && git commit -m "feat(02): YARA-style rule engine and bundled detection rules"
git add 03-soc-dashboard && git commit -m "feat(03): script-free SOC dashboard generator with XSS-safe output"
git add 04-vuln-report-builder && git commit -m "feat(04): vulnerability report builder (exposure vs banner-match)"
git add 05-cloud-config-auditor && git commit -m "feat(05): offline AWS IAM, security group and credential-report auditor"
git add . && git commit -m "ci: pinned security pipeline, codeql, dependabot, docs"
git remote add origin https://github.com/2005agyemangr-ai/Fourth-Secops-Defender-Toolkit.git
git push -u origin main
```
3. Open the **Actions** tab. *Security Pipeline* and *CodeQL* should finish green. If something is red, open the failed step and share its last ~30 lines.
4. Settings -> Advanced Security: enable **Secret protection** and **Push protection**.
5. Settings -> Branches: add a rule requiring the **Security gate** check.
6. Pin the repo on your profile.

## Already pushed an earlier toolkit into the same repo?
Use a new repo for this one (one toolkit per repo keeps each post self-contained).
