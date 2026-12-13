# 02 · YARA-lite File Scanner

A small **detection-rule engine for files**, written from scratch. You describe what suspicious content looks like in YARA-style rules; the scanner reports which files match, which strings hit, and where. It is detection only: it never executes anything. The previous toolkit's rule engine matched log lines; this one matches file contents.

## The rule language
```
rule Suspicious_PowerShell_Download : script powershell
{
  meta:
    description = "PowerShell that downloads and executes remote content"
    severity = "high"
    mitre = "T1059.001"
  strings:
    $dl1 = "DownloadString" nocase
    $iex = /\b(IEX|Invoke-Expression)\b/ nocase
    $mz  = { 4D 5A ?? 00 [2-4] 90 }
  condition:
    ($iex and any of ($dl*)) or #dl1 > 2
}
```
| Feature | Supported |
|---|---|
| String types | `"text"` (`nocase`, `wide`, `ascii`, `fullword`), `/regex/` (`nocase`), `{ hex }` with `??` wildcards and `[n]` / `[n-m]` jumps |
| Conditions | `and` `or` `not` `( )`, `$a`, `$a at 0`, `#a > 2`, `filesize < 1MB`, `any/all/none/N of them`, `N of ($prefix*)`, `true`/`false` |
| Not supported (on purpose) | modules (`pe`, `math`), `for` loops, `in (range)`, `xor`/`base64` modifiers |

Rule errors are clear (`rule X: condition references undefined string $b`), and duplicate names, bad severities and unterminated blocks are rejected before any file is scanned.

## Bundled rules (`rules/default.yar`)
PowerShell download-and-run, generic PHP webshell, embedded private key, reverse-shell one-liners, cryptominer config, credential-dumping tool strings, and Windows PE / Linux ELF executables sitting where documents belong.

## Usage
```bash
python yarascan.py --demo                         # generates harmless sample files at runtime and scans them
python yarascan.py ~/Downloads --min-severity medium
python yarascan.py project/ --rules my_rules.yar --exclude "*/node_modules/*" --json
python yarascan.py --list-rules
python yarascan.py suspicious_folder/ --alerts-json > alerts.json   # feed the SOC dashboard (project 03)
```
Real output of `--demo` (files are listed alphabetically; matches within a file by severity):
```
[CRITICAL] backup_key.txt: Embedded_Private_Key  (Private key material stored in a file)  $k@0
[HIGH    ] invoice_helper.ps1: Suspicious_PowerShell_Download  (PowerShell that downloads and executes remote content)  $dl1@60, $iex@29, $hid@16
[MEDIUM  ] miner.conf: Cryptominer_Config  (Cryptocurrency miner configuration or command line)  $s1@0, $s2@40, $s4@46
[LOW     ] tool.bin: Windows_Executable_PE  (Windows PE executable (unexpected where only documents belong))  $mz@0, $dos@120
[HIGH    ] upload.php: Webshell_PHP_Generic  (PHP that feeds request input into code or command execution)  $tag@0, $eval@7, $in1@12

Scanned 7 file(s): 5 flagged, 2 clean or skipped.
```
**Why the demo files are generated at runtime:** sample "malware-like" files stored in a repository or zip can be quarantined by antivirus. Here they are assembled in memory, scanned from a temporary folder and deleted, so nothing suspicious ever sits on your disk.

## Safety notes
- Files larger than `--max-size` (default 20 MB) are skipped, symlinks are not followed, and unreadable files are reported, not fatal.
- Python's `re` module has **no match timeout**, so a badly written regex can run for a very long time. Treat rule files as trusted code.
- Detection rules find *indicators*, not intent: several benign scripts contain the word `eval`. The bundled rules require combinations of indicators, and tests prove typical false-positive text stays clean.

## Tests
```bash
python -m unittest discover -s tests -v     # 31 tests
```

## Skills demonstrated
Recursive-descent parsing, regex/bytes handling, detection engineering (conditions, thresholds, false-positive guards), MITRE ATT&CK mapping.
