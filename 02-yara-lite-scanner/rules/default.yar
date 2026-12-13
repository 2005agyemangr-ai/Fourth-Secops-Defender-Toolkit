// Bundled detection rules. Detection only: these match text/byte patterns, they do not run anything.

rule Suspicious_PowerShell_Download : script powershell
{
  meta:
    description = "PowerShell that downloads and executes remote content"
    severity = "high"
    mitre = "T1059.001"
  strings:
    $dl1 = "DownloadString" nocase
    $dl2 = "DownloadFile" nocase
    $dl3 = "Invoke-WebRequest" nocase
    $iex = /\b(IEX|Invoke-Expression)\b/ nocase
    $enc = "-EncodedCommand" nocase
    $hid = /-w(indowstyle)?\s+hidden/ nocase
  condition:
    ($iex and any of ($dl*)) or ($enc and $hid)
}

rule Webshell_PHP_Generic : webshell php
{
  meta:
    description = "PHP that feeds request input into code or command execution"
    severity = "high"
    mitre = "T1505.003"
  strings:
    $tag = "<?php" nocase
    $eval = /\beval\s*\(/ nocase
    $b64 = "base64_decode" nocase
    $in1 = "$_POST"
    $in2 = "$_REQUEST"
    $in3 = "$_GET"
    $sys1 = "shell_exec" nocase
    $sys2 = "passthru" nocase
    $sys3 = /\bsystem\s*\(/ nocase
  condition:
    $tag and any of ($in*) and (($eval or $b64) or any of ($sys*))
}

rule Embedded_Private_Key : secrets
{
  meta:
    description = "Private key material stored in a file"
    severity = "critical"
    mitre = "T1552.004"
  strings:
    $k = /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----/
  condition:
    $k
}

rule Reverse_Shell_Oneliner : shell
{
  meta:
    description = "Common reverse-shell command patterns"
    severity = "high"
    mitre = "T1059"
  strings:
    $bash = /bash\s+-i\s+>&\s*\/dev\/tcp\//
    $nc = /\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba)?sh/
    $pty = "pty.spawn"
    $tcp = "System.Net.Sockets.TcpClient"
    $stream = "GetStream"
  condition:
    any of ($bash, $nc, $pty) or ($tcp and $stream)
}

rule Cryptominer_Config : miner
{
  meta:
    description = "Cryptocurrency miner configuration or command line"
    severity = "medium"
    mitre = "T1496"
  strings:
    $s1 = "stratum+tcp://" nocase
    $s2 = "xmrig" nocase
    $s3 = "cryptonight" nocase
    $s4 = "--donate-level" nocase
    $s5 = "minexmr" nocase
  condition:
    2 of them
}

rule Credential_Dumping_Tool_Strings : credential_access
{
  meta:
    description = "Strings associated with credential-dumping tooling"
    severity = "high"
    mitre = "T1003.001"
  strings:
    $a = "sekurlsa::logonpasswords" nocase
    $b = "gentilkiwi" nocase
    $c = "lsadump::" nocase
  condition:
    any of them
}

rule Windows_Executable_PE : executable
{
  meta:
    description = "Windows PE executable (unexpected where only documents belong)"
    severity = "low"
    mitre = "T1204.002"
  strings:
    $mz = { 4D 5A }
    $dos = "This program cannot be run in DOS mode"
  condition:
    $mz at 0 and $dos
}

rule Linux_Executable_ELF : executable
{
  meta:
    description = "Linux ELF executable (unexpected where only documents belong)"
    severity = "low"
  strings:
    $elf = { 7F 45 4C 46 }
  condition:
    $elf at 0 and filesize > 64
}
