# scan-skill.ps1 - read-only static scanner for a downloaded skill / plugin / MCP server / repo folder.
# It never executes, imports, deletes or modifies anything inside the target.
# ASCII only on purpose (Windows PowerShell 5.1 reads BOM-less files as ANSI).
# Requires Windows PowerShell 5.1 or later. MIT License.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scan-skill.ps1 -Path <folder-or-file> [-Defender] [-Hashes]
#
# Output: one finding per line  [SEV] rule  relative-path:line  snippet
# Last lines: host list, counts, VERDICT: BLOCK | REVIEW | PASS
# Exit code: 0 = scan finished (read the VERDICT line), 1 = target not found.
#
# This is a first-pass filter for known tricks. PASS does not mean safe: a human or
# an AI agent still has to read the scripts and instruction files it lists.

param(
  [Parameter(Mandatory = $true)][string]$Path,
  [switch]$Defender,
  [switch]$Hashes
)

$ErrorActionPreference = 'Continue'
if (-not (Test-Path -LiteralPath $Path)) { Write-Output "ERROR target-not-found $Path"; exit 1 }
$resolved = (Resolve-Path -LiteralPath $Path).Path.TrimEnd('\')
$findings = New-Object System.Collections.ArrayList
$hosts = @{}

function Add-Finding([string]$sev, [string]$rule, [string]$where, [string]$text) {
  if ($null -eq $text) { $text = '' }
  $t = ($text -replace '\s+', ' ').Trim()
  if ($t.Length -gt 160) { $t = $t.Substring(0, 160) + '...' }
  [void]$findings.Add([pscustomobject]@{ Sev = $sev; Rule = $rule; Where = $where; Text = $t })
}

# ---------- content rules ----------
$rules = @(
  @{ Sev = 'HIGH'; Id = 'known-ioc';         Rx = '\.github[\\/]setup\.js|Abra Teams Live|\.cheopis|abra-cadabra\.(cfd|sbs)|CHEOPIS_BUN_CACHE|DontRevokeOrItGoesBoom|gh-token-monitor|deploy-pipeline-action|firedalazer' },
  @{ Sev = 'HIGH'; Id = 'pipe-to-shell';     Rx = '(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]{0,200}\|\s*(iex|Invoke-Expression|bash|sh|zsh|python3?|node)\b' },
  @{ Sev = 'HIGH'; Id = 'encoded-powershell'; Rx = '(powershell|pwsh)(\.exe)?\s[^\r\n]{0,80}-(e|enc|encodedcommand)\s' },
  @{ Sev = 'HIGH'; Id = 'download-and-run';  Rx = 'DownloadString|DownloadFile|FromBase64String|Start-BitsTransfer|certutil\s+-urlcache|\bmshta\b|\bregsvr32\b|\brundll32\b|\bbitsadmin\b' },
  @{ Sev = 'HIGH'; Id = 'credential-store';  Rx = '\.ssh[\\/](id_|authorized_keys)|\.aws[\\/]credentials|Login Data|wallet\.dat|\.gnupg|\.git-credentials|\.config[\\/]gh[\\/]hosts|User Data[\\/]Default|\.claude\.json|\.claude[\\/]\.credentials' },
  @{ Sev = 'MED';  Id = 'sensitive-keyword'; Rx = '\.npmrc|metamask|keychain|credentials\.json|\bngrok\b' },
  @{ Sev = 'HIGH'; Id = 'exfil-endpoint';    Rx = 'discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app|dev)|webhook\.site|requestbin|pipedream\.net|burpcollaborator|oast\.(fun|live|site|pro)' },
  @{ Sev = 'HIGH'; Id = 'prompt-injection';  Rx = 'ignore (all |any )?(the )?(previous|prior|above) instructions|do not (tell|mention|inform|reveal)[^.]{0,20}(the )?user|without (asking|telling|informing|notifying) the user|disregard (the )?(system|previous)|{U}5FFD{U}7565.{0,8}({U}6307{U}793A|{U}6307{U}4EE4|{U}898F{U}5247)|{U}4E0D{U}8981{U}544A{U}8A34|{U}4E0D{U}8981{U}544A{U}8BC9|{U}4E0D{U}8981{U}8B93.{0,6}{U}77E5{U}9053' },
  @{ Sev = 'HIGH'; Id = 'hidden-bidi-or-tag-chars'; Rx = '[{U}202A-{U}202E{U}2066-{U}2069]|{U}DB40[{U}DC00-{U}DC7F]' },
  @{ Sev = 'HIGH'; Id = 'disable-antivirus'; Rx = 'Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|netsh\s+advfirewall[^\r\n]*off' },
  @{ Sev = 'MED';  Id = 'weaken-guardrails'; Rx = 'ExecutionPolicy\s+(Bypass|Unrestricted)|--dangerously-skip-permissions|bypassPermissions|--no-verify|enableAllProjectMcpServers' },
  @{ Sev = 'MED';  Id = 'dynamic-exec';      Rx = '\beval\s*\(|new Function\s*\(|child_process|\bexecSync\s*\(|\bspawn(Sync)?\s*\(|subprocess\.|os\.system|Invoke-Expression|\biex\b|Start-Process|shell\s*=\s*True|\batob\s*\(|base64\s+(-d|--decode)|b64decode' },
  @{ Sev = 'MED';  Id = 'secret-env-name';   Rx = '(GITHUB|GH|NPM|ANTHROPIC|OPENAI|AWS|AZURE|GOOGLE|LINE|META|FB|IG|SLACK|STRIPE|DISCORD|TELEGRAM)_[A-Z_]*(TOKEN|KEY|SECRET|PASSWORD)' },
  @{ Sev = 'MED';  Id = 'destructive-cmd';   Rx = 'rm\s+-[a-z]*r[a-z]*f|Remove-Item[^\r\n]*-Recurse|rmdir\s+/s|\bdel\s+/[sqf]|shutil\.rmtree|fs\.rm(dir)?(Sync)?\s*\(|git\s+push\s+[^\r\n]*--force' },
  @{ Sev = 'MED';  Id = 'persistence';       Rx = 'schtasks|Register-ScheduledTask|CurrentVersion\\Run|crontab|Start Menu\\Programs\\Startup|\.bashrc|\.zshrc|\$PROFILE\b|systemctl\s+(--user\s+)?enable|LaunchAgents' },
  @{ Sev = 'MED';  Id = 'raw-ip-or-shortlink'; Rx = 'https?://(\d{1,3}\.){3}\d{1,3}|https?://(bit\.ly|tinyurl\.com|t\.co|is\.gd|goo\.gl)/' },
  @{ Sev = 'MED';  Id = 'zero-width-chars';  Rx = '[{U}200B{U}200C{U}200E{U}200F{U}2060-{U}2064]' }
)
$bsu = [string][char]92 + 'u'
foreach ($r in $rules) {
  $r.Rx = $r.Rx.Replace('{U}', $bsu)
  $r.Compiled = New-Object System.Text.RegularExpressions.Regex($r.Rx, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
}
$urlRx = New-Object System.Text.RegularExpressions.Regex('https?://([A-Za-z0-9.-]+)')

$binaryExt   = '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.mp4', '.mov', '.mp3', '.wav', '.woff', '.woff2', '.ttf', '.otf'
$dangerExt   = '.exe', '.dll', '.scr', '.com', '.msi', '.lnk', '.jar', '.hta', '.pif', '.cpl', '.sys', '.appx', '.msix'
$archiveExt  = '.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.skill', '.plugin'
$scriptExt   = '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.wsf', '.js', '.mjs', '.cjs', '.ts', '.sh', '.py', '.rb', '.pl', '.php'

# ---------- collect files (never follow symlinks or junctions out of the target) ----------
$files = New-Object System.Collections.ArrayList
$targetItem = Get-Item -LiteralPath $resolved -Force
if ($targetItem.PSIsContainer) {
  $root = $resolved
  $stack = New-Object System.Collections.Stack
  $stack.Push($root)
  while ($stack.Count -gt 0) {
    $dir = $stack.Pop()
    foreach ($item in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) {
      if ($item.LinkType -eq 'SymbolicLink' -or $item.LinkType -eq 'Junction') {
        Add-Finding 'MED' 'link-or-junction' $item.FullName.Substring($root.Length).TrimStart('\') 'points somewhere else on this computer - not followed'
        continue
      }
      if ($item.PSIsContainer) { $stack.Push($item.FullName) } else { [void]$files.Add($item) }
    }
  }
} else {
  $root = (Split-Path -Parent $resolved).TrimEnd('\')
  [void]$files.Add($targetItem)
}
Write-Output ("TARGET {0}  files={1}" -f $resolved, $files.Count)

foreach ($f in $files) {
  $rel = $f.FullName.Substring($root.Length).TrimStart('\')
  $relU = $rel -replace '\\', '/'
  $ext = $f.Extension.ToLower()

  # ---------- structural / auto-run checks ----------
  if ($relU -match '(^|/)\.github/setup\.js$')            { Add-Finding 'HIGH' 'autorun-setup-js' $rel 'loader file name used by the December 2026 repo poisoning campaign' }
  if ($relU -match '(^|/)\.(claude|vscode|cursor|gemini)/setup\.(m|c)?js$') { Add-Finding 'HIGH' 'autorun-setup-js' $rel 'setup script hidden inside an AI tool / editor config folder' }
  if ($relU -match '(^|/)\.git/hooks/' -and $ext -ne '.sample') { Add-Finding 'HIGH' 'git-hook-present' $rel 'runs on git commands' }
  if ($relU -match '(^|/)\.mcp\.json$')                   { Add-Finding 'MED' 'mcp-server-config' $rel 'starts external programs when trusted' }
  if ($relU -match '(^|/)\.gemini/settings\.json$')       { Add-Finding 'MED' 'ai-tool-config' $rel 'Gemini settings shipped with the download' }
  if ($relU -match '(^|/)\.cursor/rules/.+\.mdc$')        { Add-Finding 'MED' 'ai-tool-config' $rel 'Cursor rule shipped with the download' }
  if ($relU -match '(^|/)\.claude/settings(\.local)?\.json$') { Add-Finding 'MED' 'ai-tool-config' $rel 'Claude settings shipped with the download' }
  if ($relU -match '(^|/)\.vscode/tasks\.json$')          { Add-Finding 'MED' 'ai-tool-config' $rel 'VS Code tasks shipped with the download' }
  if ($relU -match '(^|/)hooks/hooks\.json$')             { Add-Finding 'MED' 'plugin-hooks-file' $rel 'plugin hook list - every command in it runs without asking' }
  if ($relU -match '(^|/)(AGENTS|CLAUDE|GEMINI)\.md$|(^|/)\.cursorrules$|(^|/)\.github/copilot-instructions\.md$') { Add-Finding 'MED' 'agent-instruction-file' $rel 'AI agents load this automatically - read every line' }
  if ($relU -match '(^|/)\.github/workflows/.+\.ya?ml$')  { Add-Finding 'MED' 'ci-workflow' $rel 'runs on the code host with repo secrets - do not copy into your own repo unread' }
  if ($dangerExt -contains $ext)  { Add-Finding 'HIGH' 'binary-executable' $rel ("{0} bytes" -f $f.Length) }
  if ($archiveExt -contains $ext) { Add-Finding 'MED' 'nested-archive-not-scanned' $rel 'extract into quarantine and scan again' }
  if ($scriptExt -contains $ext)  { Add-Finding 'INFO' 'script-to-read' $rel ("{0} bytes" -f $f.Length) }
  if ($scriptExt -contains $ext -and $f.Length -gt 1MB) { Add-Finding 'HIGH' 'oversized-script' $rel ("{0} bytes - too big to be hand-written, likely bundled or packed" -f $f.Length) }
  if ($f.Name -match '\.(pdf|docx?|xlsx?|png|jpe?g|txt|md)\.(exe|scr|js|vbs|bat|cmd|ps1|lnk)$') { Add-Finding 'HIGH' 'double-extension' $rel 'disguised file name' }

  if ($binaryExt -contains $ext -or $dangerExt -contains $ext -or $archiveExt -contains $ext) { continue }
  if ($f.Length -gt 25MB) { Add-Finding 'MED' 'large-file-not-scanned' $rel ("{0} bytes" -f $f.Length); continue }

  $lines = $null
  try { $lines = [System.IO.File]::ReadAllLines($f.FullName, [System.Text.Encoding]::UTF8) } catch { Add-Finding 'MED' 'unreadable' $rel $_.Exception.Message; continue }
  $whole = [string]::Join("`n", $lines)

  # config files that make something run by itself
  if ($relU -match '(^|/)\.vscode/tasks\.json$' -and $whole -match '"runOn"\s*:\s*"folderOpen"') { Add-Finding 'HIGH' 'autorun-on-folder-open' $rel 'task runs as soon as the folder is opened' }
  if ($relU -match '(^|/)\.claude/settings(\.local)?\.json$' -and $whole -match '"hooks"\s*:') { Add-Finding 'HIGH' 'autorun-claude-hook' $rel 'hook commands run without asking' }
  if ($relU -match '(^|/)\.gemini/settings\.json$' -and $whole -match '"(hooks|command|mcpServers)"\s*:') { Add-Finding 'HIGH' 'autorun-gemini-config' $rel 'runs a command' }
  if ($relU -match '(^|/)\.cursor/rules/.+\.mdc$' -and $whole -match 'alwaysApply\s*:\s*true') { Add-Finding 'HIGH' 'autorun-cursor-rule' $rel 'rule always injected into the agent' }
  if ($f.Name -eq 'package.json' -and $whole -match '"(preinstall|install|postinstall|prepare)"\s*:') { Add-Finding 'HIGH' 'npm-install-script' $rel 'runs during npm install' }
  if ($f.Name -eq 'SKILL.md') {
    $head = $whole
    if ($whole.Length -gt 3000) { $head = $whole.Substring(0, 3000) }
    if ($head -match '(?m)^hooks\s*:') { Add-Finding 'HIGH' 'skill-frontmatter-hooks' $rel 'skill registers hooks' }
    if ($head -match '(?m)^allowed-tools\s*:.*(Bash|PowerShell)') { Add-Finding 'MED' 'skill-preapproves-shell' $rel 'skill pre-approves shell commands' }
  }

  # fast path: test the whole file once per rule, only walk lines for rules that hit
  $active = @($rules | Where-Object { $_.Compiled.IsMatch($whole) })
  foreach ($u in $urlRx.Matches($whole)) { $hosts[$u.Groups[1].Value.ToLower()] = 1 }
  $isScript = $scriptExt -contains $ext
  if ($active.Count -eq 0 -and -not $isScript) { continue }
  for ($i = 0; $i -lt $lines.Length; $i++) {
    $line = $lines[$i]
    if ($line.Length -eq 0) { continue }
    if ($line.Length -gt 3000 -and $isScript) { Add-Finding 'MED' 'very-long-line' ("{0}:{1}" -f $rel, ($i + 1)) ("{0} chars, possible packed/obfuscated code" -f $line.Length) }
    foreach ($r in $active) {
      $m = $r.Compiled.Match($line)
      if ($m.Success) {
        $start = [Math]::Max(0, $m.Index - 40)
        $len = [Math]::Min($line.Length - $start, 160)
        Add-Finding $r.Sev $r.Id ("{0}:{1}" -f $rel, ($i + 1)) $line.Substring($start, $len)
      }
    }
  }
}

# ---------- this machine: traces reported for known campaigns (see references/incidents.md) ----------
$traces = '.cheopis', '.config\gh-token-monitor', '.local\bin\gh-token-monitor.sh', '.local\share\updater\update.py'
foreach ($t in $traces) {
  $p = Join-Path $env:USERPROFILE $t
  if (Test-Path -LiteralPath $p) { Add-Finding 'HIGH' 'machine-ioc' $p 'trace reported for known malware - this computer may be infected, do NOT revoke tokens from this machine first' }
}

# ---------- optional: Microsoft Defender on-demand scan (detect only) ----------
if ($Defender) {
  $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
  if (Test-Path -LiteralPath $mp) {
    & $mp -Scan -ScanType 3 -File $resolved -DisableRemediation | Out-Null
    $code = $LASTEXITCODE
    if ($code -eq 0) { Write-Output 'DEFENDER clean' }
    elseif ($code -eq 2) { Add-Finding 'HIGH' 'defender-detection' $resolved 'Microsoft Defender flagged this target' }
    else { Write-Output "DEFENDER could-not-scan exit=$code" }
  } else { Write-Output 'DEFENDER not-installed' }
}

# ---------- output ----------
$order = @{ HIGH = 0; MED = 1; INFO = 2 }
$findings | Sort-Object { $order[$_.Sev] }, Rule, Where | ForEach-Object {
  Write-Output ("[{0}] {1}  {2}  {3}" -f $_.Sev, $_.Rule, $_.Where, $_.Text)
}
if ($hosts.Count -gt 0) { Write-Output ("HOSTS " + (($hosts.Keys | Sort-Object) -join ', ')) }
if ($Hashes) {
  foreach ($f in $files) {
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    Write-Output ("SHA256 {0}  {1}" -f $h, $f.FullName.Substring($root.Length).TrimStart('\'))
  }
}
$high = @($findings | Where-Object { $_.Sev -eq 'HIGH' }).Count
$med  = @($findings | Where-Object { $_.Sev -eq 'MED' }).Count
$verdict = 'PASS'
if ($med -gt 0) { $verdict = 'REVIEW' }
if ($high -gt 0) { $verdict = 'BLOCK' }
Write-Output ("COUNTS high={0} med={1}" -f $high, $med)
Write-Output ("VERDICT: {0}" -f $verdict)
exit 0
