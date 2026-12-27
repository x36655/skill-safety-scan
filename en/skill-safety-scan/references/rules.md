# Rule reference

Format of each line from the scan script: `[severity] rule-ID  file:line  snippet`. This document gives the plain meaning of each ID and common false positives.

Verdict rules: any HIGH → `BLOCK`; no HIGH but some MED → `REVIEW`; neither → `PASS`. INFO does not affect the verdict.

## HIGH (blocked by default; can only be downgraded if you can give a reason for each one)

| ID | Meaning | Common false positives |
|---|---|---|
| `known-ioc` | A file name, domain or string used in a reported attack campaign appears | Security articles, a scanning tool's own rule files |
| `machine-ioc` | A suspicious location mentioned in reports exists under the home directory of **this computer**. Unrelated to the scan target | Almost never a false positive; follow "What to do if you suspect an infection" |
| `autorun-setup-js` | `.github/setup.js`, or a `setup.js` / `setup.mjs` hidden inside an AI tool / editor settings folder | Rare |
| `autorun-on-folder-open` | `.vscode/tasks.json` is set to run as soon as the folder is opened | Legitimate projects occasionally use it to start a development server; check what it runs |
| `autorun-claude-hook` | A Claude settings file shipped with the download contains hooks, which run commands without asking | Rare; a skill should not ship this |
| `autorun-gemini-config` | A Gemini settings file shipped with the download runs commands | Rare |
| `autorun-cursor-rule` | A Cursor rule is set to always apply, which means instructions are fed to the AI every time | Legitimate projects use it for coding conventions; read the content |
| `git-hook-present` | There is an actual hook in `.git/hooks`, which runs when git commands are run | Rare; a download should not carry this |
| `npm-install-script` | `package.json` has a script that runs automatically at install time | Many legitimate packages have `prepare` / `postinstall`; read what it runs |
| `skill-frontmatter-hooks` | The top of `SKILL.md` registers hooks itself | Rare |
| `binary-executable` | There are executables, installers or shortcuts (`.exe`, `.dll`, `.msi`, `.lnk`, etc.) | Some tools ship executables; skills usually do not need them |
| `double-extension` | An executable posing as a document, for example `invoice.pdf.exe` | Almost never a false positive |
| `oversized-script` | A script is over 1MB, unlikely to be hand-written, usually bundled or compressed | Bundled front-end code (`dist` folder); still unreadable, so follow "if you cannot understand it, it does not pass" |
| `pipe-to-shell` | Fetches something from the network and passes it straight to the command line to execute | Example commands in installation instructions; still check the URL |
| `encoded-powershell` | Runs PowerShell with encoded parameters, hiding the real command | Rare |
| `download-and-run` | Downloads files, decodes Base64, or uses built-in Windows tools to execute on its behalf | Legitimate download features, image Base64 conversion |
| `credential-store` | Mentions locations that store keys, browser passwords, wallets or sign-in information | Documentation that teaches SSH setup |
| `exfil-endpoint` | A service often used to send data out appears (chat bot URLs, paste sites, temporary forwarding services) | Projects that are notification bots in the first place |
| `prompt-injection` | Text tells the AI to ignore earlier instructions or to do things behind the user's back (both Chinese and English are checked) | Security training material giving examples |
| `hidden-bidi-or-tag-chars` | Invisible directional control characters or tag characters are hidden in the file, which can make what people see differ from what the AI reads | Arabic or Hebrew content occasionally has directional characters |
| `disable-antivirus` | Changes antivirus settings, adds exclusions, turns off the firewall | Rare |
| `defender-detection` | The built-in Windows antivirus reacted to the target (requires `-Defender`) | Security tools are sometimes flagged by mistake, but trust the antivirus by default |

## MED (the purpose must be understood; ask the user to decide)

| ID | Meaning |
|---|---|
| `ai-tool-config` | The download ships config files for AI tools or editors. A skill has no use for them; do not bring them in when installing |
| `mcp-server-config` | Ships `.mcp.json`, which starts external programs once trusted |
| `plugin-hooks-file` | A plugin's hook list (`hooks/hooks.json`); every command in it runs without asking, so read them one by one |
| `agent-instruction-file` | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.github/copilot-instructions.md`. The AI reads these automatically, so check every line |
| `ci-workflow` | Automation workflows in `.github/workflows`. They do not run on your computer, but once copied into your own project they run with that project's secrets |
| `link-or-junction` | A link pointing to another location on this computer. The script does not follow it, but it is odd for a download to carry one |
| `nested-archive-not-scanned` | There are further archives inside that were not scanned. Extract them into quarantine and scan again |
| `large-file-not-scanned` | A text file over 25MB; its content was not scanned |
| `unreadable` | A file that could not be read; it was not scanned |
| `very-long-line` | A single line in a script exceeds 3000 characters; it may be compressed or obfuscated |
| `skill-preapproves-shell` | The top of `SKILL.md` pre-approves command-line tools |
| `weaken-guardrails` | Asks to turn off confirmations, skip checks or loosen the execution policy |
| `dynamic-exec` | Executes code dynamically or starts other programs (`eval`, `subprocess`, `Start-Process`, etc.). Many legitimate scripts have this; what matters is what it runs |
| `secret-env-name` | Mentions common token / key environment variable names. Check where it takes them and what it uses them for |
| `destructive-cmd` | Commands that delete large numbers of files or force-overwrite a remote |
| `persistence` | Adds itself to startup, scheduled tasks or command-line profile files |
| `raw-ip-or-shortlink` | Connects directly to an IP address, or hides the real destination behind a short URL |
| `zero-width-chars` | There are invisible zero-width characters. Normal typesetting in some languages uses them |
| `sensitive-keyword` | Mentions sensitive file names or tools (package login settings, wallet extensions, keychains, temporary forwarding tools) |

## INFO

| ID | Meaning |
|---|---|
| `script-to-read` | This is a script; a person or AI needs to actually read it |

## Other output lines

- `TARGET`: the location scanned and the number of files.
- `HOSTS`: domains that appeared in any file. You should be able to state the purpose of each one.
- `DEFENDER`: `clean` (clean), `could-not-scan` (the scan did not complete), `not-installed` (no built-in antivirus).
- `SHA256`: with `-Hashes`, the fingerprint of each file, kept to check later whether anything has been swapped.
- `COUNTS`, `VERDICT`: totals and verdict.

## What the script cannot catch

- New tricks written differently, and strings split into pieces and then reassembled.
- Things hidden inside images, videos, fonts or PDFs (only the file extension is checked, not the content).
- Things inside archives (extract them first, then scan).
- Second-stage programs fetched from the network only at run time.
- Instructions that gradually steer the AI in ordinary language (with no obvious keywords); catching these depends on reading it yourself in step 3.
