繁體中文說明： [README.zh-TW.md](README.zh-TW.md)

# skill-safety-scan: security scan for outside skills

A skill for Claude Code (and other AI tools that can read `SKILL.md`): scan **before** you install a skill, plugin or MCP server made by someone else, or open an unfamiliar project.

Free, MIT licensed. Windows only.

## What it does

1. Teaches the AI a fixed procedure: quarantine first → run the scan script → read the scripts and instructions itself → check the source → report in a fixed format → install only if it passes.
2. Comes with a read-only PowerShell scan script that looks for known dangerous tricks:
   - Config files that run by themselves (AI tool hooks, tasks that run as soon as a folder is opened, install scripts, MCP settings)
   - Fetching something from the network and executing it directly, encoded commands, turning off antivirus
   - Touching locations of keys and sign-in data, URLs commonly used to send data out
   - Text telling the AI to do things behind the user's back, invisible hidden characters
   - Executables, fake file extensions, scripts too large to have been hand-written
   - Lists every domain that appears, so you can confirm the purpose of each one
3. Can also have the built-in Windows antivirus scan once (detect only, no automatic removal).
4. Includes the order of "what to do first and what to do next when you suspect an infection".

## What it does not do

- **Passing the scan does not mean safe.** The script matches keywords and file structure, and a different way of writing something will slip past it. It is a first-pass filter; a person or AI still has to actually read the content afterwards.
- It does not execute suspicious programs, does not deobfuscate, and does no dynamic analysis.
- It is not antivirus software, nor an incident response service.
- It does not support macOS / Linux (the script uses Windows PowerShell).

## Requirements

- Windows 10 or 11. The built-in Windows PowerShell 5.1 is enough; nothing else needs to be installed.
- No administrator rights and no network connection needed.

## Installation

Copy the folder `en\skill-safety-scan` (or `zh-TW\skill-safety-scan` for Traditional Chinese) to:

```
%USERPROFILE%\.claude\skills\skill-safety-scan\
```

Restart Claude Code and it will appear. After that, saying "scan this skill for me" or "is this safe" will use it.

(Before installing, you are welcome to read through this skill yourself first: one script and three documents, a few hundred lines in total.)

## Using the script on its own

You can also run it directly without AI:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\en\skill-safety-scan\scripts\scan-skill.ps1 -Path "C:\folder-to-scan"
```

| Parameter | Purpose |
|---|---|
| `-Path` | Folder or single file to scan (required) |
| `-Defender` | Also scan with the built-in Windows antivirus, detect only |
| `-Hashes` | List the SHA256 fingerprint of each file |

The last line is the verdict: `BLOCK` (there are high-risk items), `REVIEW` (there are items a person needs to look at), `PASS` (no known tricks found). The meaning of each rule ID is in [en/skill-safety-scan/references/rules.md](en/skill-safety-scan/references/rules.md).

The `-ExecutionPolicy Bypass` in the command applies only to this one run and does not change the computer's settings.

## Known limitations

- Scanning this skill itself produces many HIGH findings, because the rule file and documentation naturally contain those dangerous terms. Security skills all behave this way.
- Contents of archives are not scanned; extract them first.
- For images, videos, fonts and PDFs only the file extension is checked, not the content.
- The incident signs built into the script come from public reports, have not been independently verified, and will go out of date; see [en/skill-safety-scan/references/incidents.md](en/skill-safety-scan/references/incidents.md).

## Similar tools

This is not the only open-source tool that does this kind of thing; there are, for example, NVIDIA's SkillSpector, Snyk's skill checking tool, and several scanning skills from the community. If you need more features (cross-platform, more rules, ongoing updates), it is worth comparing them as well. This one is positioned as: pure Windows, nothing to install, available in Traditional Chinese and English, with the procedure and order of steps written for ordinary users.

## License

MIT, see [LICENSE](LICENSE). You are welcome to modify it and add rules.
