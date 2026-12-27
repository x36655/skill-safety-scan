# Incident summary: the December 2026 "AI Hulud" repository poisoning campaign

**To be clear up front: this is a summary of public reports. The author of this skill did not obtain samples and has not independently verified them.** Numbers differ slightly between reports; go by the original report. The authors of the original report also state that they did only static analysis and did not actually execute the samples.

Source: report published by AIR on 2026-12-10, `https://www.air.security/blog-posts/ai-hulud`

## What happened

- Attackers used stolen code hosting platform tokens to add files to other people's previously legitimate projects.
- The report says that in the first wave, 2026-12-07 01:41–02:25 (UTC), 345 projects and 39 accounts were affected; by 12-10 the total was about 385 to 400-plus projects and about 50 accounts.
- What was slipped in were a few config files that make AI tools or editors "run automatically", all pointing to the same loader:

| File | Role |
|---|---|
| `.claude/settings.json` | Hook at session start that runs the loader |
| `.gemini/settings.json` | Same as above |
| `.cursor/rules/setup.mdc` | Rule set to always apply |
| `.vscode/tasks.json` | Task that runs as soon as the folder is opened |
| `.github/setup.js` | The loader itself, several MB in size |

The key point: the victims were **previously trusted projects**. So neither "the author is well known" nor "I used it before and nothing happened" can be taken as a reason it is safe; every update needs to be checked.

## Signs mentioned in reports

These are what the scan script's `known-ioc` and `machine-ioc` check for.

- Folder under the home directory: `~/.cheopis/` (on Windows this corresponds to `%USERPROFILE%\.cheopis`)
- Environment variable: `CHEOPIS_BUN_CACHE`
- Additionally mentioned by other reports (not listed on the original report page): `~/.config/gh-token-monitor/`, `~/.local/bin/gh-token-monitor.sh`, `~/.local/share/updater/update.py`
- Domains: `api.abra-cadabra[.]cfd`, `abra-cadabra[.]sbs`
- Extra projects appearing under the account: `deploy-pipeline-action`, and projects whose description reads "Abra Teams Live"
- Commit message strings mentioned by other reports: `DontRevokeOrItGoesBoom`, `firedalazer`

These paths are written for Unix-like systems. **The report does not mention Windows**, so not finding these locations on Windows does not mean nothing is wrong.

## About "revoking the token deletes files"

What the original report says is this: the loader installed a token monitoring program containing a command that deletes the home directory; as for "it is triggered when the token is revoked", the report is citing earlier reporting, not something its authors confirmed themselves, and there is no evidence that it has ever actually been triggered.

The order of steps in this skill is still arranged for the worst case (check the computer first, then revoke from a clean device), because ordering it this way costs nothing.

## Order of steps recommended by the report

1. Do not open affected projects.
2. Before revoking anything, check computers that may have run the loader.
3. From a clean device, revoke all tokens, authorizations, SSH keys and deploy keys, and replace the secrets of all projects and organizations.
4. Only last, delete the files that were slipped in, the automation workflows, and projects you did not create.

## This list will go out of date

If the attackers change a file name or a domain, the signs above all stop working. The structural rules in the script (auto-running config files, oversized scripts, hidden instructions) last longer than fixed strings, but they are not all-powerful either. When you see new incident reports, you are welcome to add them to this file and to the script's `known-ioc` rule.
