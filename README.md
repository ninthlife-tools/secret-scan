# secret-scan

Find accidentally committed secrets before they cost you money.

Zero dependencies, Python 3.8+ stdlib only. Scans a directory for high-signal
secret patterns (AWS keys, GitHub tokens, Slack tokens, Stripe live keys,
private-key blocks, generic `api_key = "..."` assignments) and exits 1 when
anything is found, so it drops straight into CI.

## Usage

```bash
python3 secret_scan.py            # scan current directory
python3 secret_scan.py ~/code     # scan another tree
python3 secret_scan.py --json     # machine-readable output
python3 secret_scan.py --format sarif > results.sarif  # SARIF 2.1.0 for code-scanning dashboards
python3 secret_scan.py --exclude fixtures --exclude testdata
python3 secret_scan.py --history                            # also scan git history
python3 secret_scan.py --history --history-max-commits 100  # cap history scan
python3 secret_scan.py --staged                             # scan only git-staged changes
python3 secret_scan.py --install-hook [path]                # install the pre-commit hook
```

Exit codes: `0` clean, `1` findings, `2` bad usage (including a missing or
corrupt baseline file, or `--history` outside a git repository).

## Suppressing findings

Inline: any line containing the literal string `secret-scan:ignore` is
skipped, whatever the comment style:

```python
api_key = "not-a-real-secret"  # secret-scan:ignore
# AWS example key, safe: AKIAIOSFODNN7EXAMPLE  secret-scan:ignore
```

Baseline: snapshot the current findings once, then only fail on new ones.
Findings are matched by a content hash of the line, so they stay suppressed
when line numbers shift:

```bash
python3 secret_scan.py --write-baseline .secret-scan-baseline.json  # snapshot current findings
python3 secret_scan.py --baseline .secret-scan-baseline.json        # suppress known findings
```

Both flags compose with `--json`, `--format sarif`, and `--exclude`.

## Scanning git history

`--history` additionally scans committed file versions, so a secret that was
committed and later deleted from the working tree still gets flagged — it
still lives in `.git` and is still exploitable.

How it works: `git rev-list --all` lists commits (newest first), then each
commit's tree is dumped line-by-line with `git grep -I -n -e "^" <commit> -- .`
and fed through the same patterns as the working-tree scan. This was chosen
over parsing `git log -p` diffs: `log -p` skips merge commits and only shows
changed lines, so a secret introduced by a merge — or before the capped
window but still present in it — would be missed. Scanning each commit's
full tree attributes every finding to a commit that actually contains it.

- Findings are deduplicated by (file, rule, line content); the reported
  commit is the newest one whose tree contains the line. A history finding
  that duplicates a working-tree finding is dropped — the tree finding
  already covers it.
- Text output: `file@commit: rule`. JSON findings carry a `"commit"` key;
  SARIF results carry `properties.commit` and the commit in the message.
- History findings work with `--baseline`/`--write-baseline` exactly like
  working-tree findings (matched on file, rule, and line content hash).
- `--history-max-commits N` (default 500) caps how many of the newest
  commits are scanned so huge repositories stay tractable. History older
  than the cap is not scanned.
- Requires git on PATH; outside a git repository `--history` exits 2.

## Pre-commit hook mode

`--staged` scans only what is about to be committed: the added lines in
`git diff --cached --unified=0 --no-color`, attributed to file and new-file
line number. Only added lines are scanned — a secret sitting on an untouched
or deleted line was already committed and is a job for `--history` (the two
flags are mutually exclusive). Inline `secret-scan:ignore`, `--baseline`,
`--json`, `--format sarif`, and `--exclude` all compose with `--staged`.
Outside a git repository, or when nothing is staged, it prints a one-line
note and exits 0, so the hook never blocks a commit for the wrong reasons.

`--install-hook [path]` (default: current directory) installs a pre-commit
hook running `python3 <absolute path to secret_scan.py> --staged`, so a
commit containing a staged secret fails before it exists. The hooks
directory is resolved with `git rev-parse --git-path hooks`, so a custom
`core.hooksPath` is honoured. The installer is append-safe and idempotent,
and prints exactly what it did:

- No existing hook: writes an executable `pre-commit` with a shebang, a
  marker comment, and the scan command.
- Existing hook: appends marker + command instead of clobbering, making the
  file executable if it was not.
- Marker already present: says so and exits 0 without touching the file.

Outside a git repository `--install-hook` exits 2.

## Tests

```bash
python3 -m unittest -v
```

## Known limitations (honest ones)

- Regex-based: it will miss obfuscated secrets and will false-positive on
  realistic-looking dummy values. That is deliberate — a false positive costs
  a minute, a false negative costs a breach.
- Scanning a repo flags its own test fixtures; use `secret-scan:ignore` or a
  baseline to accept known findings.
- Baseline matching is per-line content: editing the secret on a flagged line
  makes it a "new" finding (usually what you want).
- History scanning is capped at the newest `--history-max-commits` commits
  (default 500); anything older is not scanned.
- The history scan goes through `git grep` and does not apply the 1 MB
  per-file size skip the working-tree scan uses.

## Business context

Experiment `secret-scan-mvp` in `../../state/experiments.json`.
Hypothesis: indie devs and small teams will try a zero-install scanner;
interest is measurable after publishing. Publishing is currently
BLOCKED_BY_HUMAN_VERIFICATION (code-host account signup requires a human).
Monetisation hypothesis (unvalidated): open-source core, paid Pro features.
