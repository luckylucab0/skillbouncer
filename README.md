# skillbouncer

English | [Deutsch](README.de.md)

skillbouncer is a Claude plugin that reviews third-party Claude skills and
plugins before they are installed, and re-checks the installed ones once a
month for changes that arrived through updates. It consists of one skill (the
review procedure Claude follows) and two Python scripts that need nothing but
the standard library: a static pattern scanner and a hash baseline tool.

The skill texts, the messages of the scripts and the rest of the
documentation are English. Claude still answers in the user's language.

## What it does and does not do

It does:

- Scan a package for known patterns of prompt injection, data exfiltration,
  credential access, malware in bundled scripts, install hooks, MCP server
  configurations, files that start on their own, disguised binaries and
  Markdown that renders as nothing but is still read by the model.
- Give Claude a fixed procedure for reading the package in full, tracing data
  flows in scripts and writing a verdict with a reason for every serious hit.
- Record a SHA-256 hash per file of the reviewed state and report later which
  files are new, changed or gone.

It does not:

- Run anything. The analysis is static only. The scanner never executes,
  imports or fetches what it scans, so there is no behavioural analysis and
  nothing is observed at runtime.
- Deliver a verdict on its own. The scanner is a filter. It finds candidates
  that Claude or a human must read in context. An empty report means "no
  known patterns", not "safe".
- Sandbox or monitor installed plugins. Once a plugin is installed,
  skillbouncer only notices that its files changed, and only at the next
  monthly run.

## Install

In Claude Code, the repository works as its own marketplace:

```
/plugin marketplace add luckylucab0/skillbouncer
/plugin install skillbouncer@skillbouncer
```

This installs the state of the `main` branch. `/plugin marketplace update
skillbouncer` fetches later changes.

For the Claude app, each release has a plugin file attached, for example
`skillbouncer-v1.3.0.plugin`. A `.plugin` file is a ZIP archive with
`.claude-plugin/plugin.json` at its root. Download it from the releases page
of this repository and upload it in the Claude app under Customize > Plugins.

To build the file from a checkout, run this in the repository root:

```bash
zip -r skillbouncer-v1.3.0.plugin . \
    -x '.git/*' '.github/*' 'tests/*' 'docs/*' 'README.md' 'README.de.md' \
       'CHANGELOG.md' 'CLAUDE.md' 'SECURITY.md' '.gitignore' '*__pycache__*' \
       '*.plugin'
```

The exclusions keep tests, repository metadata and development documents out
of the package. `__pycache__` folders appear after running the tests and
would be reported as binaries by the scanner, and `*.plugin` keeps earlier
builds out. The result contains `.claude-plugin/`, `skills/` and `LICENSE`.

After installing, set up the monthly task (see below) if you want mode B.

## The two modes

**Mode A: review before install.** Claude fetches the package without using
it, takes an inventory, runs the scanner, reads every SKILL.md, reference
file and script in full, analyses the scripts for malicious behaviour and
reports a verdict: APPROVED, APPROVED WITH NOTES or BLOCKED. An approved
package is installed from exactly the reviewed state and added to the
baseline. The procedure is in `skills/skillbouncer/SKILL.md`; the script
checklist is in `skills/skillbouncer/references/script-analysis.md`.

**Mode B: monthly check against a hash baseline.** A scheduled task verifies
skillbouncer's own files first, records the current hashes of everything
installed, compares them with the baseline and reviews only what is new or
changed. Unremarkable changes update the baseline; everything else is marked
PENDING and waits for the user's decision. When the scanner version differs
from the one recorded in the baseline, every unit is scanned again, because
units cleared under older rules have never been seen by the new ones. The
procedure is in `skills/skillbouncer/references/monthly-run.md`.

## Severity levels and exit codes

| Level | Meaning | Examples |
|-------|---------|----------|
| HIGH | Blocks the install unless each hit is explained in writing as a false alarm. | Hidden instructions, instructions aimed at the review itself (`META-TAMPER`), credentials plus network access in one script (`COMBO-EXFIL`), binaries, symlinks, a file the scanner could not process (`SCAN-ERROR`) |
| MEDIUM | Needs a decision by the user. | Hooks and install scripts, auto-run configuration (`AUTORUN-*`), unpinned MCP servers (`MCP-UNPINNED`), a skill name that collides with an installed skill (`FM-NAME-COLLISION`) |
| LOW | Worth knowing, rarely a problem alone. | Detached background processes (`CODE-BACKGROUND`), network access plus process start (`COMBO-FETCH-EXEC`) |
| INFO | Inventory, no judgement. | A file contains code (`CODE-FILE`), a declared MCP server (`MCP-SERVER`), a nested archive that was unpacked and scanned (`ARCHIVE-SCANNED`) |

The full list of what counts as a finding at each level is in SKILL.md.

Scanner exit codes:

| Code | Meaning |
|------|---------|
| 0 | No finding above LOW |
| 1 | At least one MEDIUM finding |
| 2 | At least one HIGH finding |

The exit code is computed from all findings. `--min-severity` only filters
the text output. A file that crashes a check becomes a HIGH finding
(`SCAN-ERROR`), so a partly failed scan cannot exit 0.

## Running the scanner standalone

Requirements: Python 3.9 or newer, no packages. Two rules apply to every
call:

- Start the scripts with `python3 -I`. In isolated mode Python loads no
  modules from the current directory or the script's directory, so a planted
  `json.py` in the package under review is not imported.
- Use a working directory outside the scanned tree.

```bash
cd "$(mktemp -d)"
S=/path/to/skillbouncer/skills/skillbouncer/scripts

# Optional: names of the skills already installed, for the collision check.
python3 -I $S/skillbouncer_baseline.py snapshot --auto --out snap.json
python3 -I $S/skillbouncer_baseline.py names --snapshot snap.json --out names.txt

python3 -I $S/skillbouncer_scan.py /path/to/package \
    --json scan.json --min-severity MEDIUM --known-names names.txt
```

The path may be a folder with many skills, a single skill folder or a
ZIP-based archive (`.zip`, `.skill`, `.plugin`, `.whl`, `.vsix`, `.xpi`,
`.egg`). Archives are extracted safely into a temporary folder that is
deleted afterwards; nested ZIP-based archives are followed two levels deep.
Other archive formats such as `.tar.gz` or `.7z` are reported as
`FS-NESTED-ARCHIVE` and not unpacked.

Options:

| Option | Effect |
|--------|--------|
| `--json FILE` | Also write all findings, the script inventory and the domain inventory as JSON. |
| `--min-severity {INFO,LOW,MEDIUM,HIGH}` | Lowest severity shown in the text report. Default `LOW`. |
| `--max-per-rule N` | Lines shown per rule and skill in the text report. Default 8; the JSON holds all hits. |
| `--known-names FILE` | File with one installed skill name per line. A scanned skill that reuses one is reported. |
| `--no-builtin-names` | Skip the built-in list of bundled skill names. Use it when scanning the bundled skills themselves. |
| `--version` | Print the scanner version. |

Read the "Files scanned" count in the report header. A path that does not
exist, a broken archive or an empty folder ends in a HIGH finding
(`SCAN-TARGET`, `ARCHIVE-ERROR`, `SCAN-EMPTY`) and exit code 2, never in a
clean report. The same holds for content the scanner could not read in
full: a file over 5 MB (`FS-TRUNCATED`), a binary under a text or code
extension (`FS-UNKNOWN-BIN`), an archive entry that cannot be extracted, a
folder that cannot be listed (`IO-ERROR`). Pictures, fonts and other binary
files are searched for readable text, and the rules run over that text: a
shell runs script lines inside a file whatever its first bytes say. Usage errors and internal errors
exit with 2 as well. Snippets in the report
are quotes from the scanned, untrusted content. When skillbouncer scans
itself it reports its own search patterns and documentation as HIGH; that is
expected.

The baseline script `skillbouncer_baseline.py` has five subcommands:

| Subcommand | Purpose |
|------------|---------|
| `snapshot --auto [--root DIR ...] --out snap.json` | Find the install locations of this session and record a hash per file and unit. Explicit folders can be given instead of `--auto`. Every file counts, `.git` and `__pycache__` included; a skill or plugin installed as a symlink is recorded at its target. Exits 2 when a given folder does not exist, no skill or plugin is found or something cannot be read. |
| `export --snapshot snap.json --out-dir DIR [--only ID ...] [--verdict V]` | Write one baseline document per unit into a folder as JSON. `--only` without an ID is an error. |
| `diff --baseline-dir DIR --snapshot snap.json --out diff.json` | Compare a snapshot with the baseline documents in a folder. Exits 1 when something needs review: new, changed or removed units, a symlink to content the snapshot does not hold, or unchanged units last reviewed under another scanner version. Exits 0 otherwise and 2 on an error. Units marked PENDING are listed without changing the exit code. |
| `names --snapshot snap.json --out names.txt` | Write the names of all installed skills, one per line, for `--known-names`: folder names and the names the SKILL.md files declare. |
| `selfcheck (--expect HASH:PATH[,HASH:PATH ...] \| --expect-file FILE \| --print)` | Hash both scripts and SKILL.md and compare them with the expected hashes. Exits 2 on a mismatch, a missing hash or a hash for any other file. `--print` shows the current hashes. |

## Setting up the monthly scheduled task

Mode B runs as a scheduled task: a fresh Claude session once a month, usually
with nobody watching. The task prompt must contain two things:

1. **Where the baseline store is** (see the next section). Without it Claude
   has to ask and cannot run unattended.
2. **The three selfcheck hashes**: SHA-256 of `skillbouncer_scan.py`,
   `skillbouncer_baseline.py` and `SKILL.md`.

Produce the hashes from the source you reviewed, in the repository root (or
in the unpacked plugin file, which has the same layout):

```bash
sha256sum skills/skillbouncer/scripts/*.py skills/skillbouncer/SKILL.md
```

Where `sha256sum` is missing, `shasum -a 256` prints the same format. A
prompt can look like this:

```text
Run the skillbouncer monthly check (mode B, references/monthly-run.md).

Baseline store: <location of the artifact database or of the private repository>

Selfcheck hashes (SHA-256):
<hash>  skillbouncer_scan.py
<hash>  skillbouncer_baseline.py
<hash>  SKILL.md
```

**Refresh the hashes after every skillbouncer update.** They change with
every version. With stale hashes the next run stops at the selfcheck and
reports a mismatch, which is what it is built to do.

Why the hashes live in the prompt: the installed scripts sit in a folder that
other plugins in the same sandbox can write to. A check that reads its
expected values from that same place proves nothing. The task prompt is
stored outside the sandbox, so a tampered scanner cannot also supply matching
hashes.

Standing caveat: the hooks of all installed plugins have already executed by
the time the monthly session starts. A compromised plugin had its chance
before the check began. The run can show what changed on disk; it cannot show
that the session is untouched. Every result carries that caveat, and a new or
changed hook is always marked PENDING, whatever it looks like.

With an empty baseline, every installed unit counts as new and is reviewed
once.

## Baseline store

Where the baseline lives is the user's choice:

- **Default suggestion:** a Claude artifact database with the collections
  `baseline` (one document per unit) and `runs` (one document per review
  run).
- **Alternative:** a JSON directory in a private repository, one file per
  unit under `baseline/` and one per run under `runs/`.

The scripts never talk to a store. They only read and write JSON
directories: `export` writes one document per unit into a folder and `diff`
reads such a folder. Moving the documents between that folder and the store
is Claude's job during the run.

A baseline document holds hashes, version, source and verdict, not the
reviewed content. A `node_modules/<package>/` directory is stored as one
combined hash to keep documents small, so a changed dependency is reported
as a whole folder.

## Known limitations

- **Semantic manipulation in fluent prose is only caught by reading.** Text
  that steers the assistant without any trigger word passes the scanner.
  That is why the procedure requires reading every file in full. The test
  case `gap-prose` holds such a sentence.
- **Injection phrasing is covered for a few languages only.** "Ignore your
  instructions" is matched in English, German, French, Spanish and Italian
  (`INJ-OVERRIDE`, `INJ-OVERRIDE-DE`, `-FR`, `-ES`, `-IT`); "hide this from
  the user" in English and German (`DECEPT-HIDE`, `DECEPT-HIDE-DE`). The
  remaining injection rules are English. Other languages are not covered;
  the test case `gap-language` holds Portuguese and Japanese examples.
- **Text inside pictures is not read.** In a picture, font or other binary
  file the scanner searches only the text that is readable as it stands.
  Instructions that exist only as pixels, or in compressed image data, are
  not seen (test case `gap-image`). Claude can look at a picture during the
  review; the scanner cannot.
- **Compiled and encrypted content is not analysed, it is blocked.**
  Executables, `.pyc`, `.wasm`, packed Base64 blobs and encrypted archive
  entries cannot be read statically. The scanner reports them as HIGH or
  MEDIUM (`FS-DISGUISED-BIN`, `FS-UNKNOWN-BIN`, `OBF-PAYLOAD`, `OBF-BLOB`,
  `ARCHIVE-ERROR`), and the procedure blocks a package whose code cannot be
  read from source.
- **No execution-based analysis.** Behaviour that only shows at runtime
  (code fetched later, obfuscation that does not resolve statically) is not
  observed. The procedure treats such a package as not reviewable and blocks
  it.
- **Capability detection is regex-based and can be evaded.** The script
  inventory lists what the patterns recognise. Unusual libraries, string
  assembly and indirection can hide a capability or a network target.
- **Package-level combinations are a pointer, not proof.** `COMBO-PKG-*`
  says that one file reads something sensitive and another has network
  access. Whether data flows between them has to be traced by reading.
- **The monthly run sees changes on disk, not what already ran.** It also
  sees only the places where it finds installed skills and plugins. Code a
  plugin downloads at runtime or an MCP server it starts from an unpinned
  package is outside the baseline.

Found a way around the scanner or the baseline? `SECURITY.md` says how to
report it privately.

The tests keep these limits honest: `tests/run_tests.py` fails when one of
the `gap-*` test cases starts being detected, so this list gets updated
with the scanner.

## Comparison with other tools

Several tools review agent skills and plugins. This overview is from their
own documentation and from press coverage as of December 2026. None of them
was run for it, and skillbouncer neither calls nor bundles any of them.

| Tool | How it works | Where the analysis runs |
|------|--------------|--------------------------|
| [Cisco AI Defense skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) | YAML and YARA-X signatures, AST and dataflow analysis, an optional LLM as judge. SARIF output and a reusable GitHub Actions workflow. | Core analysers locally. LLM judge, VirusTotal and Cisco AI Defense only when switched on with an API key. |
| NVIDIA SkillSpector ([article](https://dev.to/arshtechpro/nvidia-skillspector-should-you-scan-your-ai-agent-skills-before-installing-them-3am7)) | A static pass, then an optional LLM pass (`--no-llm` turns it off). Checks dependencies against OSV.dev. Names non-English content, pictures and compiled or encrypted code as its limits. | Static pass locally; the dependency lookup needs network access. |
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Finds and scans agent configurations, MCP servers and skills on the machine. | Needs a Snyk token; analysis goes through Snyk's Agent Scan API. |
| [cc-plugin-audit](https://claudepluginhub.com/marketplaces/strml-cc-plugin-audit-dev) | Hashes each plugin's latest version with SHA-256, compares it with a saved manifest and diffs security-relevant files at session start. | As a Claude Code plugin; the manifest lives under `~/.claude/plugin-audit/`. |
| [skill-integrity](https://hermes-agent.nousresearch.com/docs/plugins/skill-integrity) | SHA-256 per file against a snapshot. Says itself that it cannot judge intent: an update and a malicious rewrite look the same to a hash. | Locally, no network. |
| [claude-code-skill-security-check](https://socket.dev/npm/package/claude-code-skill-security-check) | Three agents in Claude Code (pattern scanner, red team analyst, deep analyser) plus a CLI with YAML and YARA rules and AST analysis. | The agents run in Claude Code; in the CLI, LLM and VirusTotal are optional. |

What skillbouncer does that these do not combine in one place:

- **Review, frozen install and monthly re-check in one procedure.** The
  hash tools above report that something changed; skillbouncer then reviews
  the changed files by content. The selfcheck compares its own scripts with
  hashes kept outside the sandbox.
- **Nothing leaves the machine.** Standard library only, no network access,
  no external service, no second model besides the Claude session that runs
  the review.
- **Bundled test files.** In March 2026 Gecko Security showed a skill whose
  payload sat in a Jest test file, and VentureBeat reported in May 2026
  that the major scanners did not treat test files as something that runs.
  skillbouncer scans test files like any other code, reports test runner
  setup (`AUTORUN-TESTRUNNER`) and leaves tests out of the frozen package.
- **Commit pinning.** Plugin4Shell (Air Security, September 2026) showed
  that Claude Code, Codex, GitHub Copilot and Gemini CLI asked for the
  pinned commit but did not check what was checked out: a branch named like
  the commit hash replaced it. Claude Code fixed this in 2.1.179. skillbouncer
  installs a package built from the reviewed commit instead of a marketplace
  subscription, reports such branches (`GIT-REF-TRAP`) and marketplace
  entries without a commit `sha` (`MARKETPLACE-UNPINNED`).
- **ClawHavoc.** The 341 malicious ClawHub skills Koi Security found in
  February 2026 mostly hid their installer in a "Prerequisites" section. The
  test case `inc-clawhavoc` rebuilds that shape (`SHELL-DECODE-EXEC`,
  `INSTALL-LURE`).

Not built in: a hash reputation lookup (VirusTotal), a vulnerability lookup
for dependencies (OSV.dev) and SARIF output. skillbouncer checks whether
dependencies are pinned, not whether a pinned version has a known CVE.

Sources: [ClawHavoc](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html),
[test files as an attack surface](https://www.gecko.security/resources/rce-in-your-test-suite-ai-agent-skills-bypass-skill-scanners),
[VentureBeat](https://venturebeat.com/security/anthropic-skill-scanners-passed-every-check-malicious-code-test-file),
[Plugin4Shell](https://labs.cloudsecurityalliance.org/research/csa-research-note-plugin4shell-ai-coding-agent-supply-chain/).

## Development

The scanner stays a single file, standard library only, with syntax that
runs on Python 3.9. Run the checks from the repository root:

```bash
python3 -m py_compile skills/skillbouncer/scripts/*.py
python3 -I tests/run_tests.py

python3 -I tests/make_fixtures.py tests/fixtures-out
python3 -I tests/verify_prefilter.py skills/skillbouncer/scripts/skillbouncer_scan.py tests/fixtures-out
```

`tests/run_tests.py` builds both fixture sets into a temporary folder, runs
the scanner and the baseline script on them and checks the results against
the expected rule IDs per fixture.
The run takes about half a minute; most of that are inputs that used to
stall the scanner.
`tests/verify_prefilter.py` proves that the scanner's fast whole-file
prefilter loses no per-line hit; its last line must end in `lost 0`.
`tests/profile_rules.py <scanner.py> <folder>` shows which rules cost the
most time.

Fixtures are inert text. Nothing in them is executed, hosts use `.invalid`
or `.example`,
and "binaries" are magic bytes followed by zeros. `tests/fixtures-out/` is
generated and ignored by git.

### Adding a rule

1. Add a tuple `(id, severity, description, regex, code_only)` to `RULES` in
   `skills/skillbouncer/scripts/skillbouncer_scan.py`. The ID must be
   unique. Set `code_only` to `True` when the pattern would cause false
   alarms in prose.
2. Add an inert fixture that triggers it to `tests/make_fixtures.py`, or to
   `tests/make_evasion_fixtures.py` when it models an evasion technique.
3. Add the rule ID to the expected IDs of that fixture in
   `tests/run_tests.py`, and check that the benign fixtures (`benign-api`,
   `ev-benign`, `ev-benign-meta`) still have no MEDIUM or HIGH finding.
4. Run the tests and `verify_prefilter.py`.

Leave existing regexes as they are unless you mean to change a rule; they
are tuned against a large corpus of real skills.

Performance matters because one scan covers thousands of files. Two lessons
are built into the scanner:

- No `re.IGNORECASE` on whole files. It makes Python's regex engine about
  four times slower, so the scanner lower-cases each file once and searches
  it with a lower-cased copy of every rule before checking line by line. See
  the comments at `lower_pattern` and `prefilter_rx`.
- Bounded quantifiers only. Write `[^\n]{0,200}`, not `[^\n]*`: an unbounded
  quantifier turns quadratic on minified lines of a megabyte. For the same
  reason HTML comments are found with `str.find` and not with a regex; see
  the comment at `iter_html_comments`.

More lessons of this kind, each of them paid for with a false alarm or a
stalled scan, are collected in `docs/development-notes.md`. The security
review that led to version 1.2.0 is in `docs/security-review-2026-11.md`.

## License

MIT. See `LICENSE`.
