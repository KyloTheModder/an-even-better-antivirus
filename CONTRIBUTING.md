# Contributing

Thanks for helping make stealers' lives harder. Bug reports, new bait ideas and fixes are all welcome.

## Reporting

- **Security issues:** privately, see [SECURITY.md](SECURITY.md). Not in public issues.
- **Bugs:** use the [bug report form](https://github.com/vulnix0x4/a-better-antivirus/issues/new?template=bug_report.yml).
  It asks for `aba --version`, your system, what you expected and what happened, and `aba doctor --json`.
- **False positives:** use the [false positive form](https://github.com/vulnix0x4/a-better-antivirus/issues/new?template=false_positive.yml):
  which program tripped which bait, and whether it's a well-known app. These usually become a built-in rule.
- **New baits:** tell us which stealer families look where. Links to public malware analyses are perfect.

## Developing

You need Go (see `go.mod`). ABA runs on Windows and Linux (see [Platforms](#platforms)).

```
go vet ./...
go test ./...
go run ./scripts/winres     # Windows icons, the app's manifest, file properties: made, not kept in git
go build -o dist/aba.exe ./cmd/aba
```

`scripts/winres` writes `cmd/aba/rsrc_windows_*.syso` and `cmd/aba-app/rsrc_windows_*.syso` (from the
`winres/winres.json` next to them). Run it before building the app (`cmd/aba-app`): without them it has no manifest.

Some tests touch real Windows security features (audit rules, the Security log, WFP filters) and need an
elevated shell:

```
$env:ABA_INTEGRATION = "1"; go test -count=1 -v ./internal/integration/
```

The network record against Windows' own event tracing (elevated and online: it makes two small web requests):

```
$env:ABA_INTEGRATION = "1"; go test -count=1 -v -run TestWatch ./internal/netrec/
```

The clipboard bait's guard, started the way the service starts it (as SYSTEM, through a temporary
service it removes again), against fake clippers inside a private window station, so your own clipboard
is never touched:

```
$env:ABA_CLIPBAIT_SYSTEM = "1"; go test -count=1 -v -run TestSystemGuard ./internal/clipbait/
```

CI runs those plus `scripts/e2e.ps1`, a full end-to-end run on a throwaway Windows machine: install, fake
stealers, freeze/block/kill, isolation with a phone alert sent while isolated, bait repair, uninstall. Please
don't run the end-to-end script on your own PC: it isolates the network and plants baits. Use a VM.

On Linux the tests that touch the real thing (fanotify, the cgroup freezer and cut-off group, nftables, the
package database, planting as the folder's owner) need root, and an ordinary account to play the stealer:

```
go test -c -o /tmp/integration.test ./internal/integration
sudo env ABA_INTEGRATION=1 ABA_TEST_USER="$USER" /tmp/integration.test -test.v
```

CI runs those, the same for `./internal/baits`, and `scripts/e2e-linux.sh`: install as a systemd service,
fake stealers frozen inside their open, a desktop notification answered, kill, legitimate readers let through,
resume, trust, release, a program cut off from the network (and still cut off after a restart), a sweep, a
scheduled backup trusted by its command, a hard-link trick, a deleted bait put back at once, isolation with the
phone alert getting out, an update rolled back, uninstall, nothing left behind. Then `scripts/packages-linux.sh`
checks the `.deb`, `.rpm` and tarball a release would publish, and `install.sh` against a local copy of them.
The same warning applies: a throwaway machine.

## Platforms

ABA runs on Windows, Linux and macOS, with macOS support still in its early stages. The code is split so that a new system doesn't touch the shared logic:

- **The core** is every file without a system in its name: the engine, the severity logic, alerts,
  configuration, the CLI, the service's main loop, the install plan. It makes no system calls, and it must
  build and pass its tests everywhere.
- **A backend** is the files named `*_windows.go`, `*_linux.go` or `*_darwin.go`, next to the core code that
  calls them. Go picks the file by its name, so there is nothing to register. Tests of one system's
  behaviour are named `*_<os>_test.go` the same way.

macOS now has a working backend, although some features
are not yet supported. Porting to a new platform requires
implementing the same functions. What a system has to provide:

| Package | In its `_<os>.go` file |
|---|---|
| `service` | Running under the service manager, and noticing a bait being opened. Package `detect` says how to report one: `decideOpen` while the opener is held, `detect.Access` after the fact |
| `netrec` | `Watch`: the record of what programs send over the network (a stub says it can't tell yet) |
| `procinfo` | List and inspect processes (`WorkingDir` too, where the system shows it), suspend, resume, kill, and `Hold`: keep one frozen so that nothing else running as the user can thaw it |
| `netguard` | Cut one program's network access; isolate the PC |
| `provenance` | `Verify`: who made a program, and does the system vouch for it (a code signature, or a package that owns the file) |
| `classify` | `rules_<os>.go`: script hosts and runtimes, the folders only administrators can write to, path patterns, the wording of a verdict. `byOrigin` and `sweepsAllowed`, for a system where the program that opened a bait says too little by itself (on Linux, `cat` is judged by what ran it). `sameStart` and `SweepTrustable`, for trust pinned to one exact command |
| `baits` | The `Catalog` (where each app keeps its data there), making a planted file look used, a tripwire on the file if the system needs one, and `asOwner`: planting in the user's folders without an administrator's rights being led elsewhere |
| `paths`, `config` | Where ABA lives and how names compare; encrypting the secrets, closing the data folder to non-admins, the state lock |
| `svcctl`, `install`, `doctor` | Registering, starting and signalling the service; the install steps and user lookup that differ; the system's own health check |
| `session`, `notify`, `cli` | Showing a popup to whoever is logged in; asking for administrator rights; the fake stealer of `aba test` |
| `update` | `sumsName`: the signed checksum list of this system's release files |
| `words_<os>.go` | In `cli`, `engine`, `trust`, `doctor`, `provenance`, `platform`: the words for how the system does things ("Windows' own file auditing", "signed by", "PC"). A new system starts from a copy of the Windows file |

Two rules keep the systems out of each other's way. Work in your system's files; if the core needs
something new from the system, add it to all three (a stub that returns `platform.Unsupported(...)` is
fine for the ones you can't write). And helpers only one system needs go in their own package, like
`winsec`, `evtlog`, `etw` and `instant` for Windows, and `fanwatch` for Linux.

CI vets and tests on Windows, Linux and macOS. To check the others from one machine:

```
GOOS=linux go vet ./...
GOOS=darwin go vet ./...
```

## Guidelines

- Keep the SYSTEM service boring and safe: never act on system processes or on ABA itself, never trust paths
  or data a non-admin user can write, and fail closed.
- Anything that changes the system's settings must be undone by `aba uninstall`.
- User-facing text: plain words, short sentences, say what happened and what to do next.
- Add a test for anything that decides whether something is malicious.

## Releasing (maintainers)

Only `vX.Y.Z` (a release) and `vX.Y.Z-beta.N` (a beta, published as a pre-release that only PCs on the beta channel
take) are release tags; the workflow refuses any other `v*` tag. Publishing a beta step by step:
[docs/beta.md](docs/beta.md#publishing-a-beta-maintainers).

Push a `vX.Y.Z` tag. GitHub Actions runs the tests, builds with GoReleaser and signs `SHA256SUMS.txt` with the
release key (secret `ABA_SIGNING_KEY`). Then a Linux runner adds the Linux files (`.goreleaser-linux.yaml`),
with their own signed `SHA256SUMS-linux.txt`, and checks them (`scripts/packages-linux.sh`). The last job checks GitHub
shows it the way the updater needs (a release as "Latest", a beta as a pre-release). Installed copies with automatic
updates on pick it up within a day.

Windows programs are code-signed (Authenticode, Microsoft's Artifact Signing) only when the repository variable
`ABA_CODE_SIGNING` is `on` and the `release` environment has the signing settings; otherwise they're built
unsigned: see [docs/windows-signing.md](docs/windows-signing.md). To check the settings without releasing, run the
**Windows signing (dry run)** workflow by hand.

Right after a release, the owner sends the new `ABA-Setup.exe` and `aba.exe` to Microsoft as a software developer,
and checks the release's hashes on VirusTotal a few days later: see
[docs/false-positive-reports.md](docs/false-positive-reports.md#on-release-day-tell-microsoft-first). A new
unsigned installer has no reputation yet, and v0.10.2's was flagged by Defender after release.
