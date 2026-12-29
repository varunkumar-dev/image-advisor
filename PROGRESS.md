# Progress

What is done, what is not, and how the results compare with Trivy.

## Done

- **Core engine and command line.** The same data always gives the same answer.
- **MCP server.** A test client gets a recommended image from the real program.
- **Fair comparison across distributions.** Vulnerabilities with no fix don't count, unless they're being used in attacks. Counting them made Alpine win in all 13 image families we checked that offer it alongside Debian or Ubuntu, and leaving them out made it lose in 11. So since 28 December 2026 the score only ranks images with the same C library. The answer recommends the best one with glibc and the best one with musl, and says how to choose.
- **Trials in three AI coding agents**, on 24 and 25 December 2026. The model called the tool without being asked in every project: 2 of 2 in Claude Code, 1 of 1 in Codex and 2 of 2 in Antigravity. Every image built and ran.
- **Plain names by default**, since 29 December 2026. In a trial on Glama, the agent copied the digest of the amd64 build into its `FROM` lines, so they gave the wrong build on a Mac with Apple silicon. The answer now has one digest per image, for every processor type, and agents are told to use it only in projects that already pin their images. Claude Code and Codex then got it right in 3 of 3 trials each: a new project, one that pins its images, and a general question.
- **Live lookups** for all Docker Official Images. They replaced the saved scans.
- **Ready-made downloads.** The Release workflow, started by hand with a version number, builds them for macOS, Linux and Windows, with the licences of the code they contain, and puts them in a draft release, along with one MCP bundle for all systems and its entry for the MCP registry. Publishing the draft makes the version tag and lists the version in the MCP registry.
- **Updates on request.** `image-advisor update` replaces the program with the newest release. AI coding agents are told to ask the user first. The part for Windows is tested with stand-ins, but hasn't run on Windows.
- **Eight reviews**, on 25 and 26 December 2026. Every finding that held up is fixed. Most were about missing, old or mismatched data making an image look better than it is.
- **Scoring P0–P3 improvements**, on 27 and 28 December 2026:
  - **P0:** Separated deduplicated installed package counts (`PackageCount`, filtering out Docker Scout synthetic source entries across both `arch=`-tagged and `GENERATED_FROM`-only SBOMs, bundled `pip/_vendor` libraries, Rocky RPM doubles, and Ubuntu Pro copies) from OSV lookup packages; added Linux OS EOL to support scoring, narrowed the tiebreaker, and promoted Debian `high` urgency to `CRITICAL` when CVSS >= 9.0.
  - **P1:** Added a repeatable fixed-digest benchmark harness (`go run ./internal/benchmark`) with 24 pinned builds across 11 families (`testdata/benchmark-digests.json`). Results against Grype (`docs/benchmark-2026-12-28.md`, `security` priority): 97.2% overall recall (99.5% Debian/Ubuntu, 60.6% Alpine), 98.0% overall severity agreement (99.0% Debian/Ubuntu, 72.0% Alpine), and the same pick from either source in the 2 of 22 groups (family and C library) that hold more than one image.
  - **P2:** Added FIRST EPSS shadow-mode enrichment (`internal/epss`, `--epss` CLI flag). Confirmed 88.3% of unfixed CVEs sit below 1% EPSS, while old `unimportant` CVEs like `CVE-2011-3389` (73.6% EPSS) confirm EPSS must stay shadow-only without applicability filtering.
  - **P3:** Looked into VEX, files in which a publisher says that a vulnerability doesn't affect its product, and left it out. None of the 24 benchmark images has one, Canonical's is a single 88 MB download, and a wrong statement could hide a real vulnerability.

## Not done

- See how well AI agents choose between the two recommendations, on projects that do and don't work on Alpine.
- Cover free hardened images, such as Chainguard's.
- Try the downloads on Intel Macs, Windows and Linux ARM. They are built and checked, but not run. The Linux one for Intel and AMD runs in every check, and a reviewer ran the one for Apple silicon.
- Sign the Mac and Windows programs.
- Check for vulnerable dependencies automatically.
- Confirm the `balanced` and `size` weights. The current ones are a first proposal (the benchmark tested `security`).
- Check an image that a project already uses, and compare it with a newer one.

## Comparison with Trivy

On 24 December 2026 we compared live lookups with a full Trivy scan of the same 183 builds, covering every image name.

- 14 couldn't be compared. 13 are built on distributions we can't check, and `haskell:9.10` uses Debian 11, which OSV no longer covers.
- In the other 169, live lookups found 25,960 of the 26,608 vulnerabilities with permanent IDs, which is 97.6%. Trivy also listed 1,475 Debian entries with temporary IDs.
- Of the 648 missed, 114 are in libraries bundled with Julia. Most of the rest are PHP problems that OSV hasn't linked to packages yet.
- Live lookups also found about 3,500 that Trivy didn't, mostly on Ubuntu.
- 25% of the shared findings have a different severity, because the sources differ.

### Ubuntu images, after a fix

On 25 December 2026 we compared 32 Ubuntu-based images again (amd64, releases 22.04 to 26.10). Before the fix, a vulnerability counted when an Ubuntu security notice listed it for any release, with its general severity instead of Ubuntu's.

| Total over the 32 images | Before | After |
| --- | --- | --- |
| Called fixable, but not by Trivy | 335 | 29 |
| Found by Trivy but not by us | 22 | 40 |
| Shared findings with a different severity | 795 of 3,518 | 309 of 3,500 |

- The 29 are in `gradle:9.9-jdk25`, in Go and Python software.
- The 18 extra misses are all CVE-2026-40558 in Perl on 22.04 and 24.04. Ubuntu's notices list it only for other releases.
- The other 22 misses are ImageMagick entries in `buildpack-deps:jammy`.
- Six images on Debian, Alpine, AlmaLinux and Rocky Linux gave the same results as before.
