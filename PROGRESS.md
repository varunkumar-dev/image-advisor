# Progress

Where the build stands against the design doc.

## Done

- **Core engine and command line.** The rules reproduce the doc's Python example (78.6, 67.9, 45.6 and 23.7), and the same data always gives the same answer.
- **MCP server.** A test client gets a pinned image from the real program.
- **Live lookups** for all Docker Official Images. They replaced the saved scans.

## Not done

- Try the server in two real AI apps. This is the last test for phase 2.
- Skill file, ready-made downloads and a contribution guide (phase 4).
- Benchmark and public release (phase 5).
- Confirm the `balanced` and `size` weights. The design doc doesn't set them, so the current ones are a first proposal.

## Comparison with Trivy

On 24 December 2026 we compared live lookups with a full Trivy scan of the same 183 builds, covering every image name.

- 14 couldn't be compared. 13 are built on distributions we can't check, and `haskell:9.10` uses Debian 11, which OSV no longer covers.
- In the other 169, live lookups found 25,960 of the 26,608 vulnerabilities with permanent IDs, which is 97.6%. Trivy also listed 1,475 Debian entries with temporary IDs.
- Of the 648 missed, 114 are in libraries bundled with Julia. Most of the rest are PHP problems that OSV hasn't linked to packages yet.
- Live lookups also found about 3,500 that Trivy didn't, mostly on Ubuntu.
- 25% of the shared findings have a different severity, because the sources differ.
