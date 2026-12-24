# Progress

Scope: phases 1 and 2 of the design doc, for all Docker Official Images, with live lookups instead of saved scans.

## Finish line
- [x] The ranking rules reproduce the Python example from the design doc: 78.6, 67.9, 45.6 and 23.7
- [x] The same input and data give identical output
- [x] The MCP server returns a pinned image when called by a test client
- [x] All tests pass

## Live lookups
- [x] 1. Disk cache that also stands in for unreachable sources
- [x] 2. Images, versions, deprecations and support dates read from Docker and endoflife.date
- [x] 3. Contents from Docker's published lists, or made with Syft
- [x] 4. Vulnerabilities from OSV, with a control question that detects releases OSV has no data for
- [x] 5. Saved scan data, the scan job code and the Trivy dependency removed
- [x] 6. Compared with a full Trivy scan of the same digests

## Comparison with Trivy

On 24 December 2026, live lookups were compared with a full Trivy scan of the same 183 digests, covering every image name.

- 13 images cannot be checked (Oracle, Amazon, Red Hat, Photon, Debian testing), and `haskell:9.10` is on Debian 11, which OSV no longer covers.
- For the other 169, live lookups found 25,960 of the 26,608 vulnerabilities with permanent IDs, or 97.6%. Trivy also listed 1,475 Debian entries with temporary IDs.
- Most of the 648 missed are PHP advisories OSV has not linked to packages yet, and 114 are in libraries bundled with Julia.
- Live lookups also found about 3,500 that Trivy did not, mostly on Ubuntu.
- 25% of the shared findings have a different severity, because the sources differ.

## Notes

- The doc does not set weights for the `balanced` and `size` presets. The values in the README are a first proposal.
- Not done: trying the server in two real AI apps (phase 2 exit test).
