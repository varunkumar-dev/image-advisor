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

@@RESULTS@@

## Notes

- The doc does not set weights for the `balanced` and `size` presets. The values in the README are a first proposal.
- Not done: trying the server in two real AI apps (phase 2 exit test).
