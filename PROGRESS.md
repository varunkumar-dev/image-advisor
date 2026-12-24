# Progress

Scope: phases 1 and 2 of the design doc, plus support for all Docker Official Images.

## Finish line
- [x] The CLI reproduces the Python example from saved scan data
- [x] The same input and data give identical output
- [x] The MCP server returns a pinned image when called by a test client
- [x] All tests pass

## Tasks
- [x] 1. Data model, filters and scoring, tested on the saved Python scans
- [x] 2. Snapshot builder and data for Python and Node
- [x] 3. Live checks: registry digest, OSV, CISA
- [x] 4. CLI
- [x] 5. MCP server and test client
- [x] 6. README and end-to-end check

## All official images
- [x] 1. Image list and deprecations read from Docker, support dates matched by endoflife.date's own image names
- [x] 2. Images without support dates kept with 0 support points and a warning; variants such as `jre` and `fpm`
- [x] 3. More distributions; anything that cannot be scanned reliably is reported, never shown as clean
- [x] 4. One data file per image name, from the built-in copy, a folder or an `https` address
- [ ] 5. Full scan and coverage list (scan running; `data/` holds only the images finished so far)

## Notes

- Scores for the saved Python scans match the design doc: 78.6, 67.9, 45.6 and 23.7.
- Live requests took 0.4 to 1.3 seconds on 24 December 2026.
- Live check drill: with the saved findings for two Python 3.15 images erased, OSV recovered all 108 CVEs in 2.2 seconds.
- The doc does not set weights for the `balanced` and `size` presets. The values in the README are a first proposal.
- Not done: trying the server in two real AI apps (phase 2 exit test).
- Before publishing: check redistribution terms for the Trivy and OSV data in `data/`.
- Next: phase 3, the scheduled scan job and signed data files.
