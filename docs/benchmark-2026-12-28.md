# Fixed-Digest Benchmark, Shadow EPSS, and VEX Investigation (2026-12-28)

This report records the repeatable **P1** benchmark against Grype, the **P2** FIRST EPSS shadow-mode experiment, and the **P3** machine-readable VEX & applicability investigation on 24 immutable `amd64` Docker Official Image builds across 11 families (`testdata/benchmark-digests.json`).

Reproduce with:

```bash
go run ./internal/benchmark
```

## P1: Fixed-Digest Benchmark vs. Grype (`v0.124.0`, DB `v6.1.11`)

### Aggregate metrics (24 images, 11 families, default `security` priority)

- **Permanent-ID recall (excluding Debian `TEMP-*`):** **97.2%** (`2,676 / 2,753`) — **Debian/Ubuntu:** **99.5%** (`2,576 / 2,588`); **Alpine:** **60.6%** (`100 / 165`, where all 65 Grype-only Alpine entries are `cpe-match`: 57 unfixed and 8 fixable)
- **Severity agreement on shared CVEs:** **98.0%** (`2,622 / 2,676`) — **Debian/Ubuntu:** **99.0%** (`2,550 / 2,576`) after normalizing Debian's `high` urgency ceiling against CVSS `>= 9.0`; **Alpine:** **72.0%** (`72 / 100`)
- **Family pick parity (`OSV fixable` vs. `Grype fixable`, `security` priority):** **11 / 11 (100%)** identical picks *(note: agreement with another scanner validates OSV parity, not real-world applicability or the `balanced`/`size` presets)*
- **Unfixed CVE asymmetry:**
  - Alpine: **OSV = 1** vs. **Grype = 58** (57 of Grype's 58 unfixed Alpine findings are `cpe-match`; 65 Alpine findings total are `cpe-match`)
  - Debian/Ubuntu: **OSV = 2,560** vs. **Grype = 2,531**
- **Grype noise breakdown across 2,753 findings:** **1,434** `wont-fix` (52.1%), **808** `Negligible` (29.3%), **84** `cpe-match`
- **Fixable discrepancy root cause (`postgres:19` & `postgres:19-alpine`):**
  - 132 of the 141 OSV-only fixable findings came from a single static helper binary (`/usr/local/bin/gosu`) built with Go `stdlib@1.24.6` (66 real Go stdlib CVEs in each Postgres image that Docker's SBOM + OSV caught and Grype missed).
  - Because `gosu` is a tiny `setuid` wrapper that does not call `net/http` or `crypto/tls`, those 66 stdlib CVEs also highlight a clear symbol-level applicability gap (addressed via OpenVEX in P3).

### Per-image results

| Image | OS | Size MB | Pkgs (OSV) | OSV Perm/Fix | Grype Tot/Fix (WontFix/Neg/CPE) | Recall | Sev Agree | EPSS Max / >=10% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `python:3.15-slim` | debian 13 | 44.5 | 107 (81) | 122 / 3 | 126 / 8 (85/28/8) | 93.7% | 98.3% | 5.8% / 0 |
| `python:3.15-alpine` | alpine 3.25 | 20.0 | 52 (42) | 8 / 8 | 27 / 13 (0/1/22) | 18.5% | 60.0% | 1.6% / 0 |
| `python:3.15` | debian 13 | 419.9 | 490 (221) | 567 / 3 | 561 / 8 (249/214/8) | 99.8% | 99.1% | 91.5% / 5 |
| `node:26-slim` | debian 13 | 87.2 | 224 (200) | 148 / 28 | 147 / 28 (85/27/0) | 100.0% | 98.6% | 5.8% / 0 |
| `node:26-alpine` | alpine 3.25 | 63.2 | 163 (155) | 33 / 32 | 33 / 32 (0/0/0) | 100.0% | 93.9% | 1.2% / 0 |
| `php:8.6` | debian 13 | 188.4 | 169 (94) | 303 / 0 | 300 / 0 (144/134/0) | 100.0% | 99.3% | 73.6% / 1 |
| `php:8.6-alpine` | alpine 3.25 | 49.7 | 40 (29) | 4 / 4 | 21 / 4 (0/0/17) | 19.0% | 50.0% | 0.4% / 0 |
| `nginx:1.31` | debian 13 | 64.0 | 152 (116) | 271 / 0 | 268 / 0 (157/73/0) | 100.0% | 99.3% | 73.6% / 2 |
| `nginx:1.31-alpine-slim` | alpine 3.24 | 8.3 | 26 (26) | 7 / 7 | 7 / 7 (0/0/0) | 100.0% | 57.1% | 0.7% / 0 |
| `nginx:1.31-alpine` | alpine 3.24 | 28.8 | 89 (89) | 7 / 7 | 25 / 7 (0/0/18) | 28.0% | 57.1% | 0.7% / 0 |
| `httpd:2.4` | debian 13 | 45.4 | 112 (82) | 236 / 0 | 235 / 0 (147/54/2) | 99.1% | 99.1% | 73.6% / 1 |
| `httpd:2.4-alpine` | alpine 3.25 | 20.9 | 41 (33) | 4 / 4 | 6 / 4 (0/0/2) | 66.7% | 50.0% | 0.4% / 0 |
| `haproxy:3.4` | debian 13 | 47.3 | 83 (59) | 119 / 0 | 118 / 0 (85/27/0) | 100.0% | 98.3% | 5.8% / 0 |
| `haproxy:3.4-alpine` | alpine 3.25 | 20.6 | 24 (16) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `memcached:1.6` | debian 13 | 32.4 | 82 (57) | 121 / 0 | 120 / 0 (86/28/0) | 100.0% | 98.3% | 5.8% / 0 |
| `memcached:1.6-alpine` | alpine 3.25 | 6.0 | 20 (14) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `redis:8.12` | debian 13 | 59.0 | 78 (55) | 119 / 0 | 119 / 0 (85/27/1) | 99.2% | 98.3% | 5.8% / 0 |
| `redis:8.12-alpine` | alpine 3.23 | 45.4 | 30 (30) | 6 / 6 | 7 / 6 (0/0/1) | 85.7% | 50.0% | 0.7% / 0 |
| `postgres:19` | debian 13 | 170.0 | 152 (101) | 251 / 66 | 183 / 0 (110/51/0) | 100.0% | 98.9% | 73.6% / 1 |
| `postgres:19-alpine` | alpine 3.25 | 124.1 | 57 (47) | 71 / 71 | 5 / 5 (0/0/0) | 100.0% | 60.0% | 2.3% / 0 |
| `golang:1.27` | debian 13 | 317.1 | 208 (121) | 370 / 0 | 367 / 0 (194/143/0) | 100.0% | 99.2% | 91.5% / 4 |
| `golang:1.27-alpine` | alpine 3.25 | 75.4 | 18 (11) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `eclipse-temurin:25-jre-noble` | ubuntu 24.04 | 104.4 | 151 (301) | 46 / 13 | 44 / 13 (7/1/0) | 100.0% | 100.0% | 2.3% / 0 |
| `eclipse-temurin:25-jre-alpine` | alpine 3.24 | 78.0 | 55 (55) | 17 / 17 | 22 / 17 (0/0/5) | 77.3% | 82.4% | 0.7% / 0 |

### Family pick comparison

| Family | Current Pick (OSV Fixable) | Grype Fixable Pick | Shadow EPSS (OSV) | Shadow EPSS (Grype) |
| --- | --- | --- | --- | --- |
| `python` | `python:3.15-slim` (91.3) | `python:3.15-slim` (89.9) | `python:3.15-slim` (89.8) | `python:3.15-slim` (89.3) |
| `node` | `node:26-slim` (57.5) | `node:26-slim` (57.5) | `node:26-slim` (65.4) | `node:26-slim` (65.4) |
| `php` | `php:8.6` (91.9) | `php:8.6` (91.9) | `php:8.6-alpine` (93.5) | `php:8.6-alpine` (90.6) |
| `nginx` | `nginx:1.31` (84.4) | `nginx:1.31` (84.4) | `nginx:1.31-alpine-slim` (80.2) | `nginx:1.31-alpine-slim` (77.4) |
| `httpd` | `httpd:2.4` (85.8) | `httpd:2.4` (85.8) | `httpd:2.4-alpine` (85.3) | `httpd:2.4-alpine` (82.5) |
| `haproxy` | `haproxy:3.4` (96.4) | `haproxy:3.4` (96.4) | `haproxy:3.4` (92.6) | `haproxy:3.4` (92.7) |
| `memcached` | `memcached:1.6` (87.3) | `memcached:1.6` (87.3) | `memcached:1.6-alpine` (86.9) | `memcached:1.6` (83.5) |
| `redis` | `redis:8.12` (86.1) | `redis:8.12` (86.1) | `redis:8.12` (82.3) | `redis:8.12` (82.3) |
| `postgres` | `postgres:19` (51.2) | `postgres:19` (92.3) | `postgres:19` (58.5) | `postgres:19` (86.2) |
| `golang` | `golang:1.27-alpine` (80.0) | `golang:1.27-alpine` (75.6) | `golang:1.27-alpine` (82.6) | `golang:1.27-alpine` (80.0) |
| `eclipse-temurin` | `eclipse-temurin:25-jre-noble` (79.5) | `eclipse-temurin:25-jre-noble` (79.5) | `eclipse-temurin:25-jre-noble` (84.8) | `eclipse-temurin:25-jre-noble` (84.8) |

## P2: Shadow FIRST EPSS Findings

- **88.3% (`2,253 / 2,551`)** of unfixed CVEs across the 24 images sit **below 1% EPSS**, confirming that the vast majority of Debian's unfixed CVE list is low-exploitation-probability noise.
- **Why EPSS must remain shadow-only for now:** Every non-KEV CVE with `EPSS >= 10%` in this corpus was an old `LOW` / `unimportant` / `wont-fix` entry — led by `CVE-2011-3389` (**73.6% EPSS**, the 2011 TLS 1.0 BEAST attack, marked `unimportant`/`Negligible` by Debian) and `CVE-2009-4487` (**29.5% EPSS**, nginx log escape sequences). Weighting unfixed CVEs directly by raw EPSS flipped `php`, `nginx`, and `httpd` to Alpine primarily because of `CVE-2011-3389`.
- **Conclusion:** Keep `--epss` strictly in shadow mode (`VulnSummary.EPSS`, zero effect on scores or ranking) until EPSS is paired with applicability/severity filtering and validated across more builds.

## P3: Machine-Readable VEX & Applicability Investigation

### Public sources evaluated

| Source | Format | Live findings | Decision |
| --- | --- | --- | --- |
| **OCI OpenVEX attestations** (`https://openvex.dev/ns/v0.2.0`) | In-toto OCI attestation layer | **0 of 24** Docker Official Images attach OpenVEX today (all 24 attach SPDX + SLSA provenance only) | **Implemented in `internal/live` + `internal/vex`** at zero extra network cost (read from the same attestation manifest as SPDX), ready as soon as publishers attach VEX |
| **User-supplied OpenVEX (`--vex`)** | OpenVEX v0.2.0 JSON | Requires a digest-pinned canonical product statement (no tag-only or narrower `subcomponents`-only suppression) so exclusions apply strictly to verified builds | **Implemented via `--vex` + `internal/vex`**, always transparently reported in `vulnerabilities.not_affected` / `not_affected_by_arch` and `warnings` |
| **Canonical Ubuntu VEX** (`security-metadata.canonical.com/vex/`) | 88.2 MB monolithic `vex-all.tar.xz` | No per-CVE/per-image API; Ubuntu OSV advisories already give 100% recall & 100% severity agreement on `eclipse-temurin:25-jre-noble` | **Do not bundle or download** (preserves zero-DB design) |
| **Debian Security Tracker** | Embedded in OSV (`ecosystem_specific.urgency`) | Keyed by source package (`perl`, `sqlite3`), so it cannot distinguish `perl-base` vs `perl-modules` or `libsqlite3-0` vs `sqlite3` CLI | Keep existing OSV integration (already achieves 98.3–99.3% severity agreement with Grype) |
| **Alpine `secdb`** | No unfixed VEX | Grype's 58 unfixed Alpine findings are 98% `cpe-match` (57/58) | Keep current fixable-only cross-distro scoring rule |
