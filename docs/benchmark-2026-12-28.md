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
- **Pick parity (`OSV fixable` vs. `Grype fixable`, `security` priority):** the same image in both groups that have more than one to choose from *(note: that is little evidence, and agreement with another scanner validates OSV parity, not real-world applicability or the `balanced`/`size` presets)*
- **Unfixed CVE asymmetry:**
  - Alpine: **OSV = 1** vs. **Grype = 58** (57 of Grype's 58 unfixed Alpine findings are `cpe-match`; 65 Alpine findings total are `cpe-match`)
  - Debian/Ubuntu: **OSV = 2,560** vs. **Grype = 2,531**
- **Grype noise breakdown across 2,753 findings:** **1,434** `wont-fix` (52.1%), **808** `Negligible` (29.3%), **84** `cpe-match`
- **Fixable discrepancy root cause (`postgres:19` & `postgres:19-alpine`):**
  - 132 of the 141 OSV-only fixable findings came from a single static helper binary (`/usr/local/bin/gosu`) built with Go `stdlib@1.24.6` (66 real Go stdlib CVEs in each Postgres image that Docker's SBOM + OSV caught and Grype missed).
  - Because `gosu` is a tiny `setuid` wrapper that does not call `net/http` or `crypto/tls`, those 66 stdlib CVEs also highlight a clear symbol-level applicability gap (see P3).

### Per-image results

| Image | OS | Size MB | Pkgs (OSV) | OSV Perm/Fix | Grype Tot/Fix (WontFix/Neg/CPE) | Recall | Sev Agree | EPSS Max / >=10% |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `python:3.15-slim` | debian 13 | 44.6 | 89 (81) | 122 / 3 | 126 / 8 (85/28/8) | 93.7% | 98.3% | 5.8% / 0 |
| `python:3.15-alpine` | alpine 3.25 | 20.0 | 34 (42) | 8 / 8 | 27 / 13 (0/1/22) | 18.5% | 60.0% | 1.6% / 0 |
| `python:3.15` | debian 13 | 420.0 | 472 (221) | 567 / 3 | 561 / 8 (249/214/8) | 99.8% | 99.1% | 91.5% / 5 |
| `node:26-slim` | debian 13 | 87.2 | 224 (200) | 148 / 28 | 147 / 28 (85/27/0) | 100.0% | 98.6% | 5.8% / 0 |
| `node:26-alpine` | alpine 3.25 | 63.3 | 163 (155) | 33 / 32 | 33 / 32 (0/0/0) | 100.0% | 93.9% | 1.2% / 0 |
| `php:8.6` | debian 13 | 188.5 | 169 (94) | 303 / 0 | 300 / 0 (144/134/0) | 100.0% | 99.3% | 73.6% / 1 |
| `php:8.6-alpine` | alpine 3.25 | 49.8 | 40 (29) | 4 / 4 | 21 / 4 (0/0/17) | 19.0% | 50.0% | 0.4% / 0 |
| `nginx:1.31` | debian 13 | 64.1 | 152 (116) | 271 / 0 | 268 / 0 (157/73/0) | 100.0% | 99.3% | 73.6% / 2 |
| `nginx:1.31-alpine-slim` | alpine 3.24 | 8.3 | 21 (26) | 7 / 7 | 7 / 7 (0/0/0) | 100.0% | 57.1% | 0.7% / 0 |
| `nginx:1.31-alpine` | alpine 3.24 | 28.8 | 72 (89) | 7 / 7 | 25 / 7 (0/0/18) | 28.0% | 57.1% | 0.7% / 0 |
| `httpd:2.4` | debian 13 | 45.5 | 112 (82) | 236 / 0 | 235 / 0 (147/54/2) | 99.1% | 99.1% | 73.6% / 1 |
| `httpd:2.4-alpine` | alpine 3.25 | 21.0 | 41 (33) | 4 / 4 | 6 / 4 (0/0/2) | 66.7% | 50.0% | 0.4% / 0 |
| `haproxy:3.4` | debian 13 | 47.4 | 83 (59) | 119 / 0 | 118 / 0 (85/27/0) | 100.0% | 98.3% | 5.8% / 0 |
| `haproxy:3.4-alpine` | alpine 3.25 | 20.7 | 24 (16) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `memcached:1.6` | debian 13 | 32.5 | 82 (57) | 121 / 0 | 120 / 0 (86/28/0) | 100.0% | 98.3% | 5.8% / 0 |
| `memcached:1.6-alpine` | alpine 3.25 | 6.1 | 20 (14) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `redis:8.12` | debian 13 | 59.0 | 78 (55) | 119 / 0 | 119 / 0 (85/27/1) | 99.2% | 98.3% | 5.8% / 0 |
| `redis:8.12-alpine` | alpine 3.23 | 45.5 | 23 (30) | 6 / 6 | 7 / 6 (0/0/1) | 85.7% | 50.0% | 0.7% / 0 |
| `postgres:19` | debian 13 | 170.0 | 152 (101) | 251 / 66 | 183 / 0 (110/51/0) | 100.0% | 98.9% | 73.6% / 1 |
| `postgres:19-alpine` | alpine 3.25 | 124.1 | 57 (47) | 71 / 71 | 5 / 5 (0/0/0) | 100.0% | 60.0% | 2.3% / 0 |
| `golang:1.27` | debian 13 | 317.1 | 208 (121) | 370 / 0 | 367 / 0 (194/143/0) | 100.0% | 99.2% | 91.5% / 4 |
| `golang:1.27-alpine` | alpine 3.25 | 75.5 | 18 (11) | 4 / 4 | 4 / 4 (0/0/0) | 100.0% | 50.0% | 0.4% / 0 |
| `eclipse-temurin:25-jre-noble` | ubuntu 24.04 | 104.4 | 119 (301) | 46 / 13 | 44 / 13 (7/1/0) | 100.0% | 100.0% | 2.3% / 0 |
| `eclipse-temurin:25-jre-alpine` | alpine 3.24 | 78.1 | 45 (55) | 17 / 17 | 22 / 17 (0/0/5) | 77.3% | 82.4% | 0.7% / 0 |

### Family pick comparison

The score only ranks images with the same C library, so each family has a row for glibc and one for musl. Only `python` with glibc and `nginx` with musl have more than one image to choose from here.

| Family | C library | Current Pick (OSV Fixable) | Runner-Up | Grype Fixable Pick | Shadow EPSS (OSV) | Shadow EPSS (Grype) |
| --- | --- | --- | --- | --- | --- | --- |
| `python` | glibc | `python:3.15-slim` (91.7) | `python:3.15` (68.3) | `python:3.15-slim` (90.3) | `python:3.15-slim` (90.1) | `python:3.15-slim` (89.7) |
| `python` | musl | `python:3.15-alpine` (86.6) | - | `python:3.15-alpine` (82.2) | `python:3.15-alpine` (91.2) | `python:3.15-alpine` (88.4) |
| `node` | glibc | `node:26-slim` (57.5) | - | `node:26-slim` (57.5) | `node:26-slim` (65.4) | `node:26-slim` (65.4) |
| `node` | musl | `node:26-alpine` (57.9) | - | `node:26-alpine` (57.0) | `node:26-alpine` (67.0) | `node:26-alpine` (66.2) |
| `php` | glibc | `php:8.6` (91.9) | - | `php:8.6` (91.9) | `php:8.6` (80.8) | `php:8.6` (80.9) |
| `php` | musl | `php:8.6-alpine` (90.9) | - | `php:8.6-alpine` (86.5) | `php:8.6-alpine` (93.5) | `php:8.6-alpine` (90.6) |
| `nginx` | glibc | `nginx:1.31` (84.4) | - | `nginx:1.31` (84.4) | `nginx:1.31` (72.3) | `nginx:1.31` (72.4) |
| `nginx` | musl | `nginx:1.31-alpine-slim` (74.0) | `nginx:1.31-alpine` (71.7) | `nginx:1.31-alpine-slim` (69.9) | `nginx:1.31-alpine-slim` (80.2) | `nginx:1.31-alpine-slim` (77.4) |
| `httpd` | glibc | `httpd:2.4` (85.8) | - | `httpd:2.4` (85.8) | `httpd:2.4` (74.6) | `httpd:2.4` (73.2) |
| `httpd` | musl | `httpd:2.4-alpine` (82.7) | - | `httpd:2.4-alpine` (78.4) | `httpd:2.4-alpine` (85.3) | `httpd:2.4-alpine` (82.5) |
| `haproxy` | glibc | `haproxy:3.4` (96.4) | - | `haproxy:3.4` (96.4) | `haproxy:3.4` (92.6) | `haproxy:3.4` (92.7) |
| `haproxy` | musl | `haproxy:3.4-alpine` (92.8) | - | `haproxy:3.4-alpine` (88.4) | `haproxy:3.4-alpine` (95.4) | `haproxy:3.4-alpine` (92.9) |
| `memcached` | glibc | `memcached:1.6` (87.3) | - | `memcached:1.6` (87.3) | `memcached:1.6` (83.4) | `memcached:1.6` (83.5) |
| `memcached` | musl | `memcached:1.6-alpine` (84.3) | - | `memcached:1.6-alpine` (80.0) | `memcached:1.6-alpine` (86.9) | `memcached:1.6-alpine` (84.4) |
| `redis` | glibc | `redis:8.12` (86.1) | - | `redis:8.12` (86.1) | `redis:8.12` (82.3) | `redis:8.12` (82.3) |
| `redis` | musl | `redis:8.12-alpine` (76.6) | - | `redis:8.12-alpine` (71.4) | `redis:8.12-alpine` (80.7) | `redis:8.12-alpine` (77.4) |
| `postgres` | glibc | `postgres:19` (51.2) | - | `postgres:19` (92.3) | `postgres:19` (58.5) | `postgres:19` (86.2) |
| `postgres` | musl | `postgres:19-alpine` (51.9) | - | `postgres:19-alpine` (78.6) | `postgres:19-alpine` (60.4) | `postgres:19-alpine` (84.9) |
| `golang` | glibc | `golang:1.27` (63.1) | - | `golang:1.27` (63.1) | `golang:1.27` (55.5) | `golang:1.27` (55.6) |
| `golang` | musl | `golang:1.27-alpine` (80.0) | - | `golang:1.27-alpine` (75.6) | `golang:1.27-alpine` (82.6) | `golang:1.27-alpine` (80.0) |
| `eclipse-temurin` | glibc | `eclipse-temurin:25-jre-noble` (80.1) | - | `eclipse-temurin:25-jre-noble` (80.1) | `eclipse-temurin:25-jre-noble` (85.4) | `eclipse-temurin:25-jre-noble` (85.4) |
| `eclipse-temurin` | musl | `eclipse-temurin:25-jre-alpine` (66.8) | - | `eclipse-temurin:25-jre-alpine` (64.3) | `eclipse-temurin:25-jre-alpine` (75.7) | `eclipse-temurin:25-jre-alpine` (73.6) |

## P2: Shadow FIRST EPSS Findings

- **88.3% (`2,253 / 2,551`)** of unfixed CVEs across the 24 images sit **below 1% EPSS**, confirming that the vast majority of Debian's unfixed CVE list is low-exploitation-probability noise.
- **Why EPSS must remain shadow-only for now:** Every non-KEV CVE with `EPSS >= 10%` in this corpus was an old `LOW` / `unimportant` / `wont-fix` entry — led by `CVE-2011-3389` (**73.6% EPSS**, the 2011 TLS 1.0 BEAST attack, marked `unimportant`/`Negligible` by Debian) and `CVE-2009-4487` (**29.5% EPSS**, nginx log escape sequences). Weighting unfixed CVEs directly by raw EPSS flipped `php`, `nginx`, and `httpd` to Alpine primarily because of `CVE-2011-3389`.
- **Conclusion:** Keep `--epss` strictly in shadow mode (`VulnSummary.EPSS`, zero effect on scores or ranking) until EPSS is paired with applicability/severity filtering and validated across more builds.

## P3: Machine-Readable VEX & Applicability Investigation

### Public sources evaluated

| Source | Format | Live findings | Decision |
| --- | --- | --- | --- |
| **OCI OpenVEX attestations** (`https://openvex.dev/ns/v0.2.0`) | In-toto OCI attestation layer | **0 of 24** Docker Official Images attach OpenVEX today (all 24 attach SPDX + SLSA provenance only) | **Not adopted.** There is nothing to read yet, and an unsigned statement could hide a real vulnerability |
| **User-supplied OpenVEX** | OpenVEX v0.2.0 JSON | Would need a statement pinned to the exact digest, rewritten after every rebuild | **Not adopted** |
| **Canonical Ubuntu VEX** (`security-metadata.canonical.com/vex/`) | 88.2 MB monolithic `vex-all.tar.xz` | No per-CVE/per-image API; Ubuntu OSV advisories already give 100% recall & 100% severity agreement on `eclipse-temurin:25-jre-noble` | **Do not bundle or download** (preserves zero-DB design) |
| **Debian Security Tracker** | Embedded in OSV (`ecosystem_specific.urgency`) | Keyed by source package (`perl`, `sqlite3`), so it cannot distinguish `perl-base` vs `perl-modules` or `libsqlite3-0` vs `sqlite3` CLI | Keep existing OSV integration (already achieves 98.3–99.3% severity agreement with Grype) |
| **Alpine `secdb`** | No unfixed VEX | Grype's 58 unfixed Alpine findings are 98% `cpe-match` (57/58) | Keep the fixable-only scoring rule, and do not rank Alpine against other distributions |
