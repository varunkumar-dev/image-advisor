# image-advisor

Tells your AI model which container image to use, based on current vulnerability data instead of memory.

It compares trusted images, removes the ones that do not fit, scores the rest and returns one pick pinned by digest, two runners-up and the evidence. It runs on your computer, with no account, key or hosted service.

**Status:** early. It covers the [Docker Official Images](https://hub.docker.com/search?badges=official) on `amd64` and `arm64`, except those whose contents cannot be scanned reliably. See the [coverage list](COVERAGE.md).

## Install

You need Go 1.27.5 or newer. Go 1.21 and later fetch it automatically.

```bash
go build -o image-advisor .
```

## Use it from an AI app

Register the program as a local MCP server. In Claude Code:

```bash
claude mcp add image-advisor -- /full/path/to/image-advisor mcp
```

Other apps usually take this configuration:

```json
{"mcpServers": {"image-advisor": {"command": "/full/path/to/image-advisor", "args": ["mcp"]}}}
```

Then ask for something like "write a Dockerfile for this project". The model calls `recommend_image`.

## Use it from the command line

```bash
./image-advisor recommend --family python --version 3.13 --libc glibc
```

Add `--json` for the full answer, or `-h` for every option.

Some images come in several kinds. Without `--variant` you get the plain one, and the answer names the others:

```bash
./image-advisor recommend --family eclipse-temurin --version 25 --variant jre
```

## How it decides

Filters run first: processor type, version, variant, support end date, libc, distribution, publisher, size and shell. An image with a known-exploited vulnerability that already has a fix is also removed, and so is one built on a distribution release that is out of support.

- An image with no published support end date is kept, but scores 0 for support and carries a warning.
- An image Docker lists as deprecated is never recommended. The answer names the official alternatives.
- An image whose contents cannot be scanned reliably is reported as such, never as clean.

The rest get a score out of 100:

| Category | `security` (default) | `balanced` | `size` |
| --- | --- | --- | --- |
| Vulnerabilities | 60 | 45 | 30 |
| Rebuild age | 10 | 10 | 10 |
| Support left | 10 | 10 | 10 |
| Publisher trust | 10 | 10 | 10 |
| Download size | 10 | 25 | 40 |

Images within 3 points of each other count as tied. glibc wins a tie, then the smaller download.

## Data

A saved scan is built into the program, with one file for each image name in `data/`. Each request also checks the registry, OSV and CISA's known-exploited list for changes since then. If a check fails, the answer says so.

- After 48 hours the answer warns that the scan is old.
- After 7 days the tool refuses to answer unless you set `offline`.

No image list is kept by hand. Each scan reads Docker's own list of Official Images, its deprecation notes, and the support dates on [endoflife.date](https://endoflife.date). For each image it scans the newest supported versions and their main variants, up to 12 builds. Python and Node keep every supported version.

There is no published data feed yet, so rebuild the scan yourself. This needs [Trivy](https://github.com/aquasecurity/trivy). Leave out `--family` to scan everything:

```bash
./image-advisor scan --out data --family python,postgres
```

Then rebuild the program, or point it at the folder with `--data data`. `--data` and `IMAGE_ADVISOR_DATA` also accept an `https` address that serves the same folder; files are downloaded when first needed and checked against the index.

## Limits

- Programs compiled from source inside an image, such as the Python interpreter or Redis, are not seen by the scanner, so their own vulnerabilities can be missing.
- OSV does not cover Amazon Linux, Oracle Linux or Red Hat packages, so the live check cannot find new vulnerabilities in them. The answer warns about this.
- Alpine and Debian report unfixed vulnerabilities differently, so scores across the two are not a fair comparison. The answer warns about this.
- Vulnerabilities found by the live check take their severity from OSV, which can rate them higher than the scan does.
- The tool does not build or test your app. The calling model should do that with the pick.

## Test

```bash
go test ./...
```

After a scan, refresh the coverage list:

```bash
go run . list --data data > COVERAGE.md
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
