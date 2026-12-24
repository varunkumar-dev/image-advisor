# image-advisor

Tells your AI model which container image to use, based on current vulnerability data instead of memory.

It compares trusted images, removes the ones that do not fit, scores the rest and returns one pick pinned by digest, two runners-up and the evidence. It runs on your computer, with no account, key or hosted service.

**Status:** early. It covers Python and Node on `amd64` and `arm64`.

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

## How it decides

Filters run first: processor type, version, support end date, libc, distribution, publisher, size and shell. An image with a known-exploited vulnerability that already has a fix is also removed.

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

A saved scan is built into the program. Each request also checks the registry, OSV and CISA's known-exploited list for changes since then. If a check fails, the answer says so.

- After 48 hours the answer warns that the scan is old.
- After 7 days the tool refuses to answer unless you set `offline`.

There is no published data feed yet, so rebuild the scan yourself. This needs [Trivy](https://github.com/aquasecurity/trivy):

```bash
./image-advisor scan --out data/snapshot.json.gz && go build -o image-advisor .
```

## Limits

- Alpine and Debian report unfixed vulnerabilities differently, so scores across the two are not a fair comparison. The answer warns about this.
- Vulnerabilities found by the live check take their severity from OSV, which can rate them higher than the scan does.
- The tool does not build or test your app. The calling model should do that with the pick.

## Test

```bash
go test ./...
```

## Licence

Apache 2.0. See [LICENSE](LICENSE).
