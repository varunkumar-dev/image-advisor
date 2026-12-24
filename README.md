# image-advisor

Tells your AI model which container image to use, based on current vulnerability data instead of memory.

It compares trusted images, removes the ones that do not fit, scores the rest and returns one pick pinned by digest, two runners-up and the evidence. It runs on your computer, with no account, key or hosted service.

**Status:** early. It covers the current [Docker Official Images](https://hub.docker.com/search?badges=official) on `amd64` and `arm64`, except those listed under [Limits](#limits).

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
- An image whose contents cannot be checked reliably is reported as such, never as clean.

The rest get a score out of 100:

| Category | `security` (default) | `balanced` | `size` |
| --- | --- | --- | --- |
| Vulnerabilities | 60 | 45 | 30 |
| Rebuild age | 10 | 10 | 10 |
| Support left | 10 | 10 | 10 |
| Publisher trust | 10 | 10 | 10 |
| Download size | 10 | 25 | 40 |

Images within 3 points of each other count as tied. glibc wins a tie, then the smaller download.

## Where the data comes from

Nothing is scanned ahead of time and no image list is kept by hand. Each request looks things up at these public sources:

| Question | Source |
| --- | --- |
| Which images and versions exist? | [Docker's own list](https://github.com/docker-library/official-images) and deprecation notes |
| What is inside an image, how big is it, when was it built? | The image registry, using the contents list Docker publishes with most images |
| How long is it supported? | [endoflife.date](https://endoflife.date) |
| Which vulnerabilities does it have? | [OSV](https://osv.dev) |
| Is one being used in attacks? | [CISA's known-exploited list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |

About a quarter of the images have no published contents list. For those, the tool downloads the image and makes the list itself with [Syft](https://github.com/anchore/syft), which is built in. It reads the files and never runs the image.

Answers are kept in your user cache folder, or the folder in `IMAGE_ADVISOR_CACHE`. The contents of a digest never change, so they are looked up once. Vulnerabilities are looked up again after an hour. Files over 30 days old are removed.

A first request usually takes 5 to 15 seconds, and a repeat under a second. A large image without a contents list can take a minute or more. An AI app then gets an answer without that image, and the next request finds it ready.

If a source cannot be reached:

- The answer uses its last saved data and says how old it is. Over 7 days old, the tool refuses to answer unless you set `offline`.
- An image that could not be looked up is listed as such. It is never shown as clean.

`offline` uses only what earlier requests saved.

## Limits

- OSV has too little data on Oracle Linux, Amazon Linux, Red Hat and Photon. Images built on them are reported as "cannot be checked". This affects `mysql`, `percona`, `elasticsearch`, `kibana`, `logstash`, `amazonlinux`, `oraclelinux`, `photon` and the default `amazoncorretto`, among others.
- Debian testing and other unreleased distributions cannot be checked either.
- Programs compiled from source inside an image, such as the Python interpreter, Redis or the libraries bundled with Julia, are often missing from contents lists, so their own vulnerabilities can be missing too.
- OSV can lag behind on some PHP packages, so recent vulnerabilities in images such as `nextcloud` can be missing.
- Alpine and Debian report unfixed vulnerabilities differently, so scores across the two are not a fair comparison. The answer warns about this.
- At most 12 images are compared for one request, newest version first. The answer says when there were more.
- The tool does not build or test your app. The calling model should do that with the pick.

## Test

```bash
go test ./...
```

The tests use imitations of the public sources, so they need no network.

## Licence

Apache 2.0. See [LICENSE](LICENSE).
