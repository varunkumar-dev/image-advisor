<img src="https://raw.githubusercontent.com/varunkumar-dev/image-advisor/main/docs/images/icon.png" alt="" width="96">

# image-advisor

[![Checks](https://github.com/varunkumar-dev/image-advisor/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/varunkumar-dev/image-advisor/actions/workflows/checks.yml)
[![Release](https://img.shields.io/github/v/release/varunkumar-dev/image-advisor)](https://github.com/varunkumar-dev/image-advisor/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/varunkumar-dev/image-advisor)](go.mod)
[![Licence](https://img.shields.io/github/license/varunkumar-dev/image-advisor)](LICENSE)
[![image-advisor on Glama](https://glama.ai/mcp/servers/varunkumar-dev/image-advisor/badges/score.svg)](https://glama.ai/mcp/servers/varunkumar-dev/image-advisor)

Ask an AI model for a Dockerfile and it picks the base image from memory. It can't know which tags were rebuilt last week, which are out of support, or which picked up a critical vulnerability this morning.

image-advisor fixes that. It's a small program that AI coding agents such as Claude Code, Codex and Cursor can call to ask "which image should I use?". It looks up the current facts, compares the options and answers with the best glibc image (such as Debian or Ubuntu) and the best Alpine one, with the evidence for each:

```
$ image-advisor recommend --family python

FROM python:3.15-slim

python:3.15-slim is the only glibc image compared that fits the request and has no vulnerability that is being used in attacks.
python:3.15-slim (amd64) has 126 known vulnerabilities. 3 can be fixed by an update, including 1 critical or high. 26 critical or high have no fix yet. None are known to be used in attacks.
The exact build that was checked: python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

FROM python:3.15-alpine

python:3.15-alpine is the only musl image compared that fits the request.
python:3.15-alpine (amd64) has 8 known vulnerabilities. 8 can be fixed by an update, including 3 critical or high. None are known to be used in attacks.
The exact build that was checked: python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b

How to choose: Use python:3.15-alpine if everything the project installs works with musl, the C library in Alpine. If not, or if you are unsure, use python:3.15-slim, which has glibc. Do not choose by the vulnerability totals alone.

Checked for amd64. The image can cover other processor types, which were not checked.

IMAGE                               SCORE   SIZE MB   VULNS  FIXABLE  NO FIX     REBUILT  SUPPORTED UNTIL  LINUX UNTIL
python:3.15-slim                     91.7      44.6     126        3     123  2026-12-19  2031-10-31       2030-06-30
python:3.15-alpine                   86.6      20.0       8        8       0  2026-12-16  2031-10-31       2028-11-01
python:3.15                          60.1     420.0     624       16     608  2026-12-19  2031-10-31       2030-06-30
Warning: Alpine mostly does not list vulnerabilities that have no fix, so python:3.15-alpine can have more than are shown. Do not compare its total or its score with those of an image on another distribution.
Warning: python:3.15 was compared but is not a safe fallback. It contains a known-exploited vulnerability with no fix yet: CVE-2026-123158.
Next: Build the application and run its tests on that image. If you chose python:3.15-alpine and the build or tests fail because of the image, use python:3.15-slim instead. If they fail on python:3.15-slim because of the image, ask the user what to do. Every other glibc image compared contains a vulnerability that is being used in attacks and has no fix yet. Tell the user which image you chose and why, and give the numbers for both: python:3.15-slim has 126 known vulnerabilities (3 with a fix, 123 without), and python:3.15-alpine has 8 known vulnerabilities (8 with a fix, 0 without). Add that Alpine mostly does not list the ones without a fix, so its number can be too low. Add that the numbers are for the build that was checked, and the same name can point to a newer build later.

Checked 2026-12-29T15:54:06Z. Oldest data used: 2026-12-28T19:43:29Z.
```

Fixed rules rank the images, not the AI, so the same facts always give the same answer. The one thing left to the AI is whether your project works on Alpine, because it can see your project and this tool can't. When there's no such choice, you get one image. It runs on your computer and needs no account or API key.

It's an early version. It covers the current [Docker Official Images](https://hub.docker.com/search?badges=official) for `amd64` and `arm64`, with [some exceptions](#what-it-cant-do).

## Install

You don't need Go or anything else installed.

**1. Get the program.** Copy the command for your computer into a terminal. It puts the latest release in `~/.local/bin`.

On a Mac with Apple silicon (for an Intel processor, change `arm64` to `amd64`):

```bash
mkdir -p ~/.local/bin && curl -fL https://github.com/varunkumar-dev/image-advisor/releases/latest/download/image-advisor_darwin_arm64.tar.gz | tar -xz -C ~/.local/bin image-advisor
```

On Linux (for an ARM processor, change `amd64` to `arm64`):

```bash
mkdir -p ~/.local/bin && curl -fL https://github.com/varunkumar-dev/image-advisor/releases/latest/download/image-advisor_linux_amd64.tar.gz | tar -xz -C ~/.local/bin image-advisor
```

On Windows, download the zip file for [Intel and AMD](https://github.com/varunkumar-dev/image-advisor/releases/latest/download/image-advisor_windows_amd64.zip) or [ARM](https://github.com/varunkumar-dev/image-advisor/releases/latest/download/image-advisor_windows_arm64.zip), unzip it and put `image-advisor.exe` in any folder you like. Use its full path in place of `~/.local/bin/image-advisor` below. The program isn't signed yet, so Windows may warn you or refuse to run it.

**2. See if it runs.** This should print the version:

```bash
~/.local/bin/image-advisor version
```

**3. Add it to your AI coding agent.** For Claude Code:

```bash
claude mcp add --scope user image-advisor -- ~/.local/bin/image-advisor mcp
```

For others, see [Use it from an AI coding agent](#use-it-from-an-ai-coding-agent). You can also use it [from the command line](#use-it-from-the-command-line), without an agent.

We run the Linux program for `amd64` before each release. The others are built and checked the same way, but not run. The [release page](https://github.com/varunkumar-dev/image-advisor/releases/latest) also has `image-advisor.mcpb`, which holds the programs for every system in one file, for apps that install MCP bundles, such as Claude Desktop. The program is about 85 MB unpacked, because the tool that reads image contents is built in. The licences of the code it contains are in `THIRD_PARTY_LICENSES.txt`, next to it in the download.

### Check the download first

The commands above unpack the file without comparing it with its published checksum. To do that, download the file for your computer and `checksums.txt` from the [latest release](https://github.com/varunkumar-dev/image-advisor/releases/latest) in your browser. Then print the file's SHA-256, with the name of your file. On a Mac:

```bash
shasum -a 256 ~/Downloads/image-advisor_darwin_arm64.tar.gz
```

On Linux:

```bash
sha256sum ~/Downloads/image-advisor_linux_amd64.tar.gz
```

On Windows, in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 $HOME\Downloads\image-advisor_windows_amd64.zip
```

Compare it with the line for your file in `checksums.txt`. Capital letters don't matter. **If it's different, stop and delete the file.** If it's the same, you have the file that is on the release page. The check can't tell you who put it there.

Then unpack it. On a Mac or Linux:

```bash
mkdir -p ~/.local/bin && tar -xzf ~/Downloads/image-advisor_darwin_arm64.tar.gz -C ~/.local/bin image-advisor
```

The Mac program isn't signed yet, so a Mac may refuse to run one that came from a browser. This allows it:

```bash
xattr -d com.apple.quarantine ~/.local/bin/image-advisor
```

### Build it yourself

You need Go 1.21 or newer. If yours is older than 1.27.5, Go downloads the right version for you. The first build can take a few minutes, mostly for downloads.

```bash
git clone https://github.com/varunkumar-dev/image-advisor
```

```bash
cd image-advisor
```

```bash
go install -ldflags "-s -w" .
```

This puts the program in the folder that `go env GOBIN` prints or, if that prints nothing, in `$(go env GOPATH)/bin`. You can delete the source folder afterwards. Use that path in place of `~/.local/bin` below.

## Update

The program never updates itself without being asked. When a newer release is available, the answer ends with a notice, and an AI coding agent gets the same text as `update_notice`. The agent is told to ask you first, and to update only if you agree. You can also do it yourself:

```bash
~/.local/bin/image-advisor update
```

This downloads the newest release for your computer from GitHub, compares it with `checksums.txt`, and checks that it runs. Only then does it replace the old program. If anything goes wrong, the old one stays. As with a download by hand, the check can't tell you who put the file there. Afterwards, restart your AI coding agent, because the old version runs until then. The MCP setup stays the same, and so do the saved answers.

- **Claude Desktop and other apps with the MCP bundle:** the app looks after its own copy, so download the new `image-advisor.mcpb` from the [latest release](https://github.com/varunkumar-dev/image-advisor/releases/latest) and install it there.
- **Built from source:** get the newest source code and run `go install` again. Such a build only shows a notice, or updates this way, if it was made from a release's tag.

If GitHub can't be reached, there's no notice, and the answer doesn't wait for it.

The facts about images don't depend on this. They are looked up live by every version.

## Use it from an AI coding agent

In Claude Code, this adds it to all your projects:

```bash
claude mcp add --scope user image-advisor -- ~/.local/bin/image-advisor mcp
```

Most other MCP clients, including Claude Desktop, take a configuration like this:

```json
{"mcpServers": {"image-advisor": {"command": "/full/path/to/image-advisor", "args": ["mcp"]}}}
```

Then ask for what you need, such as "write a Dockerfile for this project". The model calls a tool named `recommend_image`, fills in the options from your project and uses an image from the answer. If there are two, the answer tells it how to choose.

### Plain names or digests

The model is told to write the plain name, such as `python:3.15-slim`. Docker keeps improving the image behind that name, so you get its security fixes when you build with `docker build --pull`. The numbers in the answer are for the build that was checked, and a newer one can differ.

If your project already pins its images by digest, or you ask for it, the model is told to use the longer name instead. It's `pinned` in the answer, and looks like `python:3.15-slim@sha256:0f67…`. That always gives you the build that was checked, on every processor type the image supports. It also gets no security fixes until someone changes the digest, so let a tool such as Dependabot or Renovate do that.

### How much context it uses

Very little. There's only one tool, and its description and options, with the instructions, are about 3,800 characters, or roughly 1,000 tokens.

A typical answer is another 2,500 to 4,400 characters. The one for `python` took about 2,000 tokens in Claude Code and 1,400 in Codex. One for two processor types is up to about 5,300 characters. The answer is sent once, as text that holds JSON. It gives vulnerability counts, not the full list, and names only the ones being used in attacks. So `python:3.13`, with hundreds of vulnerabilities, takes no more room than a clean image.

## Use it from the command line

```bash
image-advisor recommend --family postgres
```

If your terminal can't find it, type `~/.local/bin/image-advisor` instead, or add `~/.local/bin` to your `PATH`.

Only `--family` is required. AI coding agents have the same options, written with underscores (`max_size_mb`). There, `use_case` is the required one, and leaving out `family` returns the list of names.

| Option | Default | What it does |
| --- | --- | --- |
| `--family` | | The image name, such as `python` or `postgres` |
| `--version` | newest supported | A version, such as `3.13`. An exact one, such as `3.13.2`, allows only that, and Docker keeps few of them up to date. If it has moved on, or the image's names don't confirm that version, there's no recommendation and the answer says which version to ask for. Where a project has long-term support releases, the default is the newest of those |
| `--variant` | the plain image | A kind of build, such as `jre` for Java or `fpm` for PHP. The answer lists the others. Slim and Alpine builds are not variants, because every variant already includes them |
| `--arch` | `amd64` | Processor types, separated by commas. The image must support all of them |
| `--libc` | `any` | `glibc` or `musl`, for just one recommendation. Choose `glibc` if you install prebuilt binaries that have no musl version, such as PyTorch |
| `--os` | `any` | One distribution, such as `debian` |
| `--needs-shell` | `unknown` | `yes` removes images that have no shell |
| `--max-size-mb` | no limit | The largest download you accept, compared to the byte. Sizes are shown rounded up to 0.1 MB |
| `--priority` | `security` | `security`, `balanced` or `size`. See the [score table](#how-it-chooses) |
| `--max-candidates` | `5` | How many images to show, up to 10. The one or two recommendations are always shown |
| `--sources` | `official,verified` | Allowed publishers. Every image covered today is official, so this changes nothing yet |
| `--use-case` | | What the image is for. It's only repeated in the answer |
| `--offline` | off | Use only what earlier requests saved |
| `--epss` | off | Attach shadow-mode FIRST EPSS exploit probabilities (CLI only; does not affect scores or ranking) |
| `--json` | off | Print the full answer as JSON. Command line only |

Some common names work as shortcuts for `--family`:

| You can write | It means |
| --- | --- |
| `java`, `jdk`, `jre`, `temurin` | `eclipse-temurin` |
| `python3`, `py` | `python` |
| `nodejs`, `node.js` | `node` |
| `go` | `golang` |
| `postgresql` | `postgres` |
| `mongodb` | `mongo` |
| `mosquitto` | `eclipse-mosquitto` |

`jre` only sets the family. For the smaller image that just runs Java, add `--variant jre`. Give the version separately: `--family java --version 8`, not `java8`. For Java 8, `1.8` works too. An update, such as `1.8.0_392` or `8u392`, is treated as an exact version. Leave out the build number, such as `-b08`, because it isn't checked.

The exit code tells a script what happened: `0` for a recommendation, `2` when no image fits the request, `3` when none was recommended but one that couldn't be checked might fit, and `1` for any other problem, such as a wrong option or an unreachable source.

**Don't use `0` as permission to deploy.** It only says that there's a recommendation. That can be an image with a vulnerability that's being used in attacks, if nothing better was found, or one chosen from data that's up to 7 days old, or without the images that couldn't be checked. The answer says so each time. In a script, read `known_exploited`, `rejected`, `freshness` and `warnings` from the `--json` answer, and let a person review the change.

The `--json` answer has one or two `recommendations`, `how_to_choose` when there are two, up to two runners-up, the score for each category, every rejected image with the reason, any warnings, and how old the data is. For each image it gives the plain name (`image`), the name with its digest (`pinned`), the number of known vulnerabilities, how many have a fix, how many don't, and how many of each are critical or high.

## How it chooses

First it throws out images that can't be right:

- They don't match the version, variant, processor, libc, distribution, publisher, size or shell you asked for.
- The version, or the Linux distribution underneath, is out of support.
- They contain a vulnerability that attackers are already using and that has a fix.
- Docker lists them as deprecated. The answer names the official replacements.
- Their contents can't be checked. The answer says so and never shows them as clean.

With several processor types, all of them have to pass. Each gets a score of its own, and the lowest one counts. The full answer gives the scores and the vulnerability counts for each, and names the one that set the score. The size shown is that of the largest build, and the rebuild date that of the oldest. The rebuild date and the end of Linux support are unknown if they are for any of them. An image can cover processor types you didn't ask about, and those are not checked. The answer says which ones were.

The main counts cover all of them, with each vulnerability counted once. One that has a fix for only some of the packages or processor types it affects counts as fixable, and the answer says so. If it's critical or high where it has no fix, it counts as unfixed among the critical and high ones.

An image is often published on several distribution releases, such as Debian trixie and bookworm. Only Docker's usual one is compared, unless it can't be checked or doesn't fit. Then up to two others are tried. If there is still nothing that fits, or only images with a vulnerability that's being used in attacks, the search goes on, up to 12 images for one request. When a family has images with glibc and images with musl, each kind is searched for on its own, so a good Alpine image doesn't end the search for a Debian one. The answer says how many were left untried, and names them if nothing fits.

If nothing is left, it tells you which rule removed the most. It never relaxes a rule quietly.

The rest get a score out of 100. `--priority` sets how the points are split:

| Category | Full marks | `security` | `balanced` | `size` |
| --- | --- | --- | --- | --- |
| Vulnerabilities | None known | 60 | 45 | 35 |
| Package count | 75 packages or fewer; no points at 750 | 5 | 5 | 5 |
| Rebuild age | Rebuilt in the last 14 days; no points at 90 | 10 | 10 | 10 |
| Support left | 24+ months for the runtime and 12+ months for Linux | 10 | 10 | 10 |
| Publisher | Official or verified | 5 | 5 | 5 |
| Download size | 10 MB or less; no points at 1,000 | 10 | 25 | 35 |

For vulnerabilities, each one adds a penalty: 8 for critical, 3 for high, 1 for medium or unknown, 0.2 for low. One with no fix yet costs nothing (a fix that's older than the installed version doesn't count), and one being used in attacks adds 20, fix or no fix. The points are then `60 / (1 + penalty / 50)`, with 45 or 35 in place of 60 for the other priorities. Kernel packages don't count, because containers use the host's kernel. Debian's tracker has no "critical" urgency level, so a Debian "high" rating is treated as critical when its CVSS score is 9.0 or higher.

Vulnerabilities with no fix yet are left out because Debian and Ubuntu list them but Alpine mostly doesn't, so counting them would punish the distributions that tell you more. Package count rewards leaner images directly from their contents list without depending on what each distribution reports. The answer still shows the totals. So a high score doesn't mean there are no unfixed ones, and the answer says how many of those are critical or high. An image's score depends only on its own facts and the date, not on what it's compared with.

An image with a vulnerability that's being used in attacks and has no fix yet only comes first when no other image compared fits, whatever its score. Then the answer warns you, and says so if there are more it could have looked at.

Otherwise the highest score wins, and the smaller download decides between equal scores. If nobody publishes a support date for the runtime or the Linux distribution underneath (other than `scratch`), the image stays in but gets 0 for support and a warning.

### Debian or Alpine

The score never chooses between an image with glibc, such as Debian or Ubuntu, and one with musl, which is Alpine. When a family has both, you get the best of each, for two reasons:

- **Their vulnerability lists can't be compared.** Debian and Ubuntu list vulnerabilities that have no fix. Alpine mostly doesn't, so its totals look better than they are. Any way of scoring that gap would favour one side.
- **Alpine doesn't work for every project.** Some prebuilt software needs glibc. The tool can't see what you install, but the AI agent or person asking can.

So the answer gives one rule: use Alpine if everything the project installs works with musl. If not, or if you're unsure, use the other one. If the Alpine build fails, the other one is the fallback. For `postgres`, the answer also says to keep the C library that existing data was created with, because a change can break its indexes.

You get one recommendation when only one kind exists or fits, when you set `--libc` or `--os`, or when only one of the two is free of vulnerabilities that are being used in attacks. You also get one when the best image has no C library at all, because it holds little more than one program (`scratch`).

## Where the facts come from

There's no saved scan and no list of images to maintain. Each request asks these public sources:

| Question | Source | Asked again after |
| --- | --- | --- |
| Which images and versions exist? | [Docker's own list](https://github.com/docker-library/official-images) | 1 hour |
| Is the image deprecated? | [Docker's image documentation](https://github.com/docker-library/docs) | 1 day |
| Which build does the tag point to now? | Docker Hub | 5 minutes |
| What's inside it, how big is it, when was it built? | A mirror of Docker Hub run by Google or Amazon, or Docker Hub itself | Never; a build doesn't change |
| Which vulnerabilities does it have? | [OSV](https://osv.dev), plus Go's vulnerability index for the exact names of Go modules | 1 hour. Go's index, and severities that come from the general record of a CVE: 1 day |
| Are any being used in attacks? | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 1 hour |
| How likely are they to be exploited? *(optional `--epss` shadow mode)* | [FIRST EPSS](https://www.first.org/epss/data) | 1 day |
| How long is it supported? | [endoflife.date](https://endoflife.date) | 6 hours |

It also asks GitHub whether there is a [newer version](#update) of image-advisor, and saves the answer for a day. That has no effect on the choice.

Docker publishes a list of contents with about three quarters of the images. For the rest, or if the list says that it's for a different image, the tool downloads the image and makes the list itself with [Syft](https://github.com/anchore/syft). It only reads the files and never runs the image.

**Speed.** The first answer for a common image usually takes 5 to 30 seconds, depending on your connection, and repeats take under a second. AI coding agents that support progress messages can show how many images have been checked. A large image without a published list can take half a minute or more. If one isn't ready after 50 seconds, the agent gets an answer without it. Reading continues in the background, so ask again a little later. The command line waits up to 5 minutes.

**Saved answers.** They live in `<user cache folder>/image-advisor/image-advisor-v1`, or in `$IMAGE_ADVISOR_CACHE/image-advisor-v1` if you set `IMAGE_ADVISOR_CACHE`. The user cache folder is usually `~/Library/Caches` on a Mac, `~/.cache` on Linux and `%LocalAppData%` on Windows. Each one records when it was fetched, so copying the folder doesn't make it look newer. Answers over 30 days old are never used, and are deleted the next time the program starts. Damaged ones are fetched again. Other files are never touched. The tool trusts what is in there, so don't share the folder with anyone, or any build job, that you wouldn't trust to choose the image.

**When a source is down.** It tries again twice, unless the source asks for a longer wait than five seconds. If that fails, you get its last saved answer, with a warning that says how old it is. After 7 days the tool refuses to answer unless you use `--offline`. If nothing was saved, it leaves out the images it couldn't check and lists them with the reason, or tells you it can't answer. That includes an image with only some of its vulnerability details missing, because it would look safer than it is. CISA's list has a second source, its copy on GitHub. The copy is also used when the first list is damaged, such as one with fewer entries than it says it has. Without either, there is no recommendation.

**Privacy.** The sources see only the names and versions of public images and the software in them. The question to GitHub about a newer version doesn't say which one you have. An update downloads the file for your system, so GitHub sees which one that is. Nothing about your project is sent, including the use case, and there's no usage tracking.

## How accurate it is

On 28 December 2026 we benchmarked the current `security`-priority pipeline against [Grype](https://github.com/anchore/grype) on 24 fixed `amd64` digests across 11 official image families (`go run ./internal/benchmark`; see [docs/benchmark-2026-12-28.md](docs/benchmark-2026-12-28.md)). Permanent-ID recall was **97.2%** overall (**99.5%** on Debian/Ubuntu, **60.6%** on Alpine due to Grype CPE matches), severity agreement on shared CVEs was **98.0%** overall (**99.0%** on Debian/Ubuntu, **72.0%** on Alpine). The tool picked the same image from either source in both groups that had more than one to choose from: `python` with glibc and `nginx` with musl. The other 20 groups had only one image each.

Earlier, on 24 December 2026, we compared it with a full [Trivy](https://github.com/aquasecurity/trivy) scan of 169 images from across the Official Images (97.6% permanent-ID recall; 98.9% on 32 Ubuntu images after the 25 December fix).

## What it can't do

- **Check some images.** OSV has too little data on Oracle Linux, Amazon Linux, Red Hat and Photon, and Debian testing has no release number to look up. That rules out `mysql`, `percona`, `elasticsearch`, `kibana`, `logstash` 9, `amazonlinux`, `oraclelinux`, `photon`, `r-base` and the default `amazoncorretto`, plus the Red Hat builds of `eclipse-temurin` and `swift`.
- **See everything inside an image.** Software compiled from source, such as the Python interpreter or Redis itself, is often missing from the contents list, and so are its vulnerabilities. The same goes for the libraries bundled with Julia.
- **Catch the newest PHP problems.** OSV can be slow to link them to packages, which affects images such as `nextcloud`.
- **Compare Alpine and Debian exactly.** Alpine mostly doesn't list vulnerabilities that have no fix, so nobody can tell you how many it has. That's why the answer [gives you both](#debian-or-alpine).
- **Compare everything at once.** One request looks at up to 12 images, newest version first, and tells you if there were more. Set a version to narrow it down.
- **Test your app.** Build and test it with the image you get. If that fails, do what the answer says next. It never names an image to try next that has a vulnerability being used in attacks, and it says so when that image isn't among the ones shown.

## Run the tests

```bash
go test ./...
```

They use stand-ins for the public sources, so they don't need those to be online.

GitHub runs them, along with `go vet ./...`, on every pull request. If the change goes into the downloads, it also builds and checks all six.

## Publish a release

1. Open the [Release workflow](https://github.com/varunkumar-dev/image-advisor/actions/workflows/release.yml), choose **Run workflow**, and enter the version, such as `v0.1.0`. GitHub tests the newest code on main, builds and checks the downloads, and puts them in a draft.
2. When the whole run has passed, open the [draft](https://github.com/varunkumar-dev/image-advisor/releases) and publish it. Nobody else can see it before that. Publishing makes the version tag.
3. Publishing also starts the [MCP registry workflow](https://github.com/varunkumar-dev/image-advisor/actions/workflows/registry.yml), which lists the version in the [MCP registry](https://registry.modelcontextprotocol.io/). A listed version can't be changed, so try the files in the draft before you publish it. If this run fails, for example because the registry is down, run its failed job again.

If a Release run fails, start it again with the same version. If it left a draft, delete that first.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## Licence

Apache 2.0. See [LICENSE](LICENSE).
