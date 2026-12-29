# Contributing

Bug reports, ideas and pull requests are welcome. For anything larger than a small fix, please open an issue first, so that we can agree on the approach before you spend time on it. Report security problems [privately](SECURITY.md).

## Report a wrong answer

Include the command or the options you used, the full answer from `--json`, and what you expected. The answer repeats your `use_case`, so take out anything private first. The data changes daily, so the answer may not be the same a day later.

## Change the code

You need Go 1.21 or newer. It downloads the right version for you.

```bash
go vet ./...
```

```bash
go test ./...
```

The tests use stand-ins for the public sources, so they don't need those to be online. GitHub runs both commands on every pull request, with Go's race detector on. If the change goes into the downloads, such as Go code or the README, GitHub also builds and checks all six. That takes a few minutes, or about 12 when the dependencies change.

| Folder | What it does |
| --- | --- |
| `internal/advisor` | Handles one request from start to finish |
| `internal/engine` | Filters, scores and ranks. It never uses the network or reads the clock |
| `internal/live` | Reads the public sources and the image registries |
| `internal/official` | Reads Docker's list of images and the support dates |
| `internal/osv` | Looks up vulnerabilities and works out severity and fixes |
| `internal/epss` | Looks up how likely vulnerabilities are to be exploited, for `--epss`. It never affects the choice |
| `internal/sbom` | Reads what is inside an image |
| `internal/cache`, `internal/polite` | Save answers, and limit and repeat requests |
| `internal/update` | Asks GitHub whether a newer release is available, and installs it for `image-advisor update` |
| `internal/mcpserver` | Offers the tool to AI coding agents |
| `internal/benchmark` | Compares the results with other scanners on fixed images. It isn't part of the program |

## Rules to keep

- **Missing data must never make an image look better.** If something can't be checked, leave the image out and say why.
- **The same facts and date must give the same answer.** No AI model and no chance in the choice.
- **Nothing about the user's project leaves the computer.**
- **Don't relax what was asked for quietly.** Say that nothing fits.
- **Raise the number in the cache key** when you change what is saved or how it is checked. Otherwise old saved data is used.

Please add a test for each fix, and update the README when behaviour changes.

By contributing, you agree that your work is under the [Apache 2.0 licence](LICENSE).
