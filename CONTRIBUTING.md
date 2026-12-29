# Contributing to FG-Magic

For a defect or proposal, start with [Support](SUPPORT.md). The [product vision](docs/vision.md#does-a-feature-belong-here) has four questions every feature must pass. For sensitive findings, follow the [security policy](SECURITY.md). Contributions to this fork target `yuvalg72/fgt-webui-tools` on `main`.

## Build and test locally

Use Node.js 20 or newer, Python 3.10 or newer and Chromium. Run these commands from the repository root in a Python virtual environment.

```sh
npm ci
python3 -m pip install -r tests/requirements.txt
python3 tests/docs.py
python3 -m playwright install chromium
npm test
npm run test:legacy
sha256sum --check SHA256SUMS
```

Set `CHROMIUM_PATH` to use a local Chromium executable. `python3 tests/browser.py --group` runs one part: `launch`, `views`, `scope` or `actions`. The parts can run at the same time. The browser fixtures intercept network calls and replace the WebSocket. They require no firewall credentials. The separate legacy suite reproduces known failures of the original version. See [test coverage](docs/verification.md).

To repeat the same scenarios in Firefox after building, run these commands.

```sh
python3 -m playwright install firefox
python3 tests/browser.py --browser firefox
```

## Where changes belong

| Path | Responsibility |
| --- | --- |
| [src/launch.js](src/launch.js) and [src/main.js](src/main.js) | Page identification, panel lifecycle and navigation |
| [src/api.js](src/api.js) and [src/cli.js](src/cli.js) | REST requests, scope validation and the CLI queue |
| [src/catalog.js](src/catalog.js) and [src/tools.js](src/tools.js) | The CLI tool list, its allowlist and its page |
| [src/modules.js](src/modules.js) and [src/vpn.js](src/vpn.js) | Diagnostic views, tunnel identity and guarded actions |
| [src/report.js](src/report.js) | Sanitized report |
| [src/view.js](src/view.js) and [src/ui.css](src/ui.css) | Shared controls, tables and presentation |
| [build.mjs](build.mjs) | Bundle the readable script and single-line bookmarklet and write checksums |
| [poc/extension](poc/extension) | Extension experiment. Not a supported way to run FG-Magic |
| [tests](tests) | Unit tests, browser scenarios and original behavior |

## Add a CLI tool

1. Add one line to [src/catalog.js](src/catalog.js). Use a command that only reads and ends by itself. Mark a device-wide command with `!`.
2. Add the same row to the [CLI tools guide](docs/cli-tools.md). A test compares the two.
3. Say in the pull request where the syntax comes from and which device you tried it on, if any.
4. Add a table parser only with a synthetic copy of real output.

The build stops if the bookmark exceeds 65,536 characters, the most Firefox can save.

## Submit a change

1. Create a branch from the latest `main`. Keep each change focused. Link an existing issue if relevant.
2. Add a regression test with synthetic data. Test failures, cancellations and scope changes where applicable. Preserve explicit confirmation and target checks for writes.
3. Run the checks above and review the diff for private information. In the pull request, describe the user-visible outcome, tests run and any remaining limitations. Document rollback for changes to device operations.
4. Update the relevant guide. Keep troubleshooting cases, protocol details and build instructions in the guides instead of the product page.

## Versioning

The sidebar, output filenames and browser tests use the version in `package.json`. For a changed distribution, run `npm version patch --no-git-tag-version` for a compatible fix or `npm version minor --no-git-tag-version` for a feature. Rebuild with `npm test`. Keep only the current pair in `dist/` and update the [changelog](CHANGELOG.md), download links, screenshots and verification record.

Stage the intended files and run `node tests/check-version.mjs origin/main` against a freshly fetched base. CI rejects a changed distribution without a higher version. Documentation-only changes keep the existing product version.

## Origin and license

FG-Magic is maintained by [yuvalg72](https://github.com/yuvalg72) and distributed under [GNU GPL version 3](LICENSE), without warranty. It began as a fork of [FortiGate WebUI Tools 0.2.6](https://github.com/fwsec/fgt-webui-tools/commit/11ee99caed5a656221ca032cec26edd9dc8b4b9a) by Danny Jung, with contributions by Ahmed El-Marakby, Cameron Perrin, Murat Atay, James Shopland and David Bolt.

The [upstream source](fgt_webui_tools_v0.2.6.js) is preserved for comparison. The [legacy fixture](tests/fixtures/FG-Magic-0.2.6.txt) encodes the backticks in the original bookmarklet. The fork rewrites the UI, transport clients, validation and tests. See the [original community discussion](https://community.fortinet.com/t5/Support-Forum/FortiGate-WebUI-Tools-gt-IPsec-VPN-debug/m-p/282214).
