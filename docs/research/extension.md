# Research: bookmarklet, extension or both

**Question:** what is the best way to deliver CLI capabilities inside the FortiGate GUI? This page holds the evidence. The [proposed decision](../adr/0001-delivery-model.md) waits for the project owner.

## Experiment

[poc/extension](../../poc/extension) injects the unmodified FG-Magic script after a click, using only `activeTab` and `scripting`. It ran against a synthetic HTTPS and WebSocket appliance on 29 December 2026. The working bookmarklet was not changed.

| Observation | Bookmarklet | Extension |
| --- | --- | --- |
| Runs under `script-src 'self'` | Yes, from a real saved bookmark in Firefox 162 | Yes, Chromium 159 and Firefox 162 |
| Runs under `connect-src 'none'` | No | Chromium yes, Firefox no |
| Page hooks see its requests | Yes | No |
| Page script can read the open panel | Yes | Yes |
| Requests carry the session cookie and page origin | Yes | Yes |
| Traffic before a click or on another site | None | None |
| Size limit | 65,536 characters in Firefox, confirmed. 65,537 is refused | None that matters |

To repeat it, build the project and the unpacked extension, then run the check. The Firefox check needs its own browser, `geckodriver` and Selenium. Its file header lists the settings.

```sh
npm run build
node poc/extension/build.mjs
python3 poc/extension/check.py
```

A real FortiGate could still differ. Its content security policy, cookie names and origin checks are unknown here.

## Options compared

| Option | Description |
| --- | --- |
| A | Bookmarklet only |
| B | Extension only |
| C | Shared core with both targets |
| D | Local companion application or proxy |

Scores run from 1 to 5 and are a judgement, not a measurement.

| Criterion | Weight | A | B | C | D |
| --- | ---: | ---: | ---: | ---: | ---: |
| Security and operational safety | 25 | 3 | 4 | 4 | 2 |
| Technical capabilities | 20 | 3 | 4 | 4 | 4 |
| Maintainability | 15 | 3 | 3 | 3 | 2 |
| Enterprise deployment | 10 | 2 | 5 | 5 | 2 |
| User experience | 10 | 2 | 4 | 4 | 2 |
| Compatibility | 10 | 4 | 3 | 5 | 3 |
| Distribution and updates | 5 | 2 | 4 | 4 | 2 |
| Development effort | 5 | 5 | 3 | 2 | 1 |
| **Weighted total** | **100** | **2.95** | **3.80** | **3.95** | **2.45** |

**Reading the result.** Adding an extension is a stable conclusion. It stays ahead of A when weights change by half. Choosing C over B is not stable: with small changes to the scores, C won 60% of trials and B 40%. The difference is whether anyone needs the bookmarklet where extensions cannot be installed.

## Fit with the product vision

A growing CLI catalog is the strongest argument for an extension. The bookmark has a hard size limit, and every new parser uses some of it. Packing the stylesheet and keeping tools as short data entries bought room for now. Larger work, such as guided live debugging with decoded output, will not fit forever.

An extension does not add CLI access. Both targets use the same console connection and the same administrator permissions.

## What would change the conclusion

- FortiOS refuses the extension's WebSocket or POST because of its origin.
- The extension needs the page's own script world or a host permission.
- Nobody uses one of the two targets.

Any of the first two would remove most of the security advantage of B and C.

## Limits

- Fortinet documentation and the store consoles could not be opened from the research environment. Store rules were read from vendor source repositories and search extracts.
- Edge, Safari, managed browsers, single sign-on, two-factor sessions and self-signed certificates were not tested.
- `poc/extension` is not a product. It is unpacked, unsigned and has no icon or listing.

## Main sources

[Chrome activeTab](https://developer.chrome.com/docs/extensions/develop/concepts/activeTab) · [Chrome Web Store policies](https://developer.chrome.com/docs/webstore/program-policies/policies) · [Chrome Local Network Access](https://developer.chrome.com/blog/local-network-access) · [Firefox bookmark limit](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/toolkit/components/places/PlacesUtils.sys.mjs) · [MDN execution worlds](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting/ExecutionWorld) · [Mozilla add-on policies](https://extensionworkshop.com/documentation/publish/add-on-policies/)
