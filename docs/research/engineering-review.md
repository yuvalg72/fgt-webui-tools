# From the 7.6 engineering review to 0.4.0

An engineering review dated 29 December 2026 examined the original 0.2.6 script and its failure on FortiOS 7.6. This table follows each finding to the current version. Section and page numbers refer to that review.

**Status:** *Resolved* means the code changed and a simulated test covers it. *Requires validation* means only a real FortiGate can answer.

| Review finding | Section, page | Status | Now |
| --- | --- | --- | --- |
| Source and fork verification | 1, p. 1 | Superseded | The fork was rewritten. The original stays for comparison |
| Startup depends on `runtime.js` | 4.1, p. 3 | Resolved | Page markers and a status request replace it |
| Startup depends on private navigation elements | 4.2, p. 3 | Resolved | Own panel in a shadow root |
| Inline Prism script against content security policy | 4.3, p. 3 | Resolved | Prism removed. A saved bookmark starts in Firefox under `script-src 'self'` |
| Root cause on a real 7.6 device | 1, 4 and 10, p. 1–8 | Requires validation | The original failure was never captured on a device |
| CLI has no queue or timeout | 4.4, p. 4 | Resolved | One command at a time, with a timeout |
| CLI reconnect is incomplete | 4.4, p. 4 | Resolved | Reconnects for a new command. Never repeats one |
| Fixed prompt assumption | 4.4, p. 4 | Partially resolved | Handles VDOM and bare prompts. Detection still relies on text |
| Binary frames, dropped output, split tokens | 4.4, p. 4 | Resolved | Frames are decoded and joined |
| Private console endpoint | 4.4, p. 4 | Requires validation | Unchanged dependency |
| CSRF cookie format | 4.5, p. 4 | Requires validation | Accepts both reported names. Stops if ambiguous |
| URL API tokens and `/logincheck` | 4.5, p. 4 | Obsolete | Uses the signed-in session only |
| FIPS-CC web console issue | 4.5, p. 4 | Requires validation | Not reproducible in simulation |
| REST responses are not checked | 4.6, p. 5 | Resolved | Status, format and shape are checked |
| Incomplete IPsec records disappear | 4.6, p. 5 | Resolved | Shown as unknown |
| VDOM is hard-coded or missing | 4.7, p. 5 | Partially resolved | REST and log links follow the selected VDOM. The CLI is checked but cannot be switched |
| Missing hostname failure | 5, p. 5 | Resolved | Tested. The view opens |
| No automated regression suite | 6, p. 6 | Resolved | Unit and browser suites |
| SD-WAN extensions | 6, p. 6 | Resolved | CLI tools cover link health, rule order and SLA history |
| Tiered diagnostics | 6, p. 6 | Superseded | Grouped tools that run on request |
| Built-in compatibility checks | 6 and 9, p. 6–7 | Partially resolved | Release and connection checks. No probe of individual commands |
| Tunnel actions lack confirmation | 7, p. 6 | Resolved | Named target, focus on Cancel, repeated checks |
| Unescaped values in HTML | 7, p. 6 | Resolved | Values are written as text |
| Selected and queried VDOM can differ | 7, p. 6 | Resolved | A mismatched response is withheld |
| Result of a change is not verified | 7, p. 6 | Resolved | State is read again after each step |
| Repeated launch duplicates the interface | 7, p. 6 | Resolved | One panel |
| Update check contacts GitHub | 7, p. 6 | Resolved | Removed. Links open only on a click |
| No pagination | 7, p. 6 | Partially resolved | Configuration lists are paged. Monitor lists are single responses |
| `sha386` label | 7, p. 6 | Superseded | Names come from device output |
| Compatibility matrix | 8, p. 7 | Requires validation | Simulated for 7.2, 7.4 and 7.6 |
| Layered 0.3.0 architecture | 9, p. 7 | Resolved | Separate launch, REST, CLI, view and feature modules |
| Optional native navigation integration | 9, p. 7 | Not yet implemented | Left out on purpose. It would bring back the private dependency |
| Read-only default and permission checks | 9, p. 7 | Partially resolved | Changes need confirmation. Permissions come from the device's answer |
| Console diagnostic for 7.6 | 10, p. 8 | Still relevant | Useful when the panel stays closed on a real device |

[Architecture](../architecture.md) · [Roadmap](../roadmap.md) · [Verification record](../verification.md)
