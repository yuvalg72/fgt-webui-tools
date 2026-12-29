# Get help with FG-Magic

[Report a bug](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=bug-report.yml) · [Request a feature](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=feature-request.yml) · [Security concerns](SECURITY.md)

Start with [installation](docs/getting-started.md) or [troubleshooting](docs/troubleshooting.md). To open a ticket, sign in to GitHub and visit the [FG-Magic tracker](https://github.com/yuvalg72/fgt-webui-tools/issues). Search [open and closed reports](https://github.com/yuvalg72/fgt-webui-tools/issues?q=is%3Aissue) by view name and symptom. If you find a match, add any new observations there. Otherwise choose **New issue** and select a form. Use one issue per problem or proposal.

**Everything in an issue is public.** Use invented names and a short description. Remove device, customer, user and network identifiers from the title, text and attachments. Never post configurations, session data, cookies, tokens, HAR files or full CLI and console logs. For a possible vulnerability follow the [security policy](SECURITY.md).

## Report a bug

A bug is an existing behavior that fails or produces the wrong result. Check [troubleshooting](docs/troubleshooting.md) first, then open the [bug report form](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=bug-report.yml).

- **Title** — Name the view and the symptom. For example, “Firewall policy loses the filter after changing pages”.
- **Environment** — Give the FG-Magic version from the sidebar or file name, FortiOS version and build, browser name and exact version, and operating system. If relevant, describe VDOM mode, the role's read permissions and tunnel type in general terms.
- **Steps** — Start from a fresh management page. Give the shortest safe sequence of clicks and how often it happens.
- **Expected and actual results** — Describe both, including what the built-in view shows under the same scope. A short sanitized error category or HTTP status helps. Mention the last known working version if available.
- **Impact** — Explain which task is blocked and whether a workaround exists. Never repeat an IPsec reset to reproduce a report.

**Example with fictional data**

> On page two of a filtered policy list, selecting Refresh removes the filter. I expected the same search to remain active. This happens after every refresh, so I have to repeat the search. The built-in list still shows the matching policy.

## Request a feature

A feature request describes a task FG-Magic cannot currently do. Open the [feature request form](https://github.com/yuvalg72/fgt-webui-tools/issues/new?template=feature-request.yml).

- **Title and user need** — Name the task, who performs it and why it matters.
- **Current workflow** — Describe the workaround, how often it is needed and what it costs.
- **Proposed behavior** — Specify where the change belongs, what the operator sees and whether the action reads data or changes device state.
- **Success criteria** — Give a small example with an observable result. Include any constraints on permissions, privacy, firmware or browser behavior.

**Example**

> During a maintenance window I need to see only sessions with a failed selector. Today I scan every row. Add a read-only filter to IPsec tunnels. With two healthy sessions and one failed selector, the filter should show one row. Clearing it should restore all three without sending an operation to the device.

## After submission

Use the same issue for follow-up evidence and related links. If you verify a fix, add the tested versions and the result. For urgent operational incidents, use your organization's support process.
