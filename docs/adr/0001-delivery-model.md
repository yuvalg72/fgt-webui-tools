# ADR 0001: delivery model

**Status: proposed.** Nothing here is approved. The bookmarklet stays the only supported way to run FG-Magic until the project owner decides.

## Context

FG-Magic makes [CLI-only capabilities](../vision.md) clickable. The bookmarklet needs no installation, but it has a 65,536 character limit in Firefox, no automatic updates, and shares the page's script environment. An [experiment](../research/extension.md) ran the same script as an extension with two permissions and no source changes.

## Proposal

Keep one core and build two targets: the bookmarklet and an extension.

- The extension uses `activeTab` and `scripting`, runs in an isolated world and asks for no host permissions.
- All FortiGate logic stays in `src/`. Each target adds only a thin entry point.
- Both targets come from one version and pass the same scenarios.
- The first release would be unlisted.

## Consequences

| Gain | Cost |
| --- | --- |
| Room for more parsers and guided tools | A publisher account that must be protected. A stolen one could update every user |
| Signed packages and automatic updates | Store review, policies and a second release path |
| Requests hidden from page hooks | Every release must be tested on two targets |
| Central deployment by browser policy | A choice to keep or retire the bookmarklet later |

## Alternatives

- **Bookmarklet only.** Lowest effort. The size limit eventually forces tools out.
- **Extension only.** Simpler to maintain than two targets. Excludes users who cannot install extensions.
- **Companion application.** Needs its own credentials or a proxy in front of the FortiGate. Rejected on security grounds.

## Before approval

1. Run the experiment on a real FortiGate with 7.4 or 7.6 and record launch, reads and console access.
2. Decide who owns the publisher account and how it is protected.
3. Confirm that at least one real user needs the bookmarklet where extensions are blocked.

**If the decision waits:** nothing breaks. The bookmark has room for roughly fifty more simple tools, and the catalog can be packed further. Guided live debugging would need this decision first.
