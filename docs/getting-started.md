# Install FG-Magic

[FG-Magic](../README.md) runs as a bookmarklet, a bookmark that executes JavaScript on the current page. Use an authorized HTTPS session on a lab FortiGate with permission to read system status.

## Save the bookmark

1. Open [FG-Magic-0.4.0.txt](../dist/FG-Magic-0.4.0.txt). Choose **Raw** or **Download raw file** in GitHub. You can review the [readable JavaScript](../dist/FG-Magic-0.4.0.js) and [checksums](../SHA256SUMS) first.
2. Copy the entire single line, including `javascript:` at the start. Keep the percent escapes intact.
3. Create a bookmark named **FG-Magic**. Paste the line into its URL field and save. Reopen the editor to verify the prefix is still there.

| Browser | Where to edit the bookmark |
| --- | --- |
| Chrome, Brave, Opera and other Chromium browsers | Open the bookmark manager, add or edit a bookmark and set **URL**. |
| Firefox | Open **Bookmarks → Manage Bookmarks**, select a bookmark and edit its URL. |
| Edge | Open **Favorites**, choose **Edit** on a favorite and set **URL**. |
| Safari on macOS | Save a bookmark, open **Edit Bookmarks** and edit its address. |
| Other browsers | Use the bookmark editor if it accepts a full `javascript:` URL. |

These are setup instructions. Use Chrome 100, Firefox 113 or newer. Browser policies, URL length limits, mobile bookmark handling and FortiOS security settings can affect launch. Check [test coverage](verification.md) before relying on a particular combination.

## First run

Sign in, wait for the management page to finish loading and select **FG-Magic**. The **Tools** panel opens on **System info**. Check the device, FortiOS build and VDOM, then compare the read-only results with the built-in GUI. A limited role may see partial results.

![System info with the device, firmware, VDOM and three completed diagnostic reads on a simulated device](images/fg-magic.png)

Open [CLI tools](cli-tools.md) for commands the GUI does not offer, or try [the diagnostic views](diagnostics.md). If the panel stays closed, follow [launch troubleshooting](troubleshooting.md#the-panel-stays-closed). Opening a diagnostic view starts reads. CLI tools wait until you select **Run**. [IPsec operations](ipsec.md) require separate confirmation.

## Update or remove

Keep the previous bookmark if you need to roll back. Replace the full URL, reload the WebUI and reopen FG-Magic. Check **FG-Magic / 0.4.0** at the bottom of the sidebar. Bookmarks do not update automatically.

To roll back, restore the saved URL and reload. To remove the tool, close the panel, delete the bookmark and reload. Removing a bookmark cannot undo an operation the FortiGate already accepted.
