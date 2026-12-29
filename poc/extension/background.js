// The whole adapter. The click grants activeTab for this tab only. There are no host permissions,
// messages, storage or network calls here. The core checks the page before it does anything.
chrome.action.onClicked.addListener(async (tab) => {
  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['core.js'],
      world: 'ISOLATED',
    });
  } catch (error) {
    // Browser pages, stores and policy-blocked hosts refuse injection. Nothing else to clean up.
    console.warn('FG-Magic could not run on this tab.', error.message);
  }
});
