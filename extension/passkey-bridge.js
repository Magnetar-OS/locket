// Carries passkey requests from passkey-page.js, in the page's world, to the
// background script. In this world the page cannot reach the code, so the
// check on a person having just clicked or typed is made here.

window.addEventListener("message", async (event) => {
  if (event.source !== window || event.data?.locketPasskey !== "ask") return;
  const { id, kind, request } = event.data;
  let result = null;
  // Without this any page could put locket's dialog up as it loads, or over
  // and over. A request that arrives without a click goes to the browser.
  if (kind === "available" || navigator.userActivation.isActive) {
    try {
      result = await chrome.runtime.sendMessage({ type: "passkey", kind, request });
    } catch {
      // The extension was reloaded or removed under this page.
    }
  }
  window.postMessage({ locketPasskey: "answer", id, result }, location.origin);
});
