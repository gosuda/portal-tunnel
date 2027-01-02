// Non-blocking Window bootstrap for Portal Browser Download Upgrade.
// Runs only after initial document load so the first page renders over ordinary
// HTTPS without loading or waiting for a transport provider.

const DISABLE_QUERY_PARAM = "portal_upgrade";
const DISABLE_STORAGE_KEY = "__portal_webupgrade_disabled";

function isDisabledByVisitor() {
  try {
    const param = new URLSearchParams(window.location.search).get(DISABLE_QUERY_PARAM);
    if (param === "off" || param === "0" || param === "false") {
      sessionStorage.setItem(DISABLE_STORAGE_KEY, "1");
      return true;
    }
    if (param === "on" || param === "1" || param === "true") {
      sessionStorage.removeItem(DISABLE_STORAGE_KEY);
      return false;
    }
    return sessionStorage.getItem(DISABLE_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

function scheduleAfterPageLoad(fn) {
  const runIdle = () => {
    if (typeof window.requestIdleCallback === "function") {
      window.requestIdleCallback(() => void fn(), { timeout: 1000 });
    } else {
      setTimeout(() => void fn(), 0);
    }
  };
  if (document.readyState === "complete") {
    runIdle();
  } else {
    window.addEventListener("load", runIdle, { once: true });
  }
}

if (typeof window !== "undefined" && !window.__PORTAL_WEBUPGRADE_MANUAL__) {
  scheduleAfterPageLoad(async () => {
    const { disableWebUpgrade, startWebUpgrade } = await import("./runtime.js");
    if (isDisabledByVisitor()) {
      await disableWebUpgrade();
      return;
    }
    await startWebUpgrade();
  });
}
