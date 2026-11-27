// Discard rendered data before history navigation or expiry can reveal a stale view.
const body = document.body;
const expiry = performance.now() + Number(body.dataset.expiry) * 1000;
const modulePath = document.querySelector('link[rel="stylesheet"]').getAttribute("href").replace(/\/style\.css$/, "");
const page = `${modulePath}?lang=${document.documentElement.lang}`;

addEventListener("pagehide", () => body.replaceChildren());
addEventListener("pageshow", event => { if (event.persisted) location.replace(page); });
function checkExpiry() {
  if (performance.now() < expiry) return;
  body.replaceChildren();
  location.replace(page);
}
addEventListener("visibilitychange", checkExpiry);
setTimeout(checkExpiry, Math.max(0, expiry - performance.now()));
