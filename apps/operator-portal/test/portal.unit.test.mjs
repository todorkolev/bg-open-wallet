import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("Operator portal enforces header focus contrast, WAI-ARIA 1.2 attributes and submit DOM-teardown guards", () => {
  const html = readFileSync(new URL("../static/index.html", import.meta.url), "utf8");
  const style = readFileSync(new URL("../static/style.css", import.meta.url), "utf8");
  const script = readFileSync(new URL("../static/app.js", import.meta.url), "utf8");

  // F-03: WCAG 2.2 AA contrast on header :focus-visible outline
  assert.match(style, /header\s+:focus-visible\s*\{[^}]*outline-color:\s*(#93c5fd|#ffffff|#fff)\b/i);

  // F-05: disable refresh/filter controls and guard handlers + loadView during submittingCommand
  assert.ok(script.includes("function setNavigationControlsDisabled(disabled)"));
  assert.ok(script.includes("setNavigationControlsDisabled(true);"));
  assert.ok(script.includes("setNavigationControlsDisabled(false);"));
  assert.ok(script.includes("async function loadView({ allowDuringSubmit = false } = {})"));
  assert.ok(script.includes("if (!active || (submittingCommand && !allowDuringSubmit)) return;"));
  assert.ok(script.includes("await loadView({ allowDuringSubmit: true });"));
  assert.ok(script.includes("refreshButton.disabled = submittingCommand;"));

  // F-08: role="group" on #role-badges and dynamic aria-label + status announcement in makeCopyButton()
  assert.match(html, /<div\s+id="role-badges"\s+class="role-badges"\s+role="group">/);
  assert.ok(script.includes('const copiedLabel = `${text("copied")}: ${fieldLabel}`;'));
  assert.ok(script.includes('button.setAttribute("aria-label", copiedLabel);'));
  assert.ok(script.includes('button.setAttribute("aria-label", defaultLabel);'));
  assert.ok(script.includes("status.textContent = copiedLabel;"));
});
