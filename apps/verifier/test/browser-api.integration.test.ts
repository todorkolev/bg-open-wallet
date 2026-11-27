import { test } from "node:test";
import { runBrowserCase } from "../../../integration/accessibility/run-browser-case.mjs";

test("Verifier renders the real Kotlin signed handoff, retry, cancel, typed results and expiry in BG and EN",
  async ({ signal }) => runBrowserCase("web-verifier-handoff", signal));
