import { test } from "node:test";
import { runBrowserCase } from "../../../integration/accessibility/run-browser-case.mjs";

test("AC1 phishing and replay attacks reject at the Kotlin authority and bilingual passkey journeys use the same BFF",
  async ({ signal }) => runBrowserCase("web-dynamic-state-error-timeout-no-colour", signal));
