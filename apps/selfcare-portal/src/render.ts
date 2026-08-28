import { LABELS, SCREEN_PATHS, type Locale } from "./profile.ts";

const style = `
:root{color-scheme:light;font-family:system-ui,sans-serif;background:#f5f7fa;color:#17202a}
*{box-sizing:border-box}body{margin:0;font-size:1rem;line-height:1.55}header,main,footer{max-width:60rem;margin:auto;padding:1rem}
header{background:#17324d;color:#fff;max-width:none}header>div{max-width:58rem;margin:auto}h1,h2{line-height:1.2}
.notice{border:.2rem solid #865600;background:#fff4cf;color:#3b2700;padding:1rem;font-weight:700}
.card{background:#fff;border:.125rem solid #52616b;border-radius:.5rem;padding:1rem;margin:1rem 0;overflow-wrap:anywhere}
nav ul{display:flex;flex-wrap:wrap;gap:.6rem;list-style:none;padding:0}a{color:#064f83;font-weight:700}header a{color:#fff}
a:focus-visible{outline:.25rem solid #ffbf00;outline-offset:.2rem}
@media(max-width:320px){header,main,footer{padding:.75rem}nav li{width:100%}}
`;

const screenCopy = Object.freeze({
  "/": ["homeHeading", "homeBody"],
  "/status": ["statusHeading", "statusBody"],
  "/recovery": ["recoveryHeading", "recoveryBody"],
  "/notices": ["noticesHeading", "noticesBody"],
  "/support": ["supportHeading", "supportBody"],
  "/rights": ["rightsHeading", "rightsBody"],
} as const);

const pathLabels = Object.freeze({
  bg: Object.freeze(["Начало", "Устройство", "Възстановяване", "Известия", "Помощ", "Права"]),
  en: Object.freeze(["Home", "Device", "Recovery", "Notices", "Support", "Rights"]),
});

function escape(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

export function renderScreen(path: (typeof SCREEN_PATHS)[number], locale: Locale): string {
  const copy = LABELS[locale];
  const [headingKey, bodyKey] = screenCopy[path];
  const heading = copy[headingKey];
  const body = copy[bodyKey];
  const other: Locale = locale === "bg" ? "en" : "bg";
  const navigation = SCREEN_PATHS.map((item, index) =>
    `<li><a${item === path ? ' aria-current="page"' : ""} href="${item}?lang=${locale}">${pathLabels[locale][index]}</a></li>`).join("");
  return `<!doctype html><html lang="${locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${escape(heading)} — ${copy.title}</title><style>${style}</style></head>
  <body><header><div><h1>${copy.title}</h1><a hreflang="${other}" href="${path}?lang=${other}">${copy.language}</a></div></header>
  <main id="main"><nav aria-label="${copy.navigation}"><ul>${navigation}</ul></nav><p class="notice" role="note">${copy.synthetic}</p>
  <section class="card" aria-labelledby="screen-heading"><h2 id="screen-heading">${escape(heading)}</h2><p>${escape(body)}</p></section>
  <p role="status" aria-live="polite">${locale === "bg" ? "Готово за защитено действие" : "Ready for a protected action"}</p></main>
  <footer><p>${copy.synthetic}</p></footer></body></html>`;
}
