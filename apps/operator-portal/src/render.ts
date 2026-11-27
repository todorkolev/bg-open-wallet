import { ACTIONS, AUDIT_EVENTS, AUDIT_OUTCOMES, PROVIDER_CATEGORIES, PURPOSES, type Filter, type Receipt, type Table } from "./backend.ts";
import copy from "./copy.ts";
import type { Locale, ModuleConfig, Role } from "./profile.ts";

export type ViewState = "signed-out" | "empty" | "populated" | "error" | "expired" | "refused";

type Page = {
  config: ModuleConfig;
  locale: Locale;
  state: ViewState;
  tables?: readonly Table[];
  filter?: Filter;
  code?: string;
  session?: { csrf: string; roles: readonly Role[]; remaining: number };
  receipt?: Receipt;
};

export function text(locale: Locale, key: string): string {
  return Object.hasOwn(copy, key) ? copy[key as keyof typeof copy][locale === "bg" ? 0 : 1] : key;
}

function escape(value: unknown): string {
  return String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

export function renderPage(page: Page): string {
  const { config, locale, state, session, tables, filter, receipt, code } = page;
  const t = (key: string) => escape(text(locale, key));
  const path = config.path;
  const localized = `${path}?lang=${locale}`;
  const csrf = session ? `<input type="hidden" name="csrf" value="${escape(session.csrf)}">` : "";
  const select = (id: string, name: string, values: readonly string[], chosen?: string, any = false) =>
    `<label for="${id}">${t(name)}</label><select id="${id}" name="${name}">${any ? `<option value="">${t("all")}</option>` : ""}${
      values.map(value => `<option value="${value}"${value === chosen ? " selected" : ""}>${t(value)}</option>`).join("")
    }</select>`;
  const field = (group: string, name: string, label = name, attributes = "") =>
    `<label for="${group}-${name}">${t(label)}</label><input id="${group}-${name}" name="${name}" required ${attributes}>`;
  const filterBar = config.id === "audit" && session
    ? `<form class="filters" method="get" action="${path}" aria-label="${t("filters")}">
      <input type="hidden" name="lang" value="${locale}">
      <div>${select("filter-event", "event", AUDIT_EVENTS, filter?.event, true)}</div>
      <div>${select("filter-outcome", "outcome", AUDIT_OUTCOMES, filter?.outcome, true)}</div>
      <button type="submit">${t("apply")}</button></form>` : "";

  const phase = (value: string) => ["PENDING", "FAILED", "COMMITTED"].includes(value)
    ? `<span class="state ${value.toLowerCase()}">${t(value)}</span>` : t(value);
  const renderRows = (table: Table) => table.rows.map(row =>
    `<tr>${table.fields.map((key, index) => {
      const tag = index === 0 ? "th" : "td";
      return `<${tag}${index === 0 ? ' scope="row"' : ""}>${phase(String(row[key]))}</${tag}>`;
    }).join("")}</tr>`).join("");
  const sections = tables?.map(table => `<section>
    <h2 id="section-${table.kind}">${t(table.kind)}</h2>${table.rows.length ? `
    <p class="count" role="status" aria-live="polite">${t("records")} <strong>${table.rows.length}</strong></p>
    <div class="table-wrap" role="region" aria-labelledby="section-${table.kind}" tabindex="0"><table aria-labelledby="section-${table.kind}">
    <thead><tr>${table.fields.map(key => `<th scope="col">${t(key === "approval" ? "approvalStatus" : key)}</th>`).join("")}</tr></thead>
    <tbody>${renderRows(table)}</tbody></table></div>` : `<p class="empty" role="status" aria-live="polite">${t("empty")}</p>`}</section>`).join("") ?? "";

  const commands = ACTIONS[config.id].filter(action => session?.roles.includes(action === "APPROVE_CHANGE" ? "CHECKER" : "MAKER"));
  const forms = commands.length && (state === "empty" || state === "populated" || receipt !== undefined)
    ? `<section aria-labelledby="action-title"><h2 id="action-title">${t("command")}</h2><p>${t("commandHelp")}</p>
    <div class="commands">${commands.map(action => `<details><summary>${t(action)}</summary>
    <form method="post" action="${path}/actions?lang=${locale}" aria-label="${t(action)}" autocomplete="off">
    ${csrf}<input type="hidden" name="action" value="${action}">
    ${field(action, "reference", "reference", 'maxlength="96"')}
    ${field(action, "version", "version", 'type="number" min="0" step="1"')}
    ${action === "REGISTER_PROVIDER" ? select(`${action}-category`, "category", PROVIDER_CATEGORIES) : ""}
    ${(config.id === "approval" && action !== "APPROVE_CHANGE") || action === "PUBLISH_SNAPSHOT"
      ? field(action, "digest", "changeDigest", 'minlength="64" maxlength="64"') +
        select(`${action}-purpose`, "purpose", PURPOSES) + field(action, "expiresAt", "expiryExample", 'maxlength="24"') : ""}
    ${field(action, "approval", "approvalSignature", 'maxlength="8192" spellcheck="false"')}
    <button type="submit">${t(`submit.${action}`)}</button></form></details>`).join("")}</div></section>` : "";

  const reason = receipt?.reason;
  const receiptReason = reason ? t(Object.hasOwn(copy, reason) ? reason : "receiptReasonUnknown") : "";
  const notice = receipt ? `<section class="notice" aria-labelledby="receipt-title" role="status" aria-live="polite">
    <h2 id="receipt-title">${t("receipt")}</h2><p>${phase(receipt.state)} ${receiptReason}</p>
    ${receipt.reference ? `<p>${t("reference")} <code>${escape(receipt.reference)}</code></p>` : ""}
    ${receipt.auditReference ? `<p>${t("auditReference")} <code>${escape(receipt.auditReference)}</code></p>` : ""}
    <a href="${localized}">${t(config.id)}</a></section>`
    : code ? `<div class="notice" data-reason="${escape(code)}" role="${state === "signed-out" ? "status" : "alert"}" aria-live="${state === "signed-out" ? "polite" : "assertive"}">
      <p>${t(state === "expired" ? "expired" : code === "INVALID_INPUT" ? "invalid" : state === "error" ? "error" :
        state === "signed-out" ? "signedOut" : "denied")}</p></div>` : "";
  return `<!doctype html>
<html lang="${locale}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${t(config.id)} | ${t("portal")}</title><link rel="stylesheet" href="${path}/style.css">${session ?
  `<script src="${path}/session.js" defer></script>` : ""}</head>
<body${session ? ` data-expiry="${session.remaining}"` : ""}>
<a class="skip" href="#main">${t("skip")}</a>
<header><div class="utility"><span>${t("brand")} / ${t("portal")}</span>
<nav aria-label="${t("language")}"><a href="${path}?lang=bg" lang="bg" hreflang="bg"${locale === "bg" ? ' aria-current="true"' : ""}>Български</a>
<a href="${path}?lang=en" lang="en" hreflang="en"${locale === "en" ? ' aria-current="true"' : ""}>English</a></nav></div></header>
<main id="main" tabindex="-1">
<div class="title"><div><h1>${t(config.id)}</h1><p>${t(`${config.id}.help`)}</p></div>
${session ? `<form method="post" action="${path}/logout?lang=${locale}">${csrf}<button class="secondary" type="submit">${t("logout")}</button></form>` : ""}</div>
${notice}
${session ? `${filterBar}${sections}${forms}` : `<section class="signin"><p>${t("signIn")}</p>
<a class="button" href="${path}/login?lang=${locale}">${t("login")}</a></section>`}
</main></body></html>`;
}
