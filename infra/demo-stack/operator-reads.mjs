import { createServer } from "node:http";

// Empty synthetic read models let the workforce portal render a signed-in session.
const projections = new Map([
  ["audit", { events: [] }],
  ["rp-registrar", { relyingParties: [], changes: [] }],
  ["provider-registrar", { providers: [], catalogue: [], changes: [] }],
  ["incident", { incidents: [], changes: [] }],
  ["approval", { changes: [] }],
]);

createServer((request, response) => {
  const path = new URL(request.url, "http://localhost").pathname;
  const module = /^\/v1\/operator\/([a-z-]+)$/.exec(path)?.[1];
  if (request.method !== "GET" || (path !== "/" && (!projections.has(module) || !request.headers.authorization))) {
    response.writeHead(403).end();
    return;
  }
  response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" })
    .end(JSON.stringify(path === "/" ? {} : projections.get(module)));
}).listen(8080, "0.0.0.0");
