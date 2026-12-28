/**
 * Upstream applications for the acceptance tests.
 *
 * Every app answers any request with a small description of what it received,
 * so a test can tell which app answered and what Pomerium forwarded. Requests
 * are also kept in a journal (GET /_requests?id=...) so a test can show that a
 * denied request never arrived. PUT /_outage and DELETE /_outage stop and start
 * the outage app, so a test can watch an application fail and return.
 *
 * Cookie values, tokens, and assertions are never echoed, journaled, or logged.
 * Apps with an audience verify the Pomerium assertion and report only its claims.
 */

const http = require("http");
const { createRemoteJWKSet, jwtVerify } = require("jose");
const { WebSocketServer } = require("ws");

const allowedCorsOrigins = [
  "https://dashboard.localhost.pomerium.io:8443",
  "https://routes.localhost.pomerium.io:8443",
];

const apps = [
  { name: "echo", port: 8080, audience: "app.localhost.pomerium.io" },
  { name: "reports", port: 9001, audience: "reports.localhost.pomerium.io" },
  { name: "finance", port: 9002, audience: "finance.localhost.pomerium.io" },
  { name: "outage", port: 9003 },
];

const jwks = createRemoteJWKSet(new URL(process.env.JWKS_URL));
const journal = [];

function record(app, req) {
  journal.push(`${req.method} ${app.name}${req.url}`);
}

async function verifyIdentity(app, req) {
  const assertion = req.headers["x-pomerium-jwt-assertion"];
  if (!assertion) return { verified: false, reason: "missing assertion" };
  try {
    const { payload } = await jwtVerify(assertion, jwks, {
      issuer: app.audience,
      audience: app.audience,
      requiredClaims: ["exp", "sub"],
    });
    const { iss, aud, sub, email, groups } = payload;
    return { verified: true, claims: { iss, aud, sub, email, groups } };
  } catch (err) {
    return { verified: false, reason: err.code ?? err.message };
  }
}

function sendJson(res, body) {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

async function handle(app, req, res) {
  const url = new URL(req.url, "http://upstream");
  if (url.pathname === "/health") return sendJson(res, { status: "ok" });
  if (url.pathname === "/_requests") {
    const id = url.searchParams.get("id");
    return sendJson(res, journal.filter((entry) => entry.includes(id)));
  }

  if (url.pathname === "/_outage") {
    const { server, port } = apps.find(({ name }) => name === "outage");
    if (req.method === "PUT") {
      server.close(() => sendJson(res, { listening: false }));
      return server.closeAllConnections();
    }
    if (server.listening) return sendJson(res, { listening: true });
    return server.listen(port, () => sendJson(res, { listening: true }));
  }

  record(app, req);
  res.setHeader("X-Test-Location", "http://internal.example/report");
  const corsOrigin = allowedCorsOrigins.find((origin) => origin === req.headers.origin);
  if (corsOrigin) {
    res.setHeader("Access-Control-Allow-Origin", corsOrigin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "X-Custom-Header");
  }
  if (req.method === "OPTIONS") return res.writeHead(204).end();

  const received = {
    app: app.name,
    path: req.url,
    host: req.headers.host,
    headers: Object.fromEntries(
      Object.entries(req.headers).filter(
        ([name]) =>
          name === "x-forwarded-host" || name.startsWith("x-pomerium-claim-") || name.startsWith("x-test-")
      )
    ),
    cookies: (req.headers.cookie ?? "").split("; ").filter(Boolean).map((c) => c.split("=")[0]),
  };
  if (app.audience) received.identity = await verifyIdentity(app, req);

  if (!req.headers.accept?.includes("text/html")) return sendJson(res, received);
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  const json = JSON.stringify(received, null, 2).replace(/&/g, "&amp;").replace(/</g, "&lt;");
  res.end(`<!doctype html><title>${app.name}</title><h1>${app.name}</h1><pre id="received">${json}</pre>`);
}

for (const app of apps) {
  app.server = http.createServer((req, res) => {
    handle(app, req, res).catch((err) => {
      console.error(`${app.name}: ${err.message}`);
      res.writeHead(500).end();
    });
  });

  new WebSocketServer({ server: app.server }).on("connection", (ws, req) => {
    record(app, req);
    ws.on("error", (err) => console.error(`${app.name}: ${err.message}`));
    ws.on("message", (data, isBinary) =>
      ws.send(isBinary ? data : `${req.headers.host} got ${data}`)
    );
  });

  app.server.listen(app.port, () => console.log(`${app.name} listening on ${app.port}`));
}
