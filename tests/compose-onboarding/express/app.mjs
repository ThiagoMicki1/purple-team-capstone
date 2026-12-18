import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";

const app = express();
app.disable("x-powered-by");
app.get("/", (_request, response) => response.json({ ready: true }));
app.get("/health", (_request, response) => response.json({ ready: true }));

function fixturePrincipal(request) {
  const [principal, supplied] = (request.get("authorization") ?? "").replace(/^Bearer /, "").split(".");
  const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
  if (!secret || !["alice", "bob"].includes(principal) || !supplied) return null;
  const expected = crypto.createHmac("sha256", secret).update(principal).digest("hex");
  const left = Buffer.from(supplied);
  const right = Buffer.from(expected);
  return left.length === right.length && crypto.timingSafeEqual(left, right) ? principal : null;
}

async function sendOwnershipDenial() {
  const secret = process.env.PURPLE_TEAM_EVENT_SECRET;
  const sourceRevision = process.env.PURPLE_TEAM_SOURCE_REVISION;
  if (!secret || !sourceRevision) return 0;
  const event = {
    app_id: process.env.PURPLE_TEAM_APP_ID,
    environment: process.env.PURPLE_TEAM_ENVIRONMENT,
    category: "broken_access_control",
    route: "/rest/basket/:id",
    operation: "basket.read",
    finding_id: "PT-BAC-001",
    source_revision: sourceRevision,
    decision: "deny",
    rule_version: "juice-shop-policy-v1",
    timestamp: new Date().toISOString(),
  };
  const body = Buffer.from(JSON.stringify(event));
  const signature = crypto.createHmac("sha256", secret).update(body).digest("hex");
  try {
    const result = await fetch("http://detector:9000/app-event", {
      method: "POST",
      headers: { "content-type": "application/json", "x-purple-signature": signature },
      body,
      signal: AbortSignal.timeout(1500),
    });
    return result.status;
  } catch {
    return 0;
  }
}

app.get("/rest/basket/:id", async (request, response) => {
  const principal = fixturePrincipal(request);
  if (!principal) return response.status(401).json({ error: "unauthorized" });
  const owner = { own: "alice", other: "bob" }[request.params.id];
  if (!owner) return response.status(404).json({ error: "not found" });
  if (principal !== owner) {
    const eventStatus = await sendOwnershipDenial();
    response.set("X-Purple-IDS-Status", String(eventStatus));
    return response.status(403).json({ error: "forbidden" });
  }
  return response.json({ access: true });
});

const config = process.env.PURPLE_TEAM_INPUT_PROFILES
  ? JSON.parse(fs.readFileSync(process.env.PURPLE_TEAM_INPUT_PROFILES, "utf8"))
  : { profiles: [] };
const formProfile = config.profiles.find(profile => profile.input_type === "form");
if (formProfile) {
  app.post(formProfile.route, express.raw({ type: () => true, limit: "8192b" }), async (request, response) => {
    const correlationId = crypto.randomUUID().replaceAll("-", "");
    const event = {
      app_id: process.env.PURPLE_TEAM_APP_ID,
      environment: process.env.PURPLE_TEAM_ENVIRONMENT,
      input_profile: formProfile.id,
      correlation_id: correlationId,
      method: request.method,
      target: request.originalUrl,
      content_type: request.get("content-type") ?? "",
      body: Buffer.isBuffer(request.body) ? request.body.toString("utf8") : "",
      source_revision: process.env.PURPLE_TEAM_SOURCE_REVISION,
      timestamp: new Date().toISOString(),
    };
    const body = Buffer.from(JSON.stringify(event));
    const signature = crypto.createHmac("sha256", process.env.PURPLE_TEAM_EVENT_SECRET)
      .update(body).digest("hex");
    let scorerStatus = 0;
    try {
      const scorerResponse = await fetch("http://detector:9000/score-profile", {
        method: "POST", headers: { "content-type": "application/json", "x-purple-signature": signature },
        body, signal: AbortSignal.timeout(1500),
      });
      scorerStatus = scorerResponse.status;
    } catch { /* Monitor-only delivery must not change the app response. */ }
    response.set("X-Purple-Correlation-ID", correlationId);
    response.set("X-Purple-IDS-Status", String(scorerStatus));
    response.json({ accepted: true });
  });
}

export { app };
if (process.argv[1] === "/app/app.mjs") app.listen(3000, "0.0.0.0");
