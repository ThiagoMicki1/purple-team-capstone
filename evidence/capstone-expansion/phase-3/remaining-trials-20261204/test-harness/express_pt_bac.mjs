import crypto from "node:crypto";
import { once } from "node:events";
import { app } from "./app.mjs";
const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
const server = app.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const results = {};
  for (const [principal, own, other] of [["alice", "own", "other"], ["bob", "other", "own"]]) {
    const token = principal + "." + crypto.createHmac("sha256", secret).update(principal).digest("hex");
    for (const [kind, resource] of [["own", own], ["other", other]]) {
      const response = await fetch("http://127.0.0.1:" + server.address().port + "/rest/basket/" + resource, {
        headers: { authorization: "Bearer " + token }
      });
      results[principal + "_" + kind] = response.status;
    }
  }
  const passed = results.alice_own === 200 && results.alice_other === 403 &&
    results.bob_own === 200 && results.bob_other === 403;
  console.log(JSON.stringify({finding_id: "PT-BAC-001", route: "/rest/basket/:id",
    operation: "basket.read", test_identity: "synthetic principals Alice and Bob", results, passed}));
  process.exitCode = passed ? 0 : 1;
} finally {
  await new Promise(resolve => server.close(resolve));
}
