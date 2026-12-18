import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { app } from "./app.mjs";

test("health response omits the framework identification header", async (context) => {
  const server = app.listen(0, "127.0.0.1");
  context.after(() => server.close());
  await once(server, "listening");
  const result = await fetch(`http://127.0.0.1:${server.address().port}/health`);
  assert.equal(result.status, 200);
  assert.equal(result.headers.get("x-powered-by"), null);
  assert.deepEqual(await result.json(), { ready: true });
});
