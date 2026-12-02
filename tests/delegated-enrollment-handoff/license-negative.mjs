// Tests the actual running license gate. No license fixture is installed.
import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { base, server, state, fixtureRoot, docker, verifyRuntime } from "./runtime.mjs";
const runtime = await verifyRuntime();
const fixture = JSON.parse(docker(["exec", server, "cat", fixtureRoot + "/fixture.json"]));
const scenario = fixture.scenarios[0];
const headers = { Authorization: `Bearer ${fixture.token}`, "Content-Type": "application/json" };
const url = base + "/api/v3/authenticators/admin/webauthn-enrollments/";
const before = await fetch(url, { headers });
assert.equal(before.status, 200, "License must not prevent authorized inspection");
const initial = await before.json();
assert.equal(initial.pagination.count, 0, "Use this check before licensed enrollment");
const response = await fetch(url + "begin/", {
    method: "POST",
    headers,
    body: JSON.stringify({
        user: scenario.user,
        stage: scenario.stage,
        idempotency_key: crypto.randomUUID(),
    }),
});
assert.equal(response.status, 400);
const body = await response.json();
assert.match(JSON.stringify(body), /Enterprise is required/);
const after = await fetch(url, { headers });
assert.equal(after.status, 200);
assert.equal(
    (await after.json()).pagination.count,
    0,
    "Rejected begin must not persist an attempt",
);
const report = {
    runtime,
    passed: true,
    inspectionAllowed: true,
    unlicensedBeginRejected: true,
    noAttemptCreated: true,
    completed: new Date().toISOString(),
};
await writeFile(
    new URL("license-negative-result.json", state),
    JSON.stringify(report, null, 2) + "\n",
    { mode: 0o600 },
);
console.log(JSON.stringify(report, null, 2));
