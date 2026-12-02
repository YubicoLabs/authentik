// Integration regression: synthetic key only, real configured authentik server.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
const run = (args, expected = 0) => {
    const result = spawnSync(process.execPath, args, {
        cwd: new URL(".", import.meta.url), encoding: "utf8", timeout: 360000,
    });
    assert.equal(result.status, expected, `${args.join(" ")}: ${result.stderr}`);
    return result;
};
const journal = new URL(".state/physical-runner-smoke-journal.json", import.meta.url);
const resultPath = (name) => new URL(`.state/${name}.json`, import.meta.url);
run(["physical.mjs", "prepare", "--virtual"]);
const results = [];
try {
    const prepared = await readFile(journal, "utf8");
    const repeated = run(["physical.mjs", "prepare", "--virtual"], 1);
    assert.match(repeated.stderr, /EEXIST/);
    assert.equal(await readFile(journal, "utf8"), prepared);
    const enroll = () => new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["physical.mjs", "enroll", "--virtual"], {
            cwd: new URL(".", import.meta.url), timeout: 360000,
        });
        let stderr = "";
        child.stdout.resume();
        child.stderr.on("data", (data) => { stderr += data; });
        child.on("error", reject);
        child.on("close", (status) => resolve({ status, stderr }));
    });
    const competing = await Promise.all([enroll(), enroll()]);
    assert.deepEqual(competing.map((result) => result.status).sort(), [0, 1]);
    assert.match(competing.find((result) => result.status === 1).stderr,
        /EEXIST|Enrollment already started/);
    results.push(JSON.parse(await readFile(resultPath("physical-runner-smoke-result"), "utf8")));
    const completed = await readFile(journal, "utf8");
    const reenroll = run(["physical.mjs", "enroll", "--virtual"], 1);
    assert.match(reenroll.stderr, /Enrollment already started/);
    assert.equal(await readFile(journal, "utf8"), completed);
    // Separate processes must restore the latest counter, not the creation-time counter.
    for (let n = 0; n < 2; n++) {
        run(["physical.mjs", "login", "--virtual"]);
        results.push(JSON.parse(await readFile(resultPath("physical-runner-smoke-login-result"), "utf8")));
    }
    for (const result of results) {
        assert.equal(result.virtual, true);
        assert.equal(result.passed, true);
        assert.equal(result.signedSubmissions, 1);
    }
    await writeFile(resultPath("physical-runner-regression-result"),
        JSON.stringify({ passed: true, duplicatePreparationDenied: true,
            duplicateEnrollmentDenied: true, concurrentEnrollmentDenied: true, journeys: results }, null, 2) + "\n",
        { mode: 0o600 });
    console.log("PASS: enrollment and two login-only processes each submitted one signed response; repeat guards held.");
} finally {
    run(["fixtures.mjs", "cleanup", "--physical-smoke"]);
}
