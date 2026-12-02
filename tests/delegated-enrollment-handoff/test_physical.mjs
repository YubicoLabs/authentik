import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

// These commands must fail before runtime configuration, Docker or a browser is accessed.
for (const mode of ["enroll", "login"]) {
    test(`${mode} requires explicit dedicated-key confirmation`, () => {
        const result = spawnSync(process.execPath, ["physical.mjs", mode], {
            cwd: new URL(".", import.meta.url), encoding: "utf8",
        });
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, /Confirm only your designated test key/);
    });
}
test("ambiguous physical and virtual modes fail closed", () => {
    const result = spawnSync(process.execPath,
        ["physical.mjs", "enroll", "--virtual", "--test-key-only"], {
            cwd: new URL(".", import.meta.url), encoding: "utf8",
        });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Choose virtual smoke or physical hardware/);
});
test("unknown options fail closed", () => {
    const result = spawnSync(process.execPath, ["physical.mjs", "enroll", "--virtua"], {
        cwd: new URL(".", import.meta.url), encoding: "utf8",
    });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Unknown physical UAT option/);
});
