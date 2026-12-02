import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
export const target = "f160496331400abac4ce0a4bec87669632dbac2f";
export const state = new URL("./.state/", import.meta.url);
const config = JSON.parse(await readFile(new URL("config.json", state), "utf8"));
export const { base, server, project, fixtureRoot } = config;
export const docker = (args, input) =>
    execFileSync("docker", args, {
        input,
        encoding: "utf8",
        timeout: 120000,
        maxBuffer: 8 * 1024 * 1024,
        stdio: ["pipe", "pipe", "pipe"],
    });
export async function verifyRuntime() {
    const info = JSON.parse(docker(["inspect", server]))[0];
    assert.equal(info.Image, config.imageId, "Running image changed");
    const image = JSON.parse(docker(["image", "inspect", info.Image]))[0];
    assert.equal(image.Config.Labels["org.opencontainers.image.revision"], target);
    assert.ok(
        !info.Mounts.some((m) => m.Type === "bind"),
        "Source replacement mounts are not supported",
    );
    assert.equal(info.Config.Labels["com.docker.compose.project"], project);
    const expected = new URL(base);
    assert.deepEqual(info.NetworkSettings.Ports["9000/tcp"], [
        { HostIp: "127.0.0.1", HostPort: expected.port },
    ]);
    return { revision: target, image: info.Image, project, mode: config.mode };
}
export async function ready() {
    for (let n = 0; n < 120; n++) {
        try {
            if ((await fetch(base + "/-/health/ready/", { signal: AbortSignal.timeout(2000) })).ok)
                return;
        } catch {}
        await new Promise((r) => setTimeout(r, 1000));
    }
    throw Error("Server readiness timed out");
}
