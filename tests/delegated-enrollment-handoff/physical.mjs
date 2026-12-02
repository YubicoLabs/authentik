// Real-browser enrollment; virtual mode is an explicit test of this runner only.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { chromium } from "playwright";
import { authenticator } from "./webauthn.mjs";
import { Configuration, AuthenticatorsApi } from "./client.mjs";

const mode = process.argv[2];
const flags = process.argv.slice(3);
assert.ok(flags.every((flag) => ["--virtual", "--test-key-only"].includes(flag)), "Unknown physical UAT option");
const virtual = flags.includes("--virtual");
assert.ok(!(virtual && flags.includes("--test-key-only")), "Choose virtual smoke or physical hardware, not both");
assert.ok(["prepare", "enroll", "login"].includes(mode), "Use prepare, enroll or login");
if (mode !== "prepare" && !virtual)
    assert.ok(
        process.argv.includes("--test-key-only"),
        "Confirm only your designated test key is connected; pass --test-key-only",
    );
const { base, server, state, fixtureRoot, docker, verifyRuntime, ready } =
    await import("./runtime.mjs");
const runtime = await verifyRuntime();
await ready();
const kind = virtual ? "physical-runner-smoke" : "physical";
const physicalRoot = `${fixtureRoot}-${kind}`;
const fixturePath = `${physicalRoot}/fixture.json`;
const journalPath = new URL(`${kind}-journal.json`, state);
const reportPath = new URL(`${kind}${mode === "login" ? "-login" : ""}-result.json`, state);
const save = (value) =>
    writeFile(journalPath, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
if (mode === "prepare") {
    // Reserve the journal before creating server state; a repeated prepare must not mutate it.
    await writeFile(journalPath, JSON.stringify({ runtime, base, virtual, phase: "preparing" }) + "\n",
        { mode: 0o600, flag: "wx" });
    const source = (await readFile(new URL("./fixture.py", import.meta.url), "utf8"))
        .replace("('identifier-first', 'second-factor', 'discoverable')", "('discoverable',)");
    docker(["exec", "-i", server, "/ak-root/.venv/bin/python", "/manage.py", "shell"],
        `FIXTURE_ROOT=${JSON.stringify(physicalRoot)}\n` + source);
    const fixture = JSON.parse(docker(["exec", server, "cat", fixturePath]));
    const user = fixture.scenarios[0];
    await save({ runtime, base, virtual, username: user.username, user: user.user,
        phase: "prepared", idempotencyKey: crypto.randomUUID() });
    console.log(
        `Prepared ${virtual ? "VIRTUAL SMOKE" : "PHYSICAL"} account: ${user.username}. No credential created.`,
    );
} else {
    const fixture = JSON.parse(docker(["exec", server, "cat", fixturePath]));
    const user = fixture.scenarios[0];
    const journal = JSON.parse(await readFile(journalPath, "utf8"));
    assert.equal(journal.user, user.user);
    assert.deepEqual(journal.runtime, runtime, "Prepared server changed");
    assert.equal(journal.base, base, "Prepared origin changed");
    assert.equal(journal.virtual, virtual, "Prepared authenticator mode changed");
    if (mode === "enroll") assert.equal(journal.phase, "prepared",
        "Enrollment already started; inspect journal. Use login after completion.");
    if (mode === "login") assert.equal(journal.phase, "completed", "Finish enrollment before login");
    const api = new AuthenticatorsApi(
        new Configuration({ basePath: base + "/api/v3", accessToken: fixture.token }),
    );
    if (mode === "enroll") {
        // Exclusive creation prevents two processes from opening credential-creation windows.
        // Retain the claim after interruption; an operator must inspect the attempt first.
        await writeFile(new URL(`${kind}-enrollment-started.json`, state),
            JSON.stringify({ runtime, user: user.user, started: new Date().toISOString() }) + "\n",
            { mode: 0o600, flag: "wx" });
    }
    const browser = await chromium.launch(
        virtual
            ? { headless: true }
            : { headless: false, channel: process.platform === "win32" ? "msedge" : "chrome" },
    );
    const report = {
        runtime,
        virtual,
        operation: mode,
        username: user.username,
        browser: browser.version(),
        started: new Date().toISOString(),
        passed: false,
    };
    try {
        if (mode === "enroll") {
            assert.equal(
                journal.phase,
                "prepared",
                "Enrollment already started; inspect journal. Use login after completion, never create another credential blindly.",
            );
            const factory = virtual
                ? await authenticator(browser)
                : { context: await browser.newContext() };
            const page = factory.page ?? (await factory.context.newPage());
            let started = false;
            await page.exposeBinding("beginEnrollment", async () => {
                assert.equal(started, false, "Creation already requested");
                started = true;
                journal.phase = "begin_requested";
                await save(journal);
                const attempt = await api.authenticatorsAdminWebauthnEnrollmentsBeginCreate({
                    webAuthnEnrollmentBeginRequest: {
                        user: user.user,
                        stage: user.stage,
                        idempotencyKey: journal.idempotencyKey,
                    },
                });
                journal.attempt = attempt.pk;
                journal.phase = "options_issued";
                await save(journal);
                return attempt.registration;
            });
            await page.goto(base + "/-/health/live/");
            await page.evaluate((username) => {
                document.body.replaceChildren();
                const title = document.createElement("h1");
                title.textContent = "Enroll a test security key";
                const instructions = document.createElement("p");
                instructions.textContent = `Account: ${username}. Use only your designated test key. Choose Security key, enter its existing PIN in the native dialog and touch the key. Cancel if asked to set a PIN. No reset or PIN change is part of this test.`;
                const button = document.createElement("button");
                button.textContent = "Create credential on test key";
                const status = document.createElement("p");
                window.enrollmentResult = null;
                button.onclick = async () => {
                    button.disabled = true;
                    status.textContent = "Follow the browser security-key prompts.";
                    try {
                        const options = await window.beginEnrollment();
                        const credential = await navigator.credentials.create({
                            publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options),
                        });
                        window.enrollmentResult = { response: credential.toJSON() };
                        status.textContent = "Credential created; registering with authentik…";
                    } catch (error) {
                        window.enrollmentResult = { error: error.name };
                        status.textContent = `Stopped: ${error.name}. Do not reset the key.`;
                    }
                };
                document.body.append(title, instructions, button, status);
            }, user.username);
            console.log(
                `Create ONE credential for ${user.username}; native PIN/touch prompts only.`,
            );
            await page.bringToFront();
            if (virtual)
                await page.getByRole("button", { name: "Create credential on test key" }).click();
            await page.waitForFunction(
                () => window.enrollmentResult !== null,
                {},
                { timeout: 240000 },
            );
            const result = await page.evaluate(() => window.enrollmentResult);
            assert.ok(result.response, `Credential creation stopped: ${result.error}`);
            journal.response = result.response;
            journal.phase = "credential_created";
            await save(journal);
            if (virtual) {
                const exported = await factory.cdp.send("WebAuthn.getCredentials", {
                    authenticatorId: factory.authenticatorId,
                });
                journal.virtualCredential = exported.credentials[0];
                await save(journal);
            }
            const completed = await api.authenticatorsAdminWebauthnEnrollmentsCompleteCreate({
                id: journal.attempt,
                webAuthnEnrollmentCompleteRequest: { response: journal.response },
            });
            assert.equal(completed.status, "completed");
            assert.ok(completed.device);
            journal.phase = "completed";
            journal.device = completed.device;
            await save(journal);
            report.enrollment = true;
            await factory.context.close();
        }
        assert.equal(journal.phase, "completed", "Finish enrollment before login");
        const employee = virtual
            ? await authenticator(browser, "internal")
            : { context: await browser.newContext() };
        const page = employee.page ?? (await employee.context.newPage());
        if (virtual)
            await employee.cdp.send("WebAuthn.addCredential", {
                authenticatorId: employee.authenticatorId,
                credential: journal.virtualCredential,
            });
        const before = await employee.context.request.get(base + "/api/v3/core/users/me/");
        assert.equal(before.status(), 403);
        let submissions = 0;
        page.on("request", (request) => {
            if (request.method() === "POST" && request.url().includes("/flows/executor/")) {
                const body = request.postDataJSON();
                const proof = body?.passkey ?? body?.webauthn;
                if (proof?.response?.signature) submissions++;
            }
        });
        console.log(
            `SIGN IN: click Username, choose Passkey on another device / Security key; select ${user.username}, enter existing PIN and touch. The enrollment window closes and a fresh login window opens.`,
        );
        await page.goto(base + "/if/flow/" + user.flow + "/");
        await page.bringToFront();
        await page.waitForURL("**/if/user/**", { timeout: 240000 });
        const me = await employee.context.request.get(base + "/api/v3/core/users/me/");
        assert.equal(me.status(), 200);
        assert.equal((await me.json()).user.pk, user.user);
        report.signedSubmissions = submissions;
        if (virtual) {
            // Persist the authenticator's counter across separate smoke-test processes,
            // just as a physical key retains it between sign-ins.
            const { credentials } = await employee.cdp.send("WebAuthn.getCredentials", {
                authenticatorId: employee.authenticatorId,
            });
            assert.equal(credentials.length, 1);
            journal.virtualCredential = credentials[0];
            await save(journal);
        }
        assert.equal(
            submissions,
            1,
            "Expected exactly one signed response in the successful login",
        );
        report.login = true;
        report.signedSubmissions = submissions;
        report.passed = true;
        await employee.context.close();
        console.log(
            `PASS: ${virtual ? "VIRTUAL SMOKE" : "PHYSICAL KEY"} enrollment/login for ${user.username}.`,
        );
    } catch (error) {
        report.errorType = error.name;
        report.phase = journal.phase;
        throw error;
    } finally {
        report.finished = new Date().toISOString();
        await writeFile(reportPath, JSON.stringify(report, null, 2) + "\n", { mode: 0o600 });
        await browser.close();
    }
}
