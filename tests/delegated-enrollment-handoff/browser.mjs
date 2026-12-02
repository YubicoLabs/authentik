// Real upstream API and Chrome virtual authenticators; no license bypass.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { chromium } from "playwright";
import { authenticator } from "./webauthn.mjs";
import { multipleEnrollments } from "./multiple-enrollments.mjs";
import {
    base,
    project,
    server,
    state,
    fixtureRoot,
    docker,
    verifyRuntime,
    ready,
} from "./runtime.mjs";
const { Configuration, AuthenticatorsApi } = await import("./client.mjs");
const mode = process.argv[2];
assert.ok(["onboard", "browser"].includes(mode), "Use onboard or browser");
const runtime = await verifyRuntime();
await ready();
const report = { runtime, base, started: new Date().toISOString(), journeys: [] };
const browser = await chromium.launch({ headless: true });
let onboardingPage;
try {
    if (mode === "onboard") {
        const config = JSON.parse(await readFile(new URL("config.json", state), "utf8"));
        assert.equal(config.mode, "fresh", "Onboarding is only for fresh mode");
        const onboarding = await browser.newContext();
        const page = await onboarding.newPage();
        onboardingPage = page;
        report.onboardingDiagnostic = { phase: "navigate", failedHttp: [] };
        const recordHttpFailure = (event, url, status) => {
            // Keep only paths and numeric statuses, never query strings or payloads.
            if (report.onboardingDiagnostic.failedHttp.length < 50)
                report.onboardingDiagnostic.failedHttp.push({
                    event,
                    path: new URL(url).pathname,
                    status,
                });
        };
        page.on("requestfailed", (request) =>
            recordHttpFailure("requestfailed", request.url(), null),
        );
        page.on("response", (response) => {
            if (response.status() >= 400)
                recordHttpFailure("response", response.url(), response.status());
        });
        await page.goto(base);
        report.onboardingDiagnostic.phase = "fill_email";
        await page.locator('input[name="email"]').fill("minimal-uat@example.invalid");
        report.onboardingDiagnostic.phase = "save_bootstrap_credentials";
        const password = randomBytes(32).toString("hex");
        await writeFile(
            new URL("bootstrap-admin.json", state),
            JSON.stringify({ username: "akadmin", password }) + "\n",
            { mode: 0o600, flag: "wx" },
        );
        report.onboardingDiagnostic.phase = "fill_password";
        await page.locator('input[name="password"]').fill(password);
        report.onboardingDiagnostic.phase = "fill_password_repeat";
        await page.locator('input[name="password_repeat"]').fill(password);
        report.onboardingDiagnostic.phase = "fill_base_url";
        await page.locator('input[name="base_url"]').fill(base);
        report.onboardingDiagnostic.phase = "submit";
        await page.locator('button[type="submit"]').click();
        report.onboardingDiagnostic.phase = "wait_redirect";
        await page.waitForURL((u) => !u.pathname.includes("/if/flow/"), { timeout: 60000 });
        report.onboardingDiagnostic.phase = "verify_admin_session";
        const me = await onboarding.request.get(base + "/api/v3/core/users/me/");
        assert.equal((await me.json()).user.username, "akadmin");
        report.onboarding = true;
        await onboarding.close();
        report.onboardingDiagnostic.phase = "restart_after_onboarding";
        docker(["restart", server, `${project}-worker-1`]);
        await ready();
        report.onboardingDiagnostic.phase = "create_scoped_fixtures";
        docker(
            ["exec", "-i", server, "/ak-root/.venv/bin/python", "/manage.py", "shell"],
            `FIXTURE_ROOT=${JSON.stringify(fixtureRoot)}\n` +
                (await readFile(new URL("./fixture.py", import.meta.url), "utf8")),
        );
    } else {
        report.onboarding = "not-exercised-in-this-run";
    }
    const fixture = JSON.parse(docker(["exec", server, "cat", fixtureRoot + "/fixture.json"]));
    if (mode === "onboard") {
        report.onboarding = true;
        await writeFile(new URL("onboarding-result.json", state), JSON.stringify(report, null, 2), {
            mode: 0o600,
        });
        console.log("PASS: fresh browser onboarding and scoped fixture setup");
    } else {
        const api = new AuthenticatorsApi(
            new Configuration({ basePath: base + "/api/v3", accessToken: fixture.token }),
        );
        report.multipleEnrollments = await multipleEnrollments(
            api,
            browser,
            base,
            fixture.scenarios[0],
        );
        for (const scenario of fixture.scenarios) {
            await assert.rejects(
                api.authenticatorsAdminWebauthnEnrollmentsBeginCreate({
                    webAuthnEnrollmentBeginRequest: {
                        user: fixture.unauthorized_user,
                        stage: scenario.stage,
                        idempotencyKey: crypto.randomUUID(),
                    },
                }),
                (e) => e.response?.status === 403,
            );
            report.deniedTargetChecks = (report.deniedTargetChecks ?? 0) + 1;
            const attempt = await api.authenticatorsAdminWebauthnEnrollmentsBeginCreate({
                webAuthnEnrollmentBeginRequest: {
                    user: scenario.user,
                    stage: scenario.stage,
                    idempotencyKey: crypto.randomUUID(),
                },
            });
            assert.equal(
                attempt.registration.authenticatorSelection.residentKey,
                scenario.resident,
            );
            assert.equal(attempt.registration.authenticatorSelection.userVerification, scenario.uv);
            const factory = await authenticator(browser);
            let response, credential;
            try {
                await factory.page.goto(base + "/-/health/live/");
                response = await factory.page.evaluate(
                    async (registration) =>
                        (
                            await navigator.credentials.create({
                                publicKey:
                                    PublicKeyCredential.parseCreationOptionsFromJSON(registration),
                            })
                        ).toJSON(),
                    attempt.registration,
                );
                const { credentials } = await factory.cdp.send("WebAuthn.getCredentials", {
                    authenticatorId: factory.authenticatorId,
                });
                assert.equal(credentials.length, 1);
                credential = credentials[0];
                assert.equal(credential.isResidentCredential, scenario.resident === "required");
            } finally {
                await factory.context.close();
            }
            const request = { id: attempt.pk, webAuthnEnrollmentCompleteRequest: { response } };
            const completed =
                await api.authenticatorsAdminWebauthnEnrollmentsCompleteCreate(request);
            assert.equal(completed.status, "completed");
            assert.ok(!Object.hasOwn(completed, "attributes"));
            assert.equal(
                (await api.authenticatorsAdminWebauthnEnrollmentsCompleteCreate(request)).device,
                completed.device,
            );
            if (scenario.mode === "identifier-first") {
                const rejected = await authenticator(browser);
                try {
                    await rejected.cdp.send("WebAuthn.addCredential", {
                        authenticatorId: rejected.authenticatorId,
                        credential,
                    });
                    await rejected.cdp.send("WebAuthn.setUserVerified", {
                        authenticatorId: rejected.authenticatorId,
                        isUserVerified: false,
                    });
                    // A modified client can ignore requested UV; the server must still enforce it.
                    await rejected.context.addInitScript(() => {
                        const get = navigator.credentials.get.bind(navigator.credentials);
                        navigator.credentials.get = (options) =>
                            get({
                                ...options,
                                publicKey: {
                                    ...options.publicKey,
                                    userVerification: "discouraged",
                                },
                            });
                    });
                    let signedWithoutUV = false;
                    rejected.page.on("request", (request) => {
                        if (
                            request.method() !== "POST" ||
                            !request.url().includes("/flows/executor/")
                        )
                            return;
                        const body = request.postDataJSON();
                        if (body.webauthn) {
                            const data = Buffer.from(
                                body.webauthn.response.authenticatorData,
                                "base64url",
                            );
                            signedWithoutUV = (data[32] & 4) === 0;
                        }
                    });
                    const denial = rejected.page.waitForResponse(
                        async (response) => {
                            if (
                                response.request().method() !== "POST" ||
                                !response.url().includes("/flows/executor/")
                            )
                                return false;
                            try {
                                return Boolean((await response.json()).response_errors?.webauthn);
                            } catch {
                                return false;
                            }
                        },
                        { timeout: 30000 },
                    );
                    await rejected.page.goto(base + "/if/flow/" + scenario.flow + "/");
                    await rejected.page.locator('input[name="uidField"]').fill(scenario.username);
                    await rejected.page.locator('button[type="submit"]').click();
                    await denial;
                    assert.ok(
                        signedWithoutUV,
                        "Negative login must submit an assertion without UV",
                    );
                    assert.equal(
                        (
                            await rejected.context.request.get(base + "/api/v3/core/users/me/")
                        ).status(),
                        403,
                    );
                    report.authenticationUVRequired = true;
                } finally {
                    await rejected.context.close();
                }
            }
            const employee = await authenticator(
                browser,
                scenario.mode === "discoverable" ? "internal" : "usb",
            );
            let assertions = 0;
            const ceremonyEvents = [];
            await employee.context.exposeBinding("recordCeremony", (_, event) =>
                ceremonyEvents.push(event),
            );
            await employee.context.addInitScript(() => {
                const get = navigator.credentials.get.bind(navigator.credentials);
                navigator.credentials.get = async (...args) => {
                    window.recordCeremony({
                        event: "get",
                        mediation: args[0]?.mediation ?? "optional",
                    });
                    try {
                        const result = await get(...args);
                        window.recordCeremony({ event: "resolved" });
                        return result;
                    } catch (e) {
                        window.recordCeremony({ event: "rejected", name: e.name });
                        throw e;
                    }
                };
            });
            employee.page.on("request", (request) => {
                if (request.method() === "POST" && request.url().includes("/flows/executor/")) {
                    const body = request.postDataJSON();
                    if (body?.webauthn || body?.passkey)
                        ceremonyEvents.push({ event: "submitted" });
                }
            });
            employee.page.on("pageerror", (e) => console.error("Browser error:", e.message));
            employee.cdp.on("WebAuthn.credentialAsserted", () => assertions++);
            try {
                await employee.cdp.send("WebAuthn.addCredential", {
                    authenticatorId: employee.authenticatorId,
                    credential,
                });
                await employee.page.goto(base + "/if/flow/" + scenario.flow + "/");
                if (scenario.mode !== "discoverable") {
                    await employee.page.locator('input[name="uidField"]').fill(scenario.username);
                    await employee.page.locator('button[type="submit"]').click();
                }
                if (scenario.mode === "second-factor") {
                    await employee.page
                        .locator('ak-stage-password input[name="password"]')
                        .fill(scenario.password);
                    await employee.page.locator('ak-stage-password button[type="submit"]').click();
                }
                await employee.page.waitForURL("**/if/user/**", { timeout: 45000 });
                const result = await employee.context.request.get(base + "/api/v3/core/users/me/");
                assert.equal(result.status(), 200);
                assert.equal((await result.json()).user.pk, scenario.user);
                // CDP may emit multiple device events for a single browser ceremony.
                // Count the actual browser call and submitted response independently.
                const ceremonies = Object.fromEntries(
                    ["get", "resolved", "submitted", "rejected"].map((event) => [
                        event,
                        ceremonyEvents.filter((item) => item.event === event).length,
                    ]),
                );
                assert.deepEqual(
                    ceremonies,
                    { get: 1, resolved: 1, submitted: 1, rejected: 0 },
                    "Expected one completed ceremony and one server submission",
                );
                assert.ok(assertions > 0, "No virtual authenticator assertion observed");
                report.journeys.push({
                    mode: scenario.mode,
                    resident: credential.isResidentCredential,
                    registrationUV: scenario.uv,
                    assertions,
                    ceremonies,
                    scopedEnrollment: true,
                    replay: true,
                    employeeSession: true,
                });
            } catch (e) {
                console.error("Failed journey:", scenario.mode, employee.page.url());

                throw e;
            } finally {
                await employee.context.close();
            }
        }
        report.browser = browser.version();
        report.finished = new Date().toISOString();
        await writeFile(
            new URL("browser-result.json", state),
            JSON.stringify(report, null, 2) + "\n",
            { mode: 0o600 },
        );
        console.log(JSON.stringify(report, null, 2));
    }
} catch (error) {
    if (onboardingPage) {
        report.onboardingDiagnostic.path = new URL(onboardingPage.url()).pathname;
        report.onboardingDiagnostic.inputNames = await onboardingPage
            .locator("input")
            .evaluateAll((inputs) =>
                inputs.map((input) => input.getAttribute("name")).filter(Boolean),
            )
            .catch(() => []);
    }
    report.passed = false;
    report.errorType = error.name;
    report.finished = new Date().toISOString();
    await writeFile(new URL("failure-result.json", state), JSON.stringify(report, null, 2) + "\n", {
        mode: 0o600,
    });
    throw error;
} finally {
    await browser.close();
}
