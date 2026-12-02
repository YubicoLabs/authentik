import assert from "node:assert/strict";

import { fulfill } from "./webauthn.mjs";

// All attempts belong to the same caller, employee and stage.
export async function multipleEnrollments(api, browser, base, scenario) {
    const begin = () =>
        api.authenticatorsAdminWebauthnEnrollmentsBeginCreate({
            webAuthnEnrollmentBeginRequest: {
                user: scenario.user,
                stage: scenario.stage,
                idempotencyKey: crypto.randomUUID(),
            },
        });
    const complete = (attempt, response) =>
        api.authenticatorsAdminWebauthnEnrollmentsCompleteCreate({
            id: attempt.pk,
            webAuthnEnrollmentCompleteRequest: { response },
        });
    const status = (attempt) =>
        api.authenticatorsAdminWebauthnEnrollmentsRetrieve({ id: attempt.pk });
    const first = await begin();
    const second = await begin();
    assert.notEqual(first.registration.challenge, second.registration.challenge);
    const firstKey = await fulfill(browser, base, first);
    const secondKey = await fulfill(browser, base, second);
    // A valid response for B must not consume A or create a credential through A.
    await assert.rejects(complete(first, secondKey.response), (e) => e.response?.status === 400);
    assert.equal((await status(first)).status, "pending");
    assert.equal((await status(second)).status, "pending");
    const secondResult = await complete(second, secondKey.response);
    assert.equal(secondResult.status, "completed");
    assert.equal((await status(first)).status, "pending");
    const firstResult = await complete(first, firstKey.response);
    assert.equal(firstResult.status, "completed");
    assert.ok(firstResult.device && secondResult.device);
    assert.notEqual(firstResult.device, secondResult.device);
    assert.equal((await complete(first, firstKey.response)).device, firstResult.device);
    assert.equal((await complete(second, secondKey.response)).device, secondResult.device);

    const cancelled = await begin();
    const survivor = await begin();
    const cancelledKey = await fulfill(browser, base, cancelled);
    const survivorKey = await fulfill(browser, base, survivor);
    await api.authenticatorsAdminWebauthnEnrollmentsCancelCreate({ id: cancelled.pk });
    assert.equal((await status(cancelled)).status, "cancelled");
    assert.equal((await status(survivor)).status, "pending");
    await assert.rejects(
        complete(cancelled, cancelledKey.response),
        (e) => e.response?.status === 400,
    );
    assert.equal((await status(cancelled)).device, null);
    const survivingResult = await complete(survivor, survivorKey.response);
    assert.equal(survivingResult.status, "completed");
    assert.ok(survivingResult.device);
    assert.equal((await status(cancelled)).status, "cancelled");
    return {
        outOfOrderCompletion: true,
        challengeIsolation: true,
        independentReplay: true,
        cancellationIsolation: true,
    };
}
