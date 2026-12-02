import assert from "node:assert/strict";

export async function authenticator(browser, transport = "usb") {
    const context = await browser.newContext();
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
            protocol: "ctap2",
            transport,
            hasResidentKey: true,
            hasUserVerification: true,
            isUserVerified: true,
            automaticPresenceSimulation: true,
        },
    });
    return { context, page, cdp, authenticatorId };
}

export async function fulfill(browser, base, enrollment) {
    const factory = await authenticator(browser);
    try {
        await factory.page.goto(base + "/-/health/live/");
        const response = await factory.page.evaluate(async (registration) => {
            const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(registration);
            const credential = await navigator.credentials.create({ publicKey });
            return credential.toJSON();
        }, enrollment.registration);
        const { credentials } = await factory.cdp.send("WebAuthn.getCredentials", {
            authenticatorId: factory.authenticatorId,
        });
        assert.equal(credentials.length, 1);
        return { response, credential: credentials[0] };
    } finally {
        await factory.context.close();
    }
}
