// Thin HTTP client for the pinned upstream API; no mock success or generated-client dependency.
export class Configuration {
    constructor(value) {
        Object.assign(this, value);
    }
}
export class AuthenticatorsApi {
    constructor(config) {
        this.config = config;
    }
    async request(path, body) {
        const response = await fetch(
            this.config.basePath + "/authenticators/admin/webauthn-enrollments/" + path,
            {
                method: body === undefined ? "GET" : "POST",
                headers: {
                    Authorization: `Bearer ${this.config.accessToken}`,
                    "Content-Type": "application/json",
                },
                body: body === undefined ? undefined : JSON.stringify(body),
                signal: AbortSignal.timeout(30000),
            },
        );
        if (!response.ok) {
            const error = new Error(`Enrollment API returned HTTP ${response.status}`);
            error.response = response;
            throw error;
        }
        return response.status === 204 ? undefined : response.json();
    }
    authenticatorsAdminWebauthnEnrollmentsBeginCreate({ webAuthnEnrollmentBeginRequest: r }) {
        return this.request("begin/", {
            user: r.user,
            stage: r.stage,
            idempotency_key: r.idempotencyKey,
        });
    }
    authenticatorsAdminWebauthnEnrollmentsCompleteCreate({
        id,
        webAuthnEnrollmentCompleteRequest: r,
    }) {
        return this.request(`${id}/complete/`, r);
    }
    authenticatorsAdminWebauthnEnrollmentsRetrieve({ id }) {
        return this.request(`${id}/`);
    }
    authenticatorsAdminWebauthnEnrollmentsCancelCreate({ id }) {
        return this.request(`${id}/cancel/`, {});
    }
}
