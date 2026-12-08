# authentik BYO IdP plugin

This reference shows how a FIDO Connector plugin enrolls a WebAuthn credential for
an existing authentik user. Use it to understand the SDK boundary, authentication,
enrollment correlation, and error handling.

The implementation targets FIDO Connector SDK `2.1.2` (plugin contract version `3`)
and the [authentik enrollment API at revision `90c6e2c`](https://github.com/goauthentik/authentik/blob/90c6e2caeba7c83d7c28987582e538748ce6d999/authentik/enterprise/stages/webauthn_enrollment/api.py).
That API requires an Enterprise license for enrollment initiation and completion.

## Architecture

```mermaid
sequenceDiagram
    participant C as FIDO Connector
    participant P as authentik plugin
    participant I as authentik
    participant E as Enrollment service
    C->>P: prepareEnrollment(user, credential ID)
    P->>I: Look up user and begin enrollment
    I-->>P: Creation options, enrollment ID, expiry
    P-->>C: Encrypted options and correlation context
    C->>E: Request credential creation
    E-->>C: Encrypted registration response
    C->>P: register(response, context)
    P->>I: Complete the same enrollment
    I-->>P: Verified result or refusal
    P-->>C: Registration outcome
```

authentik owns authorization, stage policy, challenge validation and attestation
verification. The connector owns orchestration and persistence. The plugin maps the
SDK calls to authentik requests and uses the connector's JWE and secret services.
Shipment and PIN handling remain with the connector and enrollment service.

The API origin determines the WebAuthn RP ID and origin. Configure the address
that corresponds to the domain where employees will sign in.

## Follow the code

| Class | Responsibility |
| --- | --- |
| `AuthentikNativePlugin` | PF4J plugin entry point |
| `AuthentikNativeServiceFactory` | Read configuration and construct the service |
| `AuthentikNativeConfiguration` | Hold settings and construct API URLs |
| `BearerTokenProvider` | Supply the Bearer token used by the API client |
| `OAuthClientCredentials` | Acquire and cache OAuth access tokens |
| `AuthentikNativeService` | Implement SDK preparation and registration calls |
| `AuthentikNativeApi` | Look up users and call begin/complete |
| `NativeMessages` | Translate creation options and registration responses |

The plugin looks up one exact username. It submits `user`, `stage` and
`idempotency_key` to `begin/`, using the connector's credential ID as the idempotency
key. It returns the enrollment ID, RP ID, user ID and expiry in SDK context.
On registration, it decrypts the result and posts a `response` object to that
enrollment's `complete/` endpoint. authentik stores the enrollment attempt;
the connector retains the context needed to complete it.

## Configure authentication

Create a non-superuser service account and an authentik WebAuthn stage. Grant the
account these permissions, restricting object grants to the intended users/stages:

| Resource | Permissions |
| --- | --- |
| Enrollment records | `authentik_stages_webauthn_enrollment.add_webauthnenrollment`, `authentik_stages_webauthn_enrollment.view_webauthnenrollment`, `authentik_stages_webauthn_enrollment.change_webauthnenrollment` |
| Target users | `authentik_core.view_user`, `authentik_core.enroll_user_webauthn` |
| WebAuthn stage | `authentik_stages_authenticator_webauthn.view_authenticatorwebauthnstage` |

A non-superuser service account cannot enroll a credential for a superuser.
The issuing account must complete its own enrollment unless the caller is a
superuser. Token renewal and credential rotation must preserve that account.
The stage controls credential creation policy and enrollment lifetime.

### API token

Configure a service-account API token through a connector secret reference:

```yaml
idp:
  instances:
    authentik:
      type: authentik-native
      api-base-url: https://auth.example.com
      stage-id: REPLACE_WITH_STAGE_UUID
      authentication: api-token
      secrets:
        api-token-id: AUTHENTIK_API_TOKEN_SECRET_NAME
```

### OAuth client credentials

Configure an OAuth provider for the client-credentials grant, the
`goauthentik.io/api` scope mapping, and an app password for the service account.
Follow authentik's [machine-to-machine authentication instructions](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine).
The API scope permits API authentication; it does not grant enrollment permissions.

```yaml
idp:
  instances:
    authentik:
      type: authentik-native
      api-base-url: https://auth.example.com
      stage-id: REPLACE_WITH_STAGE_UUID
      authentication: oauth-client-credentials
      oauth-token-url: https://auth.example.com/application/o/token/
      oauth-client-id: REPLACE_WITH_CLIENT_ID
      oauth-username: enrollment-service
      secrets:
        oauth-app-password-id: AUTHENTIK_APP_PASSWORD_SECRET_NAME
```

This mode uses an explicitly provisioned account and its app password. It does not
use the provider-secret mode that creates an account automatically. The connector
resolves secret references before constructing the plugin. Mixed authentication
settings are rejected; OAuth failure does not fall back to an API token.

## Retry behavior and limits

- OAuth renewal is driven by token expiry. Tokens are cached per plugin instance;
  concurrent requests share token acquisition. The renewal margin is five seconds,
  capped at half the token lifetime. An issued access token can remain valid after its app password is revoked;
  do not assume immediate invalidation. Reload the connector after changing secrets.
- `http-timeout-seconds` defaults to 30 and bounds each API/token request. This is
  configurable transport policy, independent of enrollment and token lifetimes.
- Uncertain outcomes preserve the decryption key for retry. Refusals also retain it
  because the connector retries failed registrations. Success deletes it. A crash
  after deletion but before the connector persists success can prevent replay.
  Key expiry remains the secret store's responsibility; align it with retry policy.
- The plugin uses the RP returned by authentik. It logs a warning, rather than
  rejecting enrollment, if the connector requested a different RP.
- Registration mapping forwards the credential ID, `clientDataJSON` and
  `attestationObject`. It does not forward `clientExtensionResults`.

## Build and load

Install Java 25 and Maven, and obtain SDK `com.yubico:fido-connector-idp:2.1.2` through
your authorized artifact channel. SDK and PF4J dependencies are provided by the
connector at runtime and are not bundled in the plugin.

1. Run `mvn package` from this directory.
2. Place `target/fido-connector-authentik-native-plugin-0.0.1-plugin.jar` in the
   connector's configured plugin directory.
3. Set `PLUGINS_ENABLE=true`, `PLUGINS_DIR` to that directory,
   `IDP_ENABLE_MULTI_IDP=true`, and `IDP_CONFIGURATION_PATH` to the YAML file.
4. Restart the connector and verify that it registers the `authentik-native` factory
   and the configured IdP instance.

HTTPS is required except for an explicit `allow-insecure-loopback: true` setting
with `http://localhost` for local development. HTTP redirects are disabled.
`eager-allowed` defaults to false; enable it only when the stage lifetime covers
the expected time between requesting options and submitting the credential.

## Check connectivity

The connector reports `checkConnectivity()` results through `GET /v2/status`.
API-token mode calls authentik's `GET /api/v3/core/users/me/`. OAuth mode requests
a fresh access token using the SDK's `OAuthConnectivityCheck`, without replacing
the token cached for enrollment. The connector stops waiting after five seconds;
HTTP requests also use the configured `http-timeout-seconds` deadline.

`ok` confirms that the authentication endpoint accepted the configured credentials.
It does not confirm enrollment permissions, stage policy or target-user eligibility.
`invalid_credentials` indicates authentication rejection; `unreachable` covers
transport errors, unexpected HTTP responses and unusable response bodies.

The plugin uses Jackson 3 from the provided SDK. Use a connector that implements
contract 3; earlier contract-2 connectors cannot load this build.
