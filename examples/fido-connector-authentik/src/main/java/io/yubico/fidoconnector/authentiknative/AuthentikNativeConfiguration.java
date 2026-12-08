package io.yubico.fidoconnector.authentiknative;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * Configuration block for one authentik instance.
 *
 * @param apiBaseUrl base URL of authentik as the connector reaches it (e.g. {@code
 *     https://auth.example.com}); {@code /api/v3} is appended by the plugin. authentik derives the WebAuthn RP ID and origin from the request host.
 * @param stageId UUID of the WebAuthn authenticator stage whose policy (resident key, user
 *     verification, device-type restrictions) the enrollment follows.
 * @param apiToken API token of the connector's service account. Resolved by the connector from the
 *     secret store before the map reaches the factory.
 * @param eagerAllowed {@code true} only when the stage delegated enrollment timeout was
 *     configured to cover the full fulfilment window. Default {@code false} → {@code
 *     JUST_IN_TIME_REQUIRED}.
 */
public record AuthentikNativeConfiguration(
    String apiBaseUrl, String stageId, String apiToken, boolean eagerAllowed, OAuthClientCredentials.Settings oauth, java.time.Duration httpTimeout) {

  public AuthentikNativeConfiguration(String base, String stage, String token, boolean eager) {
    this(base, stage, token, eager, null, java.time.Duration.ofSeconds(30));
  }
  @Override public String toString() { return "authentik configuration [credentials redacted]"; }

  private static final String ENROLLMENTS = "/api/v3/authenticators/admin/webauthn-enrollments/";

  public AuthentikNativeConfiguration {
    if (httpTimeout == null || httpTimeout.isNegative() || httpTimeout.isZero())
      throw new IllegalArgumentException("http-timeout-seconds must be positive");
    requireNonBlank(apiBaseUrl, "apiBaseUrl");
    requireNonBlank(stageId, "stageId");
    if (oauth == null) requireNonBlank(apiToken, "apiToken");
    apiBaseUrl = apiBaseUrl.replaceAll("/+$", "");
  }

  /** User lookup by exact username; group and role expansion is switched off to keep it small. */
  public URI usersUri(String username) {
    return URI.create(
        apiBaseUrl
            + "/api/v3/core/users/?username="
            + URLEncoder.encode(username, StandardCharsets.UTF_8)
            + "&include_groups=false&include_roles=false");
  }

  public URI beginUri() {
    return URI.create(apiBaseUrl + ENROLLMENTS + "begin/");
  }

  public URI completeUri(String enrollmentId) {
    return URI.create(apiBaseUrl + ENROLLMENTS + enrollmentId + "/complete/");
  }

  private static void requireNonBlank(String value, String field) {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException(field + " must not be null or blank");
    }
  }
}
