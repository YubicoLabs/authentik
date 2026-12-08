package io.yubico.fidoconnector.authentiknative;

import static java.net.http.HttpResponse.BodyHandlers.ofString;

import com.yubico.fidoconnector.idp.toolkit.ConnectivityStatus;
import com.yubico.fidoconnector.idp.toolkit.exception.IdPProcessingException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.Optional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * The three authentik endpoints the plugin needs: user lookup, {@code begin} and {@code complete}
 * of {@code /api/v3/authenticators/admin/webauthn-enrollments/}. Every call authenticates as the
 * connector's service account with a bearer token; authentik stores the enrollment attempt.
 */
final class AuthentikNativeApi {

  // Explicit IdP refusals, not an instruction to stop the connector retry scheduler.
  private static final java.util.Set<String> COMPLETION_REJECTIONS = java.util.Set.of(
      "credential_invalid", "credential_exists", "credential_revoked", "enrollment_expired",
      "enrollment_cancelled", "enrollment_completed", "enrollment_policy_unavailable",
      "enrollment_context_mismatch");

  private static final java.util.Set<String> BEGIN_REJECTIONS = java.util.Set.of(
      "enrollment_expired", "enrollment_cancelled", "enrollment_completed",
      "idempotency_conflict");

  static final class BeginRejected extends RuntimeException {
    BeginRejected(String code, String detail) {
      super("authentik rejected enrollment (" + code + "): " + detail);
    }
  }

  /** Target user as returned by {@code GET /api/v3/core/users/?username=}. */
  record User(long pk, boolean active) {}

  /** The parts of the {@code begin} response the plugin keeps. */
  record Enrollment(String pk, String rpId, String origin, Instant expires, JsonNode registration) {}

  /** A {@code complete} refusal: authentik's machine-readable {@code code} plus its message. */
  record Rejection(String code, String detail) {}

  private final HttpClient httpClient;
  private final ObjectMapper mapper;
  private final AuthentikNativeConfiguration configuration;
  private final BearerTokenProvider tokens;

  AuthentikNativeApi(
      HttpClient httpClient, ObjectMapper mapper, AuthentikNativeConfiguration configuration) {
    this(httpClient, mapper, configuration, () -> configuration.apiToken());
  }

  AuthentikNativeApi(HttpClient httpClient, ObjectMapper mapper,
      AuthentikNativeConfiguration configuration, BearerTokenProvider tokens) {
    this.tokens = tokens;
    this.httpClient = httpClient;
    this.mapper = mapper;
    this.configuration = configuration;
  }

  /**
   * Resolves a username to its authentik primary key. Users the service account has no {@code
   * view_user} permission on are indistinguishable from nonexistent ones: both yield empty.
   */
  Optional<User> findUser(String username) {
    var response = send(request(configuration.usersUri(username)).GET().build(), "user lookup");
    if (response.statusCode() != 200) {
      throw unexpected("user lookup for " + username, response);
    }
    var results = parse(response).path("results");
    if (!results.isArray() || results.isEmpty()) {
      return Optional.empty();
    }
    if (results.size() != 1 || !username.equals(results.get(0).path("username").asText())) {
      throw new IdPProcessingException("authentik user lookup did not return one exact username match");
    }
    var user = results.get(0);
    return Optional.of(new User(user.path("pk").asLong(), user.path("is_active").asBoolean(false)));
  }

  /** Starts an enrollment; the same key replays the same pending enrollment. */
  Enrollment begin(long userPk, String idempotencyKey) {
    var body =
        mapper
            .createObjectNode()
            .put("user", userPk)
            .put("stage", configuration.stageId())
            .put("idempotency_key", idempotencyKey);
    var response = send(post(configuration.beginUri(), body), "begin");
    if (response.statusCode() == 400) {
      var error = parse(response);
      var code = error.path("code").asText();
      if (BEGIN_REJECTIONS.contains(code)) {
        throw new BeginRejected(code, error.path("detail").asText());
      }
    }
    if (response.statusCode() != 201) {
      throw unexpected("begin for user " + userPk, response);
    }
    var json = parse(response);
    var registration = json.path("registration");
    if (!registration.isObject() || !json.path("pk").isTextual()) {
      throw new IdPProcessingException("authentik begin response is missing pk or registration");
    }
    return new Enrollment(
        json.path("pk").asText(),
        json.path("rp_id").asText(),
        json.path("origin").asText(),
        parseInstant(json.path("expires").asText()),
        registration);
  }

  /**
   * Submits the attestation. Empty on success; a {@link Rejection} when authentik refused the
   * credential with a known refusal code. Connector retry policy remains external. Anything else is an
   * uncertain outcome and is thrown.
   */
  Optional<Rejection> complete(String enrollmentId, JsonNode body) {
    var response = send(post(configuration.completeUri(enrollmentId), body), "complete");
    return switch (response.statusCode()) {
      case 200 -> Optional.empty();
      case 400 -> {
        var json = parse(response);
        if (!json.path("code").isTextual() || !COMPLETION_REJECTIONS.contains(json.path("code").asText())) {
          throw unexpected("complete for enrollment " + enrollmentId, response);
        }
        yield Optional.of(new Rejection(json.path("code").asText(), json.path("detail").asText()));
      }
      default -> throw unexpected("complete for enrollment " + enrollmentId, response);
    };
  }

  /** Authentication probe only; enrollment permissions are evaluated by begin and complete. */
  ConnectivityStatus checkConnectivity() {
    if (tokens instanceof OAuthClientCredentials oauth) return oauth.checkConnectivity();
    try {
      var response = httpClient.send(request(URI.create(configuration.apiBaseUrl()
          + "/api/v3/core/users/me/")).GET().build(), ofString());
      return switch (response.statusCode()) {
        case 200 -> mapper.readTree(response.body()).path("user").path("pk").isIntegralNumber()
            ? ConnectivityStatus.OK
            : ConnectivityStatus.UNREACHABLE;
        case 401, 403 -> ConnectivityStatus.INVALID_CREDENTIALS;
        default -> ConnectivityStatus.UNREACHABLE;
      };
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return ConnectivityStatus.UNREACHABLE;
    } catch (java.io.IOException | tools.jackson.core.JacksonException | IllegalArgumentException e) {
      return ConnectivityStatus.UNREACHABLE;
    }
  }

  private HttpRequest post(URI uri, JsonNode body) {
    return request(uri)
        .header("Content-Type", "application/json")
        .POST(BodyPublishers.ofString(body.toString()))
        .build();
  }

  private HttpRequest.Builder request(URI uri) {
    return HttpRequest.newBuilder(uri).timeout(configuration.httpTimeout())
        .header("Accept", "application/json")
        .header("Authorization", "Bearer " + tokens.token());
  }

  private HttpResponse<String> send(HttpRequest request, String what) {
    try {
      return httpClient.send(request, ofString());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IdPProcessingException("authentik " + what + " interrupted", e);
    } catch (Exception e) {
      throw new IdPProcessingException("authentik " + what + " failed", e);
    }
  }

  private JsonNode parse(HttpResponse<String> response) {
    try {
      return mapper.readTree(response.body());
    } catch (Exception e) {
      throw new IdPProcessingException("authentik response is not JSON");
    }
  }

  private static Instant parseInstant(String value) {
    try {
      return Instant.parse(value);
    } catch (Exception e) {
      throw new IdPProcessingException("authentik begin response has an unreadable expires: " + value, e);
    }
  }

  private static IdPProcessingException unexpected(String what, HttpResponse<String> response) {
    return new IdPProcessingException(
        "authentik " + what + " returned HTTP " + response.statusCode());
  }

}
