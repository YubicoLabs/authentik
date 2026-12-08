package io.yubico.fidoconnector.authentiknative;

import com.yubico.fidoconnector.idp.toolkit.ConnectivityStatus;
import com.yubico.fidoconnector.idp.toolkit.exception.IdPProcessingException;
import com.yubico.fidoconnector.idp.toolkit.util.OAuthConnectivityCheck;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.*;
import tools.jackson.databind.ObjectMapper;

/** authentik M2M using an explicitly provisioned service account and its app password. */
final class OAuthClientCredentials implements BearerTokenProvider {
  record Settings(URI endpoint, String clientId, String username, String appPassword, Duration timeout) {
    Settings(URI endpoint, String clientId, String username, String appPassword) {
      this(endpoint, clientId, username, appPassword, Duration.ofSeconds(30));
    }
    @Override public String toString() { return "OAuth settings [credentials redacted]"; }
  }
  private final HttpClient http;
  private final ObjectMapper mapper;
  private final Clock clock;
  private final Settings settings;
  private String accessToken;
  private Instant renewAt = Instant.MIN;

  OAuthClientCredentials(HttpClient http, ObjectMapper mapper, Clock clock, Settings settings) {
    this.http = http; this.mapper = mapper; this.clock = clock; this.settings = settings;
  }

  @Override public synchronized String token() {
    if (accessToken != null && clock.instant().isBefore(renewAt)) return accessToken;
    var started = clock.instant();
    var request = tokenRequest();
    try {
      var response = http.send(request, HttpResponse.BodyHandlers.ofString());
      if (response.statusCode() != 200)
        throw new IdPProcessingException("OAuth token request returned HTTP " + response.statusCode());
      var json = mapper.readTree(response.body());
      var token = json.path("access_token").asText("");
      var expiry = json.path("expires_in");
      if (token.isBlank() || !"Bearer".equalsIgnoreCase(json.path("token_type").asText())
          || !expiry.isIntegralNumber() || !expiry.canConvertToLong() || expiry.asLong() <= 0)
        throw new IdPProcessingException("OAuth token response lacks a usable Bearer token and expiry");
      if (json.has("scope") && !java.util.List.of(json.path("scope").asText().split("\\s+"))
          .contains("goauthentik.io/api"))
        throw new IdPProcessingException("OAuth token does not include goauthentik.io/api scope");
      long seconds = expiry.asLong();
      // Operational renewal margin: five seconds, capped at half a short token lifetime.
      var deadline = started.plusSeconds(seconds - Math.min(5, seconds / 2));
      if (!clock.instant().isBefore(deadline))
        throw new IdPProcessingException("OAuth token expired while being acquired");
      accessToken = token; renewAt = deadline;
      return token;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IdPProcessingException("OAuth token request interrupted");
    } catch (IdPProcessingException e) { throw e;
    } catch (Exception e) {
      // Response bodies and parser exceptions can contain access tokens or client credentials.
      throw new IdPProcessingException("OAuth token request or response failed");
    }
  }
  ConnectivityStatus checkConnectivity() {
    return new OAuthConnectivityCheck(http, mapper, "authentik")
        .check(tokenRequest());
  }

  private HttpRequest tokenRequest() {
    var form = "grant_type=client_credentials&client_id=" + encode(settings.clientId())
      + "&username=" + encode(settings.username()) + "&password=" + encode(settings.appPassword())
      + "&scope=" + encode("goauthentik.io/api");
    return HttpRequest.newBuilder(settings.endpoint()).timeout(settings.timeout())
      .header("Content-Type", "application/x-www-form-urlencoded")
      .POST(HttpRequest.BodyPublishers.ofString(form)).build();
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }
}
