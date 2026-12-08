package io.yubico.fidoconnector.authentiknative;

import static com.yubico.fidoconnector.idp.toolkit.util.UtilServices.toOptional;

import com.yubico.fidoconnector.idp.toolkit.annotations.IdPType;
import com.yubico.fidoconnector.idp.toolkit.dependencies.JweService;
import com.yubico.fidoconnector.idp.toolkit.dependencies.SecretsService;
import com.yubico.fidoconnector.idp.toolkit.interfaces.IdPService;
import com.yubico.fidoconnector.idp.toolkit.interfaces.IdPServiceFactory;
import java.net.http.HttpClient;
import java.time.Clock;
import java.util.Map;
import java.util.Optional;
import org.pf4j.Extension;
import tools.jackson.databind.ObjectMapper;

/**
 * Discoverable factory for the authentik native plugin, picked up through {@code
 * PluginManager.getExtensions(IdPServiceFactory.class)}.
 *
 * <pre>{@code
 * authentik-native:
 *   type: authentik-native
 *   api-base-url: https://auth.example.com     # authentik as the connector reaches it
 *   stage-id: 4d3c...                          # UUID of the WebAuthn authenticator stage
 *   eager-allowed: false                       # optional; true only when stage lifetime covers fulfillment
 *   secrets:
 *     api-token-id: AUTHENTIK-FPR-CONNECTOR-TOKEN   # secret-store name of the service-account token
 * }</pre>
 *
 * PIN delivery stays with the connector ({@code buildPinService} keeps the default).
 */
@Extension
@IdPType(AuthentikNativeServiceFactory.TYPE)
public final class AuthentikNativeServiceFactory implements IdPServiceFactory {

  public static final String TYPE = "authentik-native";

  static final String KEY_API_BASE_URL = "api-base-url";
  static final String KEY_STAGE_ID = "stage-id";
  static final String KEY_EAGER_ALLOWED = "eager-allowed";
  static final String KEY_SECRETS = "secrets";
  static final String KEY_API_TOKEN_ID = "api-token-id";

  private final HttpClient httpClient;
  private final ObjectMapper mapper;
  private final Clock clock;

  /** No-arg constructor — required by the PF4J extension factory. */
  public AuthentikNativeServiceFactory() {
    // HTTP/1.1: the default HTTP/2 upgrade (h2c) on plaintext URLs truncated request bodies at
    // authentik's front server.
    this(
        HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build(),
        new ObjectMapper(),
        Clock.systemUTC());
  }

  /** Test constructor allowing the collaborators to be replaced. */
  AuthentikNativeServiceFactory(HttpClient httpClient, ObjectMapper mapper, Clock clock) {
    this.httpClient = httpClient;
    this.mapper = mapper;
    this.clock = clock;
  }

  @Override
  public IdPService build(
      String instanceId, Map<String, Object> config, SecretsService secrets, JweService jweService) {
    var configuration = parseConfig(instanceId, config);
    return new AuthentikNativeService(
        instanceId,
        configuration,
        new AuthentikNativeApi(httpClient, mapper, configuration, configuration.oauth() == null
            ? () -> configuration.apiToken()
            : new OAuthClientCredentials(httpClient, mapper, clock, configuration.oauth())),
        secrets,
        jweService,
        clock);
  }

  static AuthentikNativeConfiguration parseConfig(String instanceId, Map<String, Object> config) {
    var mode = optionalString(config, "authentication").orElse("api-token");
    // Operational transport deadline, independent of WebAuthn enrollment and token lifetimes.
    var timeout = java.time.Duration.ofSeconds(Long.parseLong(
        optionalString(config, "http-timeout-seconds").orElse("30")));
    if (timeout.isNegative() || timeout.isZero())
      throw new IllegalArgumentException("http-timeout-seconds must be positive");
    OAuthClientCredentials.Settings oauth = null;
    String apiToken = null;
    if (mode.equals("api-token")) {
      if (config.containsKey("oauth-token-url") || config.containsKey("oauth-client-id")
          || config.containsKey("oauth-username") || hasSecret(config, "oauth-app-password-id"))
        throw new IllegalArgumentException("OAuth configuration is not allowed in api-token mode");
      apiToken = requiredSecret(instanceId, config);
    } else if (mode.equals("oauth-client-credentials")) {
      if (hasSecret(config, KEY_API_TOKEN_ID))
        throw new IllegalArgumentException("API token is not allowed in OAuth mode");
      var endpoint = java.net.URI.create(requiredString(instanceId, config, "oauth-token-url"));
      if ((!"https".equals(endpoint.getScheme()) && !(Boolean.TRUE.equals(config.get("allow-insecure-loopback"))
          && "http".equals(endpoint.getScheme()) && "localhost".equals(endpoint.getHost())))
          || endpoint.getHost() == null || endpoint.getUserInfo() != null
          || endpoint.getFragment() != null || endpoint.getQuery() != null)
        throw new IllegalArgumentException("oauth-token-url must be a trusted HTTPS endpoint");
      var resolved = (Map<?, ?>) required(instanceId, config, KEY_SECRETS);
      var password = toOptional(resolved.get("oauth-app-password-id")).orElse("");
      if (password.isBlank()) throw new IllegalArgumentException("Missing oauth-app-password-id");
      oauth = new OAuthClientCredentials.Settings(endpoint,
          requiredString(instanceId, config, "oauth-client-id"),
          requiredString(instanceId, config, "oauth-username"), password, timeout);
    } else throw new IllegalArgumentException("authentication must be api-token or oauth-client-credentials");
    var stage = requiredString(instanceId, config, KEY_STAGE_ID);
    var base = requiredString(instanceId, config, KEY_API_BASE_URL);
    var api = java.net.URI.create(base);
    boolean local = Boolean.TRUE.equals(config.get("allow-insecure-loopback"))
        && "http".equals(api.getScheme()) && "localhost".equals(api.getHost());
    if ((!"https".equals(api.getScheme()) && !local) || api.getHost() == null
        || api.getUserInfo() != null || api.getQuery() != null || api.getFragment() != null
        || !api.getPath().replace("/", "").isEmpty())
      throw new IllegalArgumentException("api-base-url must be a trusted HTTPS origin; localhost HTTP requires allow-insecure-loopback");
    return new AuthentikNativeConfiguration(
        base,
        stage, apiToken,
        optionalString(config, KEY_EAGER_ALLOWED).map(Boolean::parseBoolean).orElse(false), oauth, timeout);
  }

  private static boolean hasSecret(Map<String,Object> config, String key) {
    return config.get(KEY_SECRETS) instanceof Map<?,?> secrets && secrets.containsKey(key);
  }

  /** The connector substitutes secret values before handing the map over. */
  private static String requiredSecret(String instanceId, Map<String, Object> config) {
    if (!(required(instanceId, config, KEY_SECRETS) instanceof Map<?, ?> secrets)) {
      throw new IllegalArgumentException(missingMessage(instanceId, KEY_SECRETS) + " (expected a map)");
    }
    var token = toOptional(secrets.get(KEY_API_TOKEN_ID)).orElse("");
    if (token.isBlank()) {
      throw new IllegalArgumentException(
          "`" + instanceId + "` instance missing secret `" + KEY_API_TOKEN_ID + "`");
    }
    return token;
  }

  private static String requiredString(String instanceId, Map<String, Object> config, String key) {
    var value = toOptional(required(instanceId, config, key)).orElse("");
    if (value.isBlank()) {
      throw new IllegalArgumentException(missingMessage(instanceId, key));
    }
    return value;
  }

  private static Optional<String> optionalString(Map<String, Object> config, String key) {
    return config == null ? Optional.empty() : toOptional(config.get(key));
  }

  private static Object required(String instanceId, Map<String, Object> config, String key) {
    if (config == null || config.get(key) == null) {
      throw new IllegalArgumentException(missingMessage(instanceId, key));
    }
    return config.get(key);
  }

  private static String missingMessage(String instanceId, String key) {
    return instanceId + " instance missing configuration property `" + key + "`";
  }
}
