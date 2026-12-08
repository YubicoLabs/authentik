package io.yubico.fidoconnector.authentiknative;

import com.yubico.fidoconnector.idp.toolkit.dtos.registration.WebAuthnCredentialResponse;
import com.yubico.fidoconnector.idp.toolkit.exception.IdPProcessingException;
import com.yubico.fidoconnector.idp.toolkit.util.CredentialUtils;
import java.time.Duration;
import java.time.Instant;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/** JSON shapes exchanged with authentik's enrollment API, and the TTL derived from its expiry. */
final class NativeMessages {

  private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

  private NativeMessages() {}

  /**
   * {@code begin}'s {@code registration} is a standard {@code PublicKeyCredentialCreationOptions}
   * dict; the YED transport expects it under {@code publicKey}.
   */
  static String fidoOptionsJson(JsonNode registration) {
    return JSON.objectNode().<ObjectNode>set("publicKey", registration).toString();
  }

  /**
   * Body of {@code complete}: a {@code response} object containing the credential ID,
   * type, client data and attestation. Client extension results are not forwarded.
   */
  static ObjectNode completion(WebAuthnCredentialResponse decrypted) {
    if (decrypted.attestationObject() == null || decrypted.clientDataJSON() == null) {
      throw new IdPProcessingException(
          "Decrypted credential response is missing attestationObject or clientDataJSON");
    }
    // Derived from the attestation rather than trusted from the envelope; unpadded base64url.
    var credentialId = CredentialUtils.extractCredentialId(decrypted.attestationObject());
    var response =
        JSON.objectNode()
            .put("clientDataJSON", unpadded(decrypted.clientDataJSON()))
            .put("attestationObject", unpadded(decrypted.attestationObject()));
    return JSON.objectNode()
        .set(
            "response",
            JSON.objectNode()
                .put("id", credentialId)
                .put("rawId", credentialId)
                .put("type", "public-key")
                .set("response", response));
  }

  /** Minutes until the enrollment expires, rounded up; never less than one. */
  static long ttlMinutes(Instant expires, Instant now) {
    var seconds = Duration.between(now, expires).getSeconds();
    return Math.max(1, (seconds + 59) / 60);
  }

  private static String unpadded(String base64url) {
    return base64url.replace("=", "");
  }
}
