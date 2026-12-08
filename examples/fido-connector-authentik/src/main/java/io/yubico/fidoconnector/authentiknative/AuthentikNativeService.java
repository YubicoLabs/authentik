package io.yubico.fidoconnector.authentiknative;

import com.yubico.fidoconnector.idp.toolkit.ConnectivityStatus;
import com.yubico.fidoconnector.idp.toolkit.EnrollmentTimingRequirement;
import com.yubico.fidoconnector.idp.toolkit.dependencies.JweService;
import com.yubico.fidoconnector.idp.toolkit.dependencies.SecretsService;
import com.yubico.fidoconnector.idp.toolkit.dtos.enrollment.CredentialEnrollment;
import com.yubico.fidoconnector.idp.toolkit.dtos.enrollment.CredentialEnrollmentResult;
import com.yubico.fidoconnector.idp.toolkit.dtos.enrollment.EnrollmentBatch;
import com.yubico.fidoconnector.idp.toolkit.dtos.registration.CredentialRegistration;
import com.yubico.fidoconnector.idp.toolkit.dtos.registration.CredentialRegistrationResult;
import com.yubico.fidoconnector.idp.toolkit.dtos.registration.WebAuthnCredentialResponse;
import com.yubico.fidoconnector.idp.toolkit.exception.CredentialViolation;
import com.yubico.fidoconnector.idp.toolkit.exception.IdPProcessingException;
import com.yubico.fidoconnector.idp.toolkit.exception.IdPValidationException;
import com.yubico.fidoconnector.idp.toolkit.interfaces.IdPService;
import com.yubico.fidoconnector.idp.toolkit.util.CredentialOptions;
import io.yubico.fidoconnector.authentiknative.AuthentikNativeApi.User;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * authentik BYO IdP plugin for the pinned upstream delegated WebAuthn enrollment API.
 *
 * <ol>
 *   <li>{@link #prepareEnrollment}: username → user pk, then {@code begin}; authentik generates the
 *       creation options and keeps the pending enrollment, keyed by the connector's credential id.
 *   <li>{@link #register}: {@code complete} with the YubiKey's attestation; authentik verifies it
 *       (challenge, origin, RP ID, device type) and creates the device.
 * </ol>
 *
 * <p>Enrollment correlation uses the enrollment id in {@code context} and the
 * ephemeral key in {@link SecretsService}. Who may enroll whom is enforced by authentik permissions on
 * the service account (see the README).
 */
public final class AuthentikNativeService implements IdPService {

  private static final Logger log = LoggerFactory.getLogger(AuthentikNativeService.class);

  public static final String CONTEXT_RELYING_PARTY_ID = "rpId";
  public static final String CONTEXT_USER_ID = "userId";
  public static final String CONTEXT_ENROLLMENT_ID = "enrollmentId";
  public static final String CONTEXT_EXPIRES = "expires";

  private final String instanceId;
  private final AuthentikNativeConfiguration configuration;
  private final AuthentikNativeApi api;
  private final SecretsService secretsService;
  private final JweService jweService;
  private final Clock clock;

  public AuthentikNativeService(
      String instanceId,
      AuthentikNativeConfiguration configuration,
      AuthentikNativeApi api,
      SecretsService secretsService,
      JweService jweService,
      Clock clock) {
    this.instanceId = instanceId;
    this.configuration = configuration;
    this.api = api;
    this.secretsService = secretsService;
    this.jweService = jweService;
    this.clock = clock;
  }

  @Override
  public EnrollmentTimingRequirement enrollmentTimingRequirement() {
    return configuration.eagerAllowed()
        ? EnrollmentTimingRequirement.EAGER_ALLOWED
        : EnrollmentTimingRequirement.JUST_IN_TIME_REQUIRED;
  }

  /** Every user must exist, be visible to the service account, and be active. */
  @Override
  public void validateBatch(EnrollmentBatch batch) {
    var violations = new ArrayList<CredentialViolation>();
    for (var credential : batch.credentials()) {
      eligibilityProblem(api.findUser(credential.userId()), credential.userId())
          .ifPresent(problem -> violations.add(new CredentialViolation(credential.credentialId(), problem)));
    }
    if (!violations.isEmpty()) {
      throw new IdPValidationException(violations);
    }
  }

  @Override
  public CredentialEnrollmentResult prepareEnrollment(CredentialEnrollment enrollment) {
    var user = api.findUser(enrollment.userId());
    eligibilityProblem(user, enrollment.userId())
        .ifPresent(
            problem -> {
              throw new IdPValidationException(
                  List.of(new CredentialViolation(enrollment.credentialId(), problem)));
            });

    // The credential id is unique per request, so a connector retry replays the same enrollment.
    final AuthentikNativeApi.Enrollment begun;
    try {
      begun = api.begin(user.orElseThrow().pk(), enrollment.credentialId());
    } catch (AuthentikNativeApi.BeginRejected rejection) {
      throw new IdPValidationException(List.of(
          new CredentialViolation(enrollment.credentialId(), rejection.getMessage())));
    }
    enrollment
        .relyingPartyId()
        .filter(requested -> !requested.equals(begun.rpId()))
        .ifPresent(
            requested ->
                log.warn(
                    "Requested relying party {} ignored: authentik derives the RP ID ({}) from the request host",
                    requested,
                    begun.rpId()));

    var fidoOptionsJson = NativeMessages.fidoOptionsJson(begun.registration());
    var ttl = NativeMessages.ttlMinutes(begun.expires(), clock.instant());
    var jwe = jweService.prepareCredentialOptionsJwe(fidoOptionsJson, ttl, enrollment.credentialId());

    log.debug(
        "authentik enrollment {} prepared for {} on rp {}, expires {}",
        begun.pk(),
        enrollment.userId(),
        begun.rpId(),
        begun.expires());
    return new CredentialEnrollmentResult(
        enrollment.credentialId(),
        begun.rpId(),
        jwe,
        CredentialOptions.timeoutMilliseconds(fidoOptionsJson),
        Map.of(
            CONTEXT_RELYING_PARTY_ID, begun.rpId(),
            CONTEXT_USER_ID, enrollment.userId(),
            CONTEXT_ENROLLMENT_ID, begun.pk(),
            CONTEXT_EXPIRES, begun.expires().toString()));
  }

  @Override
  public CredentialRegistrationResult register(CredentialRegistration registration) {
    var enrollmentId = enrollmentId(registration);
    var privateKey = ephemeralKey(registration.credentialId());
    var decrypted =
        jweService.fromJwe(registration.responseJwe(), privateKey, WebAuthnCredentialResponse.class);

    var rejection = api.complete(enrollmentId, NativeMessages.completion(decrypted));
    // Connector CredentialRetryPolicy retries SDK failures; keep the key until its configured TTL.
    if (rejection.isPresent()) {
      var reason = "authentik rejected the credential (" + rejection.get().code() + "): " + rejection.get().detail();
      log.error("Registration failed for credential {}: {}", registration.credentialId(), reason);
      return CredentialRegistrationResult.failed(registration.credentialId(), reason);
    }
    deleteEphemeralKey(registration.credentialId());
    log.debug("authentik enrollment {} completed for credential {}", enrollmentId, registration.credentialId());
    return CredentialRegistrationResult.success(registration.credentialId());
  }

  @Override
  public ConnectivityStatus checkConnectivity() {
    return api.checkConnectivity();
  }

  @Override
  public String getIdPId() {
    return instanceId;
  }

  /** No default: the plugin learns the request-derived RP ID from authentik's {@code begin} response. */
  @Override
  public Optional<String> getDefaultRelyingPartyId() {
    return Optional.empty();
  }

  private static Optional<String> eligibilityProblem(Optional<User> user, String username) {
    if (user.isEmpty()) {
      return Optional.of(
          "authentik user " + username + " not found (or not visible to the connector's service account)");
    }
    if (!user.get().active()) {
      return Optional.of("authentik user " + username + " is inactive");
    }
    return Optional.empty();
  }

  private static String enrollmentId(CredentialRegistration registration) {
    var value = registration.context() == null ? null : registration.context().get(CONTEXT_ENROLLMENT_ID);
    if (value == null || value.toString().isBlank()) {
      throw new IdPProcessingException(
          "Registration context for " + registration.credentialId() + " has no " + CONTEXT_ENROLLMENT_ID);
    }
    return value.toString();
  }

  private String ephemeralKey(String credentialId) {
    try {
      var value = secretsService.getSecret(credentialId);
      if (value == null || value.isBlank()) {
        throw new IdPProcessingException("Ephemeral key for " + credentialId + " not found");
      }
      return value;
    } catch (IdPProcessingException e) {
      throw e;
    } catch (RuntimeException e) {
      throw new IdPProcessingException(
          "Ephemeral key for " + credentialId + " not found — it may have expired or was already consumed",
          e);
    }
  }

  private void deleteEphemeralKey(String credentialId) {
    try {
      secretsService.deleteSecret(credentialId);
    } catch (RuntimeException e) {
      log.warn("Failed to delete secret {}; check the secret store expiry policy", credentialId, e);
    }
  }
}
