package io.yubico.fidoconnector.authentiknative;

/** Supplies credentials without changing the enrollment operation or its owning account. */
interface BearerTokenProvider {
  String token();
}
