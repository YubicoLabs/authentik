package io.yubico.fidoconnector.authentiknative;

import org.pf4j.Plugin;

/**
 * PF4J entry point, referenced by the {@code Plugin-Class} manifest attribute. No lifecycle hooks
 * are needed: {@link AuthentikNativeServiceFactory} is discovered as an {@code @Extension}.
 */
public class AuthentikNativePlugin extends Plugin {}
