# Validation

Tested December 2, 2026 against authentik revision
`f160496331400abac4ce0a4bec87669632dbac2f` on macOS ARM64 with Node.js 25.2.1.
The server used a valid Enterprise development license.

| Check | Result |
| --- | --- |
| Setup and standalone dependency checks | 8 passed |
| Hardware-command safety checks | 4 passed |
| Virtual enrollment and login | Passed for username-first passwordless, password plus security key, and discoverable passkey flows |
| Authorization and enrollment lifecycle | Denied targets, required user verification, challenge isolation, out-of-order completion, identical completion replay and cancellation passed |
| Physical runner with a virtual key | Enrollment and two login-only processes passed with one signed response each; repeated and concurrent enrollment commands were refused |
| Real YubiKey | Enrollment and fresh intended-user sign-in passed with one signed response, using Chrome 158.0.8127.89 |
| Fresh installation | An independent executor followed the guide and passed onboarding, unlicensed rejection, authorized inspection and cleanup |

Virtual browser checks used Playwright Chromium 149.0.7827.55. The real-key run
used a dedicated test key and the operator completed Chrome's PIN/touch prompts.
It did not use the FIDO Connector or Yubico delivery services.

## Limits

- Windows has not been tested.
- One early onboarding run timed out without enough diagnostics to identify the
  cause. Later fresh runs passed. The timeout remains unexplained; subsequent
  failures record the onboarding phase and failed HTTP paths.
- Fresh-instance checks did not include successful enrollment because the new
  Install ID had no license. Positive enrollment used an existing licensed instance.
- Native test references in REQUIREMENTS.json identify relevant upstream coverage;
  this package's results do not establish a native-suite or upgrade-test pass.
- Connector recovery, live delivery services and FIPS qualification require
  separate tests. Completion replay does not simulate response loss or restart.

## AI assistance

OpenAI Codex assisted with implementation, test development, documentation and
automated validation of this handoff.
