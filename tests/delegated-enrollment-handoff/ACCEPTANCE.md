# Acceptance criteria

The package passes when an independent executor follows the guide from a clean
client directory, runs the required checks, and removes its disposable virtual
resources. Physical-test accounts, credentials and journals are retained for
operator review and login-only recovery; record their location and disposition. The executor records failures and reports any changes needed to complete the instructions.

## Browser UATs

The fully virtual UAT checks enrollment, three sign-in journeys, and the failure
cases listed below. The separate YubiKey-in-the-loop UAT demonstrates the happy
path: create a credential on a dedicated key through delegated enrollment, then
use it to sign in as the intended employee in a fresh browser session. Record
physical evidence separately; virtual results do not prove hardware interaction.

The standalone package contains both runners. Follow README.md for setup, execution
and recovery. The physical runner's `--virtual` smoke test validates its orchestration,
but requires a separate physical-key run to establish hardware acceptance.

## Virtual UAT setup options

| Mode | Required result | Prerequisite |
| --- | --- | --- |
| Existing server | Scoped fixture setup, fresh employee login, denied access, completion replay and owned-resource cleanup | A declared test server with a valid license |
| Fresh server | New database, browser onboarding, administrator session and unlicensed rejection without a persisted enrollment | A pinned server image and unused project/port |
| Fresh licensed server | Enrollment and fresh employee login after onboarding | A valid license for the new Install ID |

A clean client run uses no pre-existing dependencies, browser profile, test account
or credential. It does not establish that a new server or database was tested.
Record these modes separately.

## Expected behavior

[REQUIREMENTS.json](REQUIREMENTS.json) maps each journey to its source, test command,
expected result and prohibited side effects. For the browser checks:

- Setup creates a non-superuser caller with scoped target and stage permissions.
- Authentik verifies the registration response and creates the intended user's device.
- A fresh browser session submits a signed response and signs in as that user.
- Denied targets cannot enroll. A login without required user verification fails.
- Attempts keep their own challenges and results when completed out of order.
- Identical completion replay returns the original device. This does not simulate
  a lost response or a connector restart.
- Cancelling one attempt does not cancel another or create a credential.
- Failed fixture setup rolls back its rows and directory. Cleanup removes only
  the resources owned by the run.

## Record evidence

Keep the package manifest, tested revision, server image, platform, commands,
exit codes and reports together. Mark each case as passed, failed, blocked or
not run. If a case has several test layers, record each layer separately.
A successful same-user browser test does not establish cross-user or concurrency
coverage. If a package change follows a failure, rerun the affected checks.

## Additional qualification

The browser runner supplements authentik's native Django/PostgreSQL tests for
protected accounts, permission changes, invalid proofs, credential policies,
concurrency, deadlines, licensing and retention. Referencing a native test does
not mean it was executed. The existing-install upgrade regression still needs
reconciliation with the Enterprise migration graph.

Physical-key browser testing has separate results within this package. Connector
testing uses a separate harness and evidence. Physical testing requires current operator confirmation. Connector
testing requires an approved artifact bundle. Neither is a prerequisite for
running this package's automated browser checks.

Customer rollout, FIPS assessment and live-service qualification require their
own acceptance criteria. A passing browser test does not establish those results.
