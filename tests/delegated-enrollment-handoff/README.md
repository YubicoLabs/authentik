# Test delegated WebAuthn enrollment

Delegated enrollment lets an authorized administrator or service enroll a security
key for another user. The user can then sign in with that key. These user acceptance
tests (UATs) check that journey against authentik: request credential creation
options, create a credential, submit it to the enrollment API, and sign in as the
intended user in a new browser session.

There are two browser UATs:

| UAT | Purpose | What you need to do |
| --- | --- | --- |
| **Fully virtual UAT** | Automatically verify enrollment, three sign-in journeys, and selected failure and recovery cases. Chrome simulates the security key; authentik is real. | Set up a test server and run the commands in this guide. No physical key or browser interaction is required. |
| **YubiKey-in-the-loop UAT** | Demonstrate the happy path with a real key: enroll for an employee, then sign in with the newly enrolled credential. | Use a dedicated test YubiKey and respond to the browser's account, PIN and touch prompts. |

Neither browser UAT needs the FIDO Connector, a Yubico service account or the
YubiID app. The test runner acts as the enrollment client. These tests verify
authentik's API and sign-in behavior; testing the connector and delivery services
is a separate integration journey.

## Choose a UAT

### Fully virtual: automated journey and failure checks

The virtual UAT uses Playwright to control Chrome and a software authenticator.
It creates test accounts and a service account with permission to enroll for those
users. Credential creation and signing happen in the virtual authenticator;
authentik verifies the responses, stores the credentials and creates the user sessions.

It verifies these journeys:

| Journey | Expected result |
| --- | --- |
| Enroll for an authorized employee | The enrollment API creates a credential for the intended employee. |
| Sign in with a username and security key | The employee enters a username and uses the enrolled credential without a password. |
| Sign in with a password and security key | The employee enters a password and uses the enrolled credential as a second factor. |
| Sign in with a discoverable passkey | The credential identifies the employee, who signs in without first entering a username. |
| Attempt enrollment for a user outside the caller's permissions | Authentik denies the request. |
| Sign in without the required user verification | Authentik rejects the assertion when it lacks the required verification, such as a PIN check. |
| Start multiple enrollments and complete them in a different order | Each attempt retains its own challenge and result; a response for another attempt is rejected. |
| Submit the same completed enrollment again | Authentik returns the original device without creating a duplicate. |
| Cancel one of several attempts | The cancelled attempt cannot complete; the other attempt remains usable. |

The setup checks also verify rollback after failed fixture creation and cleanup of
the accounts and configuration created by the test. If you create a new instance,
the guide additionally checks initial onboarding and rejection of enrollment
without an Enterprise license.

Start with [Before you begin](#before-you-begin), then choose either
[Test an existing licensed server](#test-an-existing-licensed-server) or
[Test a new instance](#test-a-new-instance). These are two setup options for the
same virtual UAT.

### YubiKey in the loop: happy-path demonstration

This UAT uses a real YubiKey instead of a virtual authenticator. It demonstrates
one discoverable-passkey journey:

1. The operator prepares a separate employee account and starts delegated enrollment.
2. The operator clicks **Create credential on test key**, selects the security key,
   enters its existing PIN in the browser dialog and touches the key.
3. The runner submits the registration response to authentik's enrollment API.
4. The employee signs in in a fresh browser window, selects the displayed test
   account and uses the same key.
5. The runner verifies that authentik created a session for the intended employee.

Enrollment and sign-in are separate ceremonies, so expect a PIN/touch interaction
for each. This UAT demonstrates successful hardware enrollment and authentication;
it does not repeat the virtual suite's failure cases.

Use a dedicated FIDO2-capable test YubiKey with an existing PIN. Disconnect other
keys, including your everyday key. The runner does not reset keys, change PINs,
delete credentials or read the hardware serial number. This standalone runner passed enrollment and fresh sign-in with a real YubiKey
on macOS using Chrome 158.0.8127.89 on December 2, 2026. Windows with Edge has
not yet been qualified.

Both runners are included in this standalone package. Configure a server with one
of the procedures below, then follow [Run the YubiKey UAT](#run-the-yubikey-uat).
The virtual and physical runners create separate accounts and keep separate reports.

See [VALIDATION.md](VALIDATION.md) for test results, known limits and AI assistance.
See [ACCEPTANCE.md](ACCEPTANCE.md) for the evidence required from each test type.
[REQUIREMENTS.json](REQUIREMENTS.json) maps checks to requirements and identifies
additional security and lifecycle cases covered by authentik's native tests.

## Before you begin

Run commands from this package directory. You need:

- Docker with Compose, Python 3, Node.js and npm. The tested host is macOS ARM64
  with Node.js 25.2.1. Other host platforms need separate validation.
- Access to the npm registry and Playwright browser downloads.
- A local server image built from upstream revision
  `f160496331400abac4ce0a4bec87669632dbac2f`.
- An isolated test server. Fixture setup uses privileged Docker access to create
  accounts; enrollment and login use the normal API and browser interfaces.
- A valid Enterprise license for successful runtime enrollment. A new database
  has a new Install ID and needs its own license.

Use a development instance, not production. Keep license files outside the package.
The test stores its API token in a private fixture file inside the selected server.

### Check the setup utility

To check the setup guards before connecting to Docker, run:

```sh
python3 -m unittest -v test_setup.py test_export.py
```

The setup tests simulate Docker inspection. The package test verifies that both
runners and their imports are included. Neither starts containers or validates enrollment.

### Server image

The tested ARM64 image is
`sha256:806927584ab4c23d7b2308dc8a1eb8d6af7d03ef3a0a10e002fb503ff8bbca5f`.
It came from upstream Actions run `46501495364`, artifact `15419701808`.
The artifact ZIP SHA-256 is
`3ce2586bdaa8d51e0f5ebbdc3ddb6a13da366757543f073a141d93b10380f17a`.

CI artifacts expire. If the artifact is unavailable, build the pinned revision
using [authentik's development instructions](https://docs.goauthentik.io/developer-docs/)
and record the image used. Validate each new image or architecture before sharing
its results. The setup command rejects an image with a different revision label.

## Test an existing licensed server

This procedure creates a clean client and new test accounts on an existing server.
It does not test installation or licensing. Start the server first. It must expose
port 9000 through a loopback-only host port and have no replacement-source mounts.

1. Select the server. Replace `SERVER_CONTAINER` with its container name and
   `HOST_PORT` with its published port:

   ```sh
   python3 setup.py attach --server SERVER_CONTAINER --port HOST_PORT
   ```

2. Install the locked dependencies and browser in this package's state directory:

   ```sh
   npm ci --ignore-scripts
   export PLAYWRIGHT_BROWSERS_PATH="$PWD/.state/browsers"
   npx --no-install playwright install chromium --only-shell
   ```

3. Verify setup rollback, then create scoped test accounts:

   ```sh
   node fixtures.mjs test-rollback
   node fixtures.mjs create
   ```

   The rollback check injects a missing policy into the fixture script and verifies
   that no test rows or directory remain. It does not change server policies.

4. Choose a UAT. To run the fully virtual suite:

   ```sh
   node browser.mjs browser
   ```

   A zero exit code means all three users signed in through fresh browser sessions
   and the denied-access and completion-replay checks passed. Results are in `.state/browser-result.json`.

   To use a real key instead, follow [Run the YubiKey UAT](#run-the-yubikey-uat).
   You can also run both UATs; each uses separate accounts.

5. [Clean up the virtual test accounts and downloads](#clean-up). Preserve the
   physical account and journal if you ran the YubiKey UAT.

The package does not start or stop an attached server. Restore its previous
running or stopped state when you finish.

## Test a new instance

This procedure creates a new database. Without a license for its Install ID, you
can test onboarding and unlicensed rejection, but not successful enrollment.

1. Prepare the project. Replace `IMAGE_ID_OR_TAG` with the loaded server image.
   Choose an unused port and a new project name beginning with `uat-`:

   ```sh
   python3 setup.py fresh --image IMAGE_ID_OR_TAG --project uat-enrollment-review --port 19070
   ```

   Setup rejects existing project resources, name collisions and occupied ports.
   It creates `.state/config.json` and a private environment file without starting
   containers. Do not overwrite `.state` after a failed run.

2. Install dependencies and the browser:

   ```sh
   npm ci --ignore-scripts
   export PLAYWRIGHT_BROWSERS_PATH="$PWD/.state/browsers"
   npx --no-install playwright install chromium --only-shell
   ```

3. Validate the configuration and start the instance:

   ```sh
   docker compose --env-file .state/instance.env -f .state/compose.json config --quiet
   docker compose --env-file .state/instance.env -f .state/compose.json up -d
   ```

4. Complete onboarding and test the license boundary:

   ```sh
   node browser.mjs onboard
   node license-negative.mjs
   python3 license.py
   ```

   Onboarding creates an administrator session and scoped fixtures. The generated
   administrator password stays in private `.state/bootstrap-admin.json`. The
   negative test verifies that begin is rejected without creating an enrollment
   and that authorized inspection works. `license.py` prints the Install ID.

5. To test successful enrollment, obtain a development license for that Install ID.
   Save it in a private file outside the package, then install it:

   ```sh
   python3 license.py --file /absolute/path/to/private-license-file
   ```

   Then run `node browser.mjs browser` for the virtual suite or follow
   [Run the YubiKey UAT](#run-the-yubikey-uat).

   The installer validates the license through authentik's serializer. Without a
   valid license, record positive enrollment as blocked. Do not copy an Install ID,
   clone a licensed database or bypass license validation. Do not rerun
   `license-negative.mjs` after installing the license.

6. [Clean up](#clean-up). Preserve the database if you need to reuse its license.

## Run the YubiKey UAT

Complete server setup above first. Successful enrollment requires the selected
server's Enterprise license. Install Chrome on macOS or Edge on Windows; the
physical runner uses that installed browser. Windows remains unqualified.

1. Prepare a separate physical-test account. This command does not access hardware:

   ```sh
   node physical.mjs prepare
   ```

   Record the displayed account name. Run preparation only once per package state.
   The journal prevents a second preparation from replacing the account.

2. Connect only a dedicated FIDO2-capable test YubiKey with an existing PIN.
   Disconnect your everyday key and all other keys. Then run:

   ```sh
   node physical.mjs enroll --test-key-only
   ```

   The flag confirms that you isolated the test key; Chrome cannot enforce a
   serial-number allowlist. The runner opens an enrollment window.

3. Click **Create credential on test key**. Choose **Security key**, enter the
   existing PIN only in the browser or operating-system dialog, and touch the key.
   Cancel if asked to set a PIN. Do not reset the key.

4. After enrollment, the runner opens a fresh sign-in window. If no prompt appears,
   click the username field and choose **Passkey on another device** or **Security
   key**. Select the test account recorded in step 1, enter its PIN and touch the key.

5. Confirm that the terminal prints `PASS: PHYSICAL KEY`. The runner checks the
   signed response and intended user session. Read `.state/physical-result.json`.
   Keep `.state/physical-journal.json` private and preserve the test account.

Each browser interaction has a four-minute runner timeout. The authentik stage
separately controls challenge validity. If enrollment completed but sign-in was
interrupted, reconnect only the test key and retry sign-in without creating another
credential:

```sh
node physical.mjs login --test-key-only
```

For any earlier failure, inspect the journal's `phase` and the
`physical-enrollment-started.json` marker before proceeding. The marker prevents
concurrent enrollment commands from opening two creation windows. Do not remove
the marker or journal or rerun preparation to bypass a guard. The runner retains an
incomplete attempt for diagnosis; it does not automatically repeat key creation.

### Validate the physical runner without hardware

These commands test the same runner with a virtual authenticator and separate
accounts. They do not count as a physical-key pass:

```sh
node --test test_physical.mjs
node test_physical_journey.mjs
```

The CLI tests check that hardware commands require explicit confirmation and reject
ambiguous options. The smoke journey verifies enrollment, fresh login, repeated-operation and concurrent-enrollment guards, and
two login-only attempts against real authentik. Its private journal preserves the virtual key
and signature counter between processes. Reports start with `physical-runner-smoke`; the
smoke cleanup runs when the test finishes and does not remove physical-test
accounts or journals. Run this check once per package state; use a new export and
setup for another run.

## Read the results

| File in `.state` | Result |
| --- | --- |
| `physical-result.json` | Physical-key enrollment and fresh login |
| `physical-login-result.json` | Authentication-only retry using the enrolled key |
| `physical-runner-smoke-result.json` | Software-only execution of the physical runner; not hardware evidence |
| `browser-result.json` | Login, denied access, user verification, isolation, replay and cancellation checks |
| `onboarding-result.json` | Fresh-instance setup and administrator session |
| `license-negative-result.json` | Actual unlicensed rejection and authorized inspection |
| `rollback-result.json` | No owned rows or directory after failed fixture setup |
| `cleanup-result.json` | Removal of owned accounts, managed role, flows and stages |
| `failure-result.json` | Failed phase and diagnostic context |

Keep the package's `MANIFEST.json`, test reports, commands and exit codes together.
Record the host platform and server image. Virtual reports do not establish a
physical-key pass. Neither browser UAT establishes that the native suite, upgrade
tests, connector or live services passed.

Each successful login must make one browser credential request and submit one
signed response. Chrome can emit several CDP device events for a single ceremony;
the report records those events separately.

## Troubleshoot

| Symptom | Action |
| --- | --- |
| Image, port or source-mount check fails | Correct the selected target before creating fixtures. |
| Begin reports “Enterprise is required” | Check the instance's Enterprise license. |
| An authorized operation returns HTTP 403 | Check model permissions and target/stage grants. Do not grant superuser access to make a test pass. |
| Setup times out | Preserve `failure-result.json`. Check its phase, pathname, input names and failed HTTP paths/statuses. |
| Fixture creation fails | Read the command error. Setup rolls back its database changes and removes its test directory. |
| Setup refuses existing state | Inspect the previous run and its resources before choosing a new directory. A new client directory does not clean up the previous run. |

Onboarding diagnostics exclude query strings, input values and response bodies.
Do not put raw tokens, license values or private keys in a report. Investigate a
failed assertion before changing the expected result.

## Clean up

1. If fixture creation succeeded, save the reports and remove this run's fixtures,
   even if a browser test failed:

   ```sh
   node fixtures.mjs cleanup
   ```

   Cleanup checks ownership before deleting the recorded accounts, token, managed
   role, flows and stages. It preserves physical-test accounts, unrelated fixtures and server volumes.

2. For a fresh instance, stop its project when idle:

   ```sh
   docker compose --env-file .state/instance.env -f .state/compose.json stop
   ```

   If you are retiring that instance, remove its containers and volumes with
   `docker compose --env-file .state/instance.env -f .state/compose.json down -v`.
   This deletes its Install ID. Do not use it on a retained licensed instance or one containing physical-test accounts you want to keep.

3. Remove this package's `node_modules` and `.state/browsers` downloads. Retain only
   the required reports and private configuration, including the physical journal. Never use global Docker prune
   commands to clean up this test.
