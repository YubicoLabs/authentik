import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { server, state, fixtureRoot, docker, verifyRuntime, ready } from "./runtime.mjs";
const mode = process.argv[2];
const smoke = process.argv.includes("--physical-smoke");
assert.ok(!smoke || mode === "cleanup", "--physical-smoke is only for cleanup");
const ownedRoot = smoke ? `${fixtureRoot}-physical-runner-smoke` : fixtureRoot;
assert.ok(["create", "cleanup", "test-rollback"].includes(mode));
await verifyRuntime();
await ready();
if (mode === "create") {
    docker(
        ["exec", "-i", server, "/ak-root/.venv/bin/python", "/manage.py", "shell"],
        `FIXTURE_ROOT=${JSON.stringify(fixtureRoot)}\n` +
            (await readFile(new URL("./fixture.py", import.meta.url), "utf8")),
    );
    console.log("Created fresh scoped fixtures; token remains inside the server.");
} else if (mode === "test-rollback") {
    const source = (await readFile(new URL("./fixture.py", import.meta.url), "utf8")).replace(
        "ExpressionPolicy.objects.get(name='default-authentication-flow-authenticator-validate-stage')",
        "ExpressionPolicy.objects.get(name='handoff-deliberately-missing-policy')",
    );
    docker(
        ["exec", "-i", server, "/ak-root/.venv/bin/python", "/manage.py", "shell"],
        `
from pathlib import Path
from authentik.core.models import User,Token
from authentik.flows.models import Flow,Stage
from authentik.rbac.models import Role
from authentik.policies.expression.models import ExpressionPolicy
scope={'FIXTURE_ROOT':${JSON.stringify(fixtureRoot + "-rollback")}}
try:
    exec(${JSON.stringify(source)},scope)
except ExpressionPolicy.DoesNotExist:
    pass
else:
    raise AssertionError('Missing-policy failure was not reached')
prefix=scope['prefix']
assert not User.objects.filter(username__startswith=prefix+'-').exists()
assert not Token.objects.filter(identifier=prefix).exists()
assert not Flow.objects.filter(slug__startswith=prefix+'-').exists()
assert not Stage.objects.filter(name__startswith=prefix+'-').exists()
assert not Role.objects.filter(pk=scope['managed_role_id']).exists()
assert not Path(scope['FIXTURE_ROOT']).exists()
`,
    );
    await writeFile(
        new URL("rollback-result.json", state),
        JSON.stringify(
            {
                passed: true,
                missingPolicyRollback: true,
                ownedRowsAbsent: true,
                ownedDirectoryAbsent: true,
                completed: new Date().toISOString(),
            },
            null,
            2,
        ) + "\n",
        { mode: 0o600 },
    );
    console.log(
        "PASS: injected missing-policy failure rolled back all owned fixture rows and its directory.",
    );
} else {
    const fixture = JSON.parse(docker(["exec", server, "cat", ownedRoot + "/fixture.json"]));
    assert.match(fixture.prefix, /^handoff-uat-[0-9a-f]{12}$/);
    docker(
        ["exec", "-i", server, "/ak-root/.venv/bin/python", "/manage.py", "shell"],
        `
import shutil
from authentik.core.models import User,Token
from authentik.flows.models import Flow,Stage
from authentik.rbac.models import Role
prefix=${JSON.stringify(fixture.prefix)}
role=Role.objects.filter(pk=${JSON.stringify(fixture.managed_role_id)}).first()
if role:
    assert role.name == ${JSON.stringify(fixture.managed_role_name)}
    assert not role.users.exclude(pk=${JSON.stringify(fixture.caller_id)}).exists()
    assert not role.groups.exists()
Token.objects.filter(identifier=${JSON.stringify(fixture.token_identifier)}).delete()
User.objects.filter(username__startswith=prefix+'-').delete()
if role: role.delete()
Flow.objects.filter(slug__startswith=prefix+'-').delete()
Stage.objects.filter(name__startswith=prefix+'-').delete()
assert not User.objects.filter(username__startswith=prefix+'-').exists()
assert not Flow.objects.filter(slug__startswith=prefix+'-').exists()
assert not Stage.objects.filter(name__startswith=prefix+'-').exists()
assert not Role.objects.filter(pk=${JSON.stringify(fixture.managed_role_id)}).exists()
shutil.rmtree(${JSON.stringify(ownedRoot)})
`,
    );
    await writeFile(
        new URL(smoke ? "physical-runner-smoke-cleanup-result.json" : "cleanup-result.json", state),
        JSON.stringify(
            {
                passed: true,
                ownedUsersAbsent: true,
                ownedRoleAbsent: true,
                ownedFlowsAbsent: true,
                ownedStagesAbsent: true,
                completed: new Date().toISOString(),
            },
            null,
            2,
        ) + "\n",
        { mode: 0o600 },
    );
    console.log(
        "Removed this run’s users, token, managed role, flows, stages and fixture file. Server and unrelated fixtures preserved.",
    );
}
