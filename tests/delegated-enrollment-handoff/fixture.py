"""Disposable native-flow UAT setup; never inserts credential records."""
import json
import os
from pathlib import Path
from secrets import token_hex
import shutil
from django.db import transaction

from authentik.core.apps import Setup
from authentik.core.models import Token, User, UserTypes
from authentik.flows.models import Flow, FlowStageBinding
from authentik.stages.authenticator_validate.models import AuthenticatorValidateStage
from authentik.stages.authenticator_webauthn.models import AuthenticatorWebAuthnStage
from authentik.stages.identification.models import IdentificationStage
from authentik.stages.password import BACKEND_INBUILT
from authentik.stages.password.models import PasswordDevice, PasswordStage
from authentik.stages.user_login.models import UserLoginStage
from authentik.policies.expression.models import ExpressionPolicy
from authentik.policies.models import PolicyBinding

assert Setup.get(), "Complete browser onboarding first"
root = Path(FIXTURE_ROOT)
root.mkdir(mode=0o700, exist_ok=False)
try:
    with transaction.atomic():
        prefix = 'handoff-uat-' + token_hex(6)
        caller = User.objects.create(username=prefix + '-connector', type=UserTypes.SERVICE_ACCOUNT)
        app = 'authentik_stages_authenticator_webauthn'
        enrollment_app = 'authentik_stages_webauthn_enrollment'
        caller.assign_perms_to_managed_role([
            f'{enrollment_app}.view_webauthnenrollment', f'{enrollment_app}.add_webauthnenrollment',
            f'{enrollment_app}.change_webauthnenrollment',
        ])
        managed_role = caller.get_managed_role()
        managed_role_id = str(managed_role.pk)
        token = Token.objects.create(identifier=prefix, user=caller, intent='api', expiring=False)
        control = User.objects.create(username=prefix + '-unauthorized')
        caller.assign_perms_to_managed_role('authentik_core.view_user', control)
        scenarios = []
        for mode in ('identifier-first', 'second-factor', 'discoverable'):
            name = prefix + '-' + mode
            user = User.objects.create(username=name)
            password = token_hex(24)
            PasswordDevice.set_password(user, password)
            caller.assign_perms_to_managed_role('authentik_core.view_user', user)
            caller.assign_perms_to_managed_role('authentik_core.enroll_user_webauthn', user)
            uv = 'discouraged' if mode == 'second-factor' else 'required'
            resident = 'required' if mode == 'discoverable' else 'discouraged'
            stage = AuthenticatorWebAuthnStage.objects.create(
                name=name + "-webauthn", resident_key_requirement=resident, user_verification=uv,
                authenticator_attachment='cross-platform',
            )
            caller.assign_perms_to_managed_role(f'{app}.view_authenticatorwebauthnstage', stage)
            validate = AuthenticatorValidateStage.objects.create(
                name=name + "-validate", device_classes=['webauthn'], not_configured_action='deny',
                webauthn_user_verification=uv,
            )
            identification = IdentificationStage.objects.create(
                name=name + "-identification", user_fields=['username'],
                webauthn_stage=validate if mode == 'discoverable' else None,
            )
            login = UserLoginStage.objects.create(name=name + "-login")
            flow = Flow.objects.create(slug=name, name=name, title='Native enrollment UAT',
                                       designation='authentication', authentication='none')
            stages = [identification]
            if mode == 'second-factor':
                stages.append(PasswordStage.objects.create(name=name + "-password", backends=[BACKEND_INBUILT]))
            # Also validate on the discoverable path so a typed username cannot bypass WebAuthn.
            stages.extend([validate, login])
            for order, entry in enumerate(stages):
                binding = FlowStageBinding.objects.create(target=flow, stage=entry, order=order * 10)
                if mode == 'discoverable' and entry == validate:
                    policy = ExpressionPolicy.objects.get(name='default-authentication-flow-authenticator-validate-stage')
                    PolicyBinding.objects.create(target=binding, policy=policy, order=10, failure_result=True)
            scenarios.append(dict(mode=mode, username=user.username, user=user.pk, password=password,
                                  stage=str(stage.pk), flow=flow.slug, resident=resident, uv=uv))
        data = dict(prefix=prefix, caller_id=caller.pk, managed_role_id=managed_role_id, managed_role_name=managed_role.name, token_identifier=token.identifier, token=token.key, unauthorized_user=control.pk, scenarios=scenarios)
        with os.fdopen(os.open(root/'fixture.json', os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), 'w') as f:
            json.dump(data, f)
except Exception:
    # This invocation exclusively created root above; never remove a pre-existing directory.
    shutil.rmtree(root)
    raise
print('Created isolated native-flow fixtures; credentials retained in private container file.')
