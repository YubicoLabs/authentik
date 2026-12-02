# Testing this handoff

Read README.md, ACCEPTANCE.md and REQUIREMENTS.json first. Upstream implementation
and maintainer-approved policy are authoritative. This package supplies tests;
it does not authorize changing authentik policy or implementation to make tests pass.

- Run only against the explicitly selected disposable/test server. Never access
  physical keys without current human confirmation. Physical runs are optional.
- Exercise actual registration verification, authorization, persistence and login.
  Virtual credentials are allowed; fabricated authentik success is not.
- Native unit-test license fixtures are distinct from runtime licenses. Never
  bypass runtime licensing, alter an Install ID or copy a licensed database to
  claim fresh-server qualification.
- Use fresh employee contexts and scoped service accounts. Keep bootstrap access
  out of browser sessions. Never print tokens, licenses, passwords or key material.
- Diagnose failures before modifying an oracle. A changed test must still catch
  the original failure and enforce the documented requirement.
- Record tested source/package hash, prerequisites, commands, observed results,
  skips and cleanup. Reading a test is not executing it; a timeout is not a pass.
- Distinguish clean-client validation against an existing licensed server from
  fresh-server qualification. Record prior server state; restore it afterward.
- Clean only manifest-owned temporary resources. Preserve pre-existing data,
  physical credentials and licenses. Do not use global prune or destructive reset.
- Do not push, post, publish or contact others. Report findings for human review.
