# Planning and Release Workflow

Keep planning small enough to maintain. Use the roadmap for direction, milestones for
release grouping, issues for outcomes, and PRs for implementation evidence.

## What belongs where

| Surface | Question it answers | What to record |
|---|---|---|
| [Roadmap](../ROADMAP.md) | Where are we going and why? | Current release focus, next candidates and explicit non-commitments |
| [Milestone](https://github.com/bifrost0x/webssh/milestones) | Which release should deliver this? | Version, goal, acceptance, blockers and release link |
| Issue | Which problem/outcome needs work? | Benefit, reason for priority, acceptance criteria, dependencies and scope limits |
| Pull request | How was it implemented and verified? | Linked issue, implementation choices, tests, compatibility/security impact and rollout gaps |
| Release-readiness issue | Is the integrated work actually deliverable? | Exact candidate SHA, evidence, canary/upgrade results, publication and image verification |
| GitHub Release | What was actually shipped? | Published tag, user-facing changes, upgrade notes and delivery evidence |

Existing GitHub Projects can remain a work view. They do not need to duplicate release
notes, and a board status must not be interpreted as proof of versioned publication.
This setup does not add or reorganize a Project.

## A minimal working cycle

1. **Capture the reason.** For substantial work, use an issue or a reviewed proposal.
   Write the user problem, expected benefit and acceptance before implementation.
   Small bug/dependency PRs do not require a duplicate issue.
2. **Select one active release scope.** Create a version milestone, such as `v2.5.0`,
   with a short goal and a release-readiness issue. A proposed version is adjustable.
   Do not set a due date unless the maintainer actually commits to it.
3. **Assign accepted work.** Attach the implementation issue and related PR to that
   milestone. Link them with `Fixes #123` only when the PR really resolves the issue.
   Use `Refs #123` for partial work. Keep ownership and existing useful labels explicit.
4. **Review and merge normally.** Required repository checks and human review rules
   still apply. Record material trade-offs, validation environments and any deferred
   acceptance. Planning never bypasses branch protection or security gates.
5. **Validate delivery.** Keep the release-readiness issue open after feature PRs merge.
   Check the exact candidate, required CI, native image scans, relevant real-environment
   acceptance and upgrade/recovery behavior. Link the evidence, not just a checkbox.
   Run the Windows lab before every release: CI has no Windows server, and the
   SFTP write paths must pass against it
   ([Windows lab](../tests/lab/README.md#before-every-release-windows-lab)).
6. **Publish and verify.** Set the release version (the default of the `VERSION` build
   argument in the `Dockerfile`) in the same change as the release notes; the tag build
   refuses a tag that differs from it. Tag the reviewed
   candidate, publish release notes, and verify
   the tag-triggered pipeline, versioned AMD64/ARM64 image and SBOM/provenance. Only then
   close the readiness issue and milestone; move the outcome into completed history.

   Use a lightweight tag on the merged candidate commit, not an annotated tag:

   ```bash
   git tag v3.2.0 <candidate-sha>
   git push origin v3.2.0
   gh release create v3.2.0 --verify-tag --notes-file docs/releases/v3.2.0.md
   ```

   GitHub shows a lightweight tag as verified when its commit is signed, which holds
   for merges made on GitHub. An annotated tag is an object of its own and shows as
   unverified unless the tag itself is signed. Releases are immutable, so a published
   tag cannot be replaced afterwards; v2.7.0 to v3.1.0 carry unsigned annotated tags.

Milestone progress is a count of closed work items, not effort completed or proof that
a version has shipped. A nearly complete milestone with a blocked release gate is still
not a published release. Issues and PRs can both represent the same outcome, so do not
interpret their combined count as distinct features delivered.

## Example: optional Warpgate support

[#237](https://github.com/bifrost0x/webssh/issues/237) states the user's gateway need.
[#238](https://github.com/bifrost0x/webssh/pull/238) implements selector usernames,
interactive authentication and a default-off administration gate. The request is closed
and the PR merged, but neither belongs to v2.4.0 because the tag predates their merge.

The published [v2.5.0 release](https://github.com/bifrost0x/webssh/releases/tag/v2.5.0) includes that implementation and the
related workspace fixes. [#248](https://github.com/bifrost0x/webssh/issues/248) records
the exact candidate, publication and image verification. The maintainer authorized
publication with the reported deployment acceptance still unverified; those checks
were recorded in the now-closed [#254](https://github.com/bifrost0x/webssh/issues/254).
The v2.6.0 deployment acceptance record is [#288](https://github.com/bifrost0x/webssh/issues/288), closed with remaining environment-specific checks explicitly unverified. Publication and operational acceptance are
recorded separately, without repeating implementation PRs or marking unrun checks passed.

## Record decisions and blockers

Use a short dated comment on the relevant issue/PR:

```text
Decision (YYYY-MM-DD): selected/deferred/changed <scope>.
Why: <observed problem, benefit or risk>.
Trade-off: <compatibility, security, maintenance or dependency constraint>.
Acceptance: <observable result and required environment>.
Blocker / next action: <exact dependency, owner and action>.
Evidence: <issue/PR/test run/release link and exact SHA where applicable>.
```

Do not make an unresolved bug disappear by removing its milestone. If work moves, record
the old/new scope and reason. Security vulnerabilities still follow the private reporting
process in [SECURITY.md](../SECURITY.md), not a new public planning issue.

## Release gate checklist

Use the focused [v2.5.0 readiness checklist](https://github.com/bifrost0x/webssh/issues/248)
as the first example. Future checklists should include:

- Confirmed scope/version and explicitly deferred items.
- Final candidate SHA and required CI/review evidence.
- Tests matching the changed risks; separate deployment-specific checks from automated CI.
- Upgrade, backup/restore and rollback results or explicit supported limitations.
- Current native AMD64/ARM64 scans and immutable source/image identity.
- Release notes, tag/release links and final versioned-image/attestation verification.
- New file system paths, network families or programs the release uses: update the
  AppArmor/SELinux checklist in `docs/wiki/Install-in-LXC-Incus-Proxmox.md`.

Do not close a release gate before publication or infer a final-head test from an earlier
PR revision. An accepted operational limitation needs a maintainer decision; required
CI/security gates cannot be silently waived. No automation or automatic merge is added.

## Release history

[release-history.json](release-history.json) maps every published release to
the pull requests and issues it first included, by Git ancestry rather than
by merge date. When a release is published, add its entry with the tag, the
first-included pull requests and the linked issues; do not rewrite earlier
entries. Update the roadmap's current section in a normal documentation pull
request.
