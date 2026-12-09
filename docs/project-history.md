# WebSSH Project History

> This history ends at v3.4.2 and is no longer updated. Later releases are
> described in the [GitHub releases](https://github.com/bifrost0x/webssh/releases)
> and their notes in [releases/](releases/).

This retrospective explains what shipped and why the documented changes mattered.
It is reconstructed from public releases, PR descriptions, issue links and Git ancestry,
not from an original project plan. Reconstruction date: **2026-10-03**.

## Reading the evidence

- **Delivered:** the published tag contains the implementation's merge commit.
- **Documented reason:** a source explicitly describes the problem, root cause or goal.
- **Retrospective lesson:** an interpretation for future planning, not a claim about a
  decision that was documented at the time.
- Historical validation is evidence reported in the linked items, not tests rerun today.
  A historical release does not prove acceptance on every operator's real environment.

Release dates below are GitHub publication dates. They are not reconstructed deadlines.
Backfilled milestone creation/closure metadata must reflect the actual backfill operation.

## Before the first official release

The available Git history starts on **2026-01-23** with
[`2fcd38a`](https://github.com/bifrost0x/webssh/commit/2fcd38ad12cc1cf6d36563aace320ecb8a94e040).
The initial commit mentions `v1.0.0`, but that message is not a published GitHub Release.
The first official published release is **v1.0.0 on 2026-07-23**.

Early work already mixed security fixes, dependency updates and usability:
[#5](https://github.com/bifrost0x/webssh/pull/5) hardened logging, passwords, profiles and
network controls; [#20](https://github.com/bifrost0x/webssh/pull/20) addressed SSRF, login
timing, upload limits and a Socket.IO dependency issue;
[#36](https://github.com/bifrost0x/webssh/pull/36) added persistent tmux, replay and scrollback.
These belong to the first official release baseline, not invented pre-1.0 release milestones.

## Published release stages

| Release / published | Delivered outcome | Documented problem or purpose | Verified merged PRs first shipped here |
|---|---|---|---:|
| [v1.0.0](https://github.com/bifrost0x/webssh/releases/tag/v1.0.0) / 2026-07-23 | Multi-user terminal/SFTP workspace, tmux, keys, profiles and Docker deployment | Give homelabs and small teams browser access without an external service | 35 |
| [v1.1.0](https://github.com/bifrost0x/webssh/releases/tag/v1.1.0) / 2026-08-03 | Native threaded runtime, passkeys/OIDC, bounded operations, trust/isolation, backup/restore and supply-chain gates | [#60](https://github.com/bifrost0x/webssh/pull/60): the old dependency/runtime set constrained security updates and failure boundaries needed hardening; [#71](https://github.com/bifrost0x/webssh/pull/71): recoverable native admin backup/restore | 10 |
| [v1.2.0](https://github.com/bifrost0x/webssh/releases/tag/v1.2.0) / 2026-08-11 | Active-session Linux telemetry, SFTP, diagnostics, host groups/favorites and navigation | Keep server administration in one focused session workspace; [#81](https://github.com/bifrost0x/webssh/pull/81) addresses the navigation requests [#75](https://github.com/bifrost0x/webssh/issues/75), [#76](https://github.com/bifrost0x/webssh/issues/76), [#77](https://github.com/bifrost0x/webssh/issues/77) | 13 |
| [v1.3.0](https://github.com/bifrost0x/webssh/releases/tag/v1.3.0) / 2026-08-12 | Safe active-session command insertion, host ordering and in-place key replacement | Make recurring administration faster and saved connections more predictable; [#94](https://github.com/bifrost0x/webssh/pull/94), [#96](https://github.com/bifrost0x/webssh/pull/96), [#97](https://github.com/bifrost0x/webssh/pull/97) | 6 |
| [v2.0.0](https://github.com/bifrost0x/webssh/releases/tag/v2.0.0) / 2026-08-21 | Responsive workspace and Security/Admin Centers; TOTP, LDAP/OIDC and action-bound assurance | [#124](https://github.com/bifrost0x/webssh/pull/124): protected changes need assurance appropriate to the account and sensitive action; contextual tools must follow the active session | 16 |
| [v2.1.0](https://github.com/bifrost0x/webssh/releases/tag/v2.1.0) / 2026-08-24 | Opt-in encrypted SMB sources and cross-source transfers, versioned Wiki, SFTP/theme/login fixes | [#140](https://github.com/bifrost0x/webssh/pull/140): extend the file workspace without weakening ownership, target allowlisting and mutation boundaries; [#132](https://github.com/bifrost0x/webssh/pull/132), [#136](https://github.com/bifrost0x/webssh/pull/136): correct post-2.0 regressions | 9 |
| [v2.2.0](https://github.com/bifrost0x/webssh/releases/tag/v2.2.0) / 2026-08-30 | Terminal-first mobile/tablet UI, managed GitHub authentication, unified management, MFA/file hardening | [#163](https://github.com/bifrost0x/webssh/issues/163)/[#164](https://github.com/bifrost0x/webssh/pull/164): Android touch scrolling was unusable; [#154](https://github.com/bifrost0x/webssh/issues/154)/[#158](https://github.com/bifrost0x/webssh/pull/158): consolidate management workspaces | 15 |
| [v2.2.1](https://github.com/bifrost0x/webssh/releases/tag/v2.2.1) / 2026-08-30 | Focused normal-history scrolling correction and direct mobile session tools | [#165](https://github.com/bifrost0x/webssh/pull/165): synthetic wheel events passed a unit check but did not trigger actual browser scrollback | 1 |
| [v2.3.0](https://github.com/bifrost0x/webssh/releases/tag/v2.3.0) / 2026-09-11 | Session-duration controls, verified OIDC linking, mobile/copy/notes/transfer fixes and security remediation | [#202](https://github.com/bifrost0x/webssh/pull/202): validated repository security findings; [#208](https://github.com/bifrost0x/webssh/issues/208)/[#209](https://github.com/bifrost0x/webssh/pull/209): linking friction without weakening stable issuer/subject binding; [#210](https://github.com/bifrost0x/webssh/issues/210)/[#211](https://github.com/bifrost0x/webssh/pull/211): mobile input regression remained | 27 |
| [v2.4.0](https://github.com/bifrost0x/webssh/releases/tag/v2.4.0) / 2026-09-21 | High-output multi-session rendering/recovery, terminal/files sync, hardened remote work and native-image release gates | [#221](https://github.com/bifrost0x/webssh/pull/221): hidden-pane rendering delayed ACKs and caused reconnect loops; [#223](https://github.com/bifrost0x/webssh/pull/223)-[#226](https://github.com/bifrost0x/webssh/pull/226): verify immutable image candidates without breaking deployment compatibility | 16 |
| [v2.5.0](https://github.com/bifrost0x/webssh/releases/tag/v2.5.0) / 2026-10-05 | Optional gateways and everyday workspace continuity | [#238](https://github.com/bifrost0x/webssh/pull/238): optional Warpgate; #231/#233/#242: workspace and connection usability; #234-#236/#239/#241: terminal correctness; #251: background loading; #252: dependency updates | 17 |
| [v2.6.0](https://github.com/bifrost0x/webssh/releases/tag/v2.6.0) / 2026-10-23 | Trusted SSH workspaces, reviewable server/file actions, windows and local fonts | #258: subfolder proxy fix; #271/#273: workspace redesign; #279: Nerd Fonts; #280: host trust/context and server operations; #284/#286: file creation/chmod/review; #287: stable action menus | 24 |
| [v2.7.0](https://github.com/bifrost0x/webssh/releases/tag/v2.7.0) / 2026-11-04 | SSH PAM MFA, tmux navigation, file/command UX, theme-aware branding, security hardening and Apache 2.0 | #304: server MFA; #300/#302: explicit tmux sync; #295/#296: storage and backup boundaries; #298/#299: distribution notices; #309: release documentation | 16 |
| [v3.0.0](https://github.com/bifrost0x/webssh/releases/tag/v3.0.0) / 2026-11-08 | Version 3 workspaces, status-first overview, automation, saved credentials and tour | #311: version 3; #313: listed private networks; #315: HTTPS behind TLS proxies; #316: README captures; #310: 2.7 record | 5 |
| [v3.1.0](https://github.com/bifrost0x/webssh/releases/tag/v3.1.0) / 2026-11-14 | SOCKS5 proxy routes, automation through jump hosts, browser login management, workspace presets and hardening | #336/#337: SOCKS5 routes (#334); #319/#320/#321: automation; #332/#333/#335: overview, presets and access transparency; #328: version display (#327); #324-#326: dependencies | 18 |
| [v3.2.0](https://github.com/bifrost0x/webssh/releases/tag/v3.2.0) / 2026-11-15 | Unraid template, read-only application code, custom-UID recovery volumes and jump host management | #346: Unraid template and read-only `/app`; #345: recovery volume placeholder; #343: jump host button; #341/#342/#344: image retention, attribution checks, lightweight tags | 8 |
| [v3.3.0](https://github.com/bifrost0x/webssh/releases/tag/v3.3.0) / 2026-11-23 | Optional Herdr integration, password reset from the host, sign-in and session hardening, SFTP and editor fixes and Python 3.15 | #354: Herdr integration; #361: password reset, sign-in hardening and upload conflicts; #360: SFTP paths, editor encoding and transfers; #353: Python 3.15 | 11 |
| [v3.3.1](https://github.com/bifrost0x/webssh/releases/tag/v3.3.1) / 2026-11-28 | Host roles and detected services, sign-in protection settings, authentication and Tailscale SSH hardening; last Python release | #377/#378: host identity probe and roles; #375: authentication and Tailscale SSH hardening; #371/#373: v3.3.0 review findings; #376: unused code removed | 10 |
| [v3.4.0](https://github.com/bifrost0x/webssh/releases/tag/v3.4.0) / 2026-11-29 | Server written in Go with a verified migration of the 3.3 data, `FROM scratch` image and one WebSocket per page | #382: the Python server had grown into a Flask, Socket.IO and Gunicorn monolith with a large dependency tree and a 386 MB image | 1 |
| [v3.4.1](https://github.com/bifrost0x/webssh/releases/tag/v3.4.1) / 2026-11-29 | Quick SFTP through the jump host of a saved host, detached terminals end after one day, terminal, file, sign-in and interface fixes | #422: issues collected after 3.4.0 in #404, #389, #401 and #403 | 1 |
| [v3.4.2](https://github.com/bifrost0x/webssh/releases/tag/v3.4.2) / 2026-11-29 | Backup key-material warning, build provenance attestation for published images, CI and dependency checks | #423: make the content of backups clearer and let operators verify where an image was built | 1 |

The 260 PRs in these release stages are assigned by their **first tagged inclusion**,
not by the week in which they merged. The machine-readable
[release history](release-history.json) lists every PR number, tag SHA, release URL,
comparison and verified issue-to-implementation link. Direct commits are covered by the
Git comparisons even though they have no PR to attach to a native milestone.

## v3.4.2 delivery

Published on **2026-11-29** at `f8f5dafebaa1a40822eb19f9619e379f1d2158d6`. The tag first includes
one merged PR after v3.4.1: #423 combines the release. The administration and
`webssh backup create` warn that a backup holds the key material of the stored
secrets; release images, the `-debug` variants and the images of `main` carry a
build provenance attestation; gosec and govulncheck also cover the SMB client
fork, and Dependabot version updates wait seven days. Behaviour, data and
deployment stay as in 3.4.1.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/46286122185) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:e8074b1b5516d3de53f0d246b868093472569219b535f4daf07e3c06f317529f`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.4.2.md) for the changes.

## v3.4.1 delivery

Published on **2026-11-29** at `622c039737640b4e9176a4ba99dec996e6c68e64`. The tag first includes
one merged PR after v3.4.0: #422 combines the 3.4.1 fixes, so the six PRs it
supersedes (#416 to #421) are not counted. Quick SFTP opens a saved host
through its jump host, terminals without an attached browser end after
`SESSION_DETACHED_TIMEOUT_SECONDS` (default one day, `0` keeps the 3.4.0
behaviour), and terminal, file, sign-in and interface issues from #404, #389,
#401 and #403 are fixed. There is no migration step.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/46282528269) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:6b59baaca566be29366fee4500ff0c8d51b443c7f86728b8ff9303dca70d8667`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.4.1.md) for the changed behaviour and the
upgrade notes.

## v3.4.0 delivery

Published on **2026-11-29** at `c86a00d477e4e7a086d6084a3c415700208148c5`. The tag first includes
one merged PR after v3.3.1: #382 replaces the Python server with a server written in Go.
It merged the Go integration branch as a single commit, so the 16 PRs merged into that
branch (#381, #383 to #388, #402, #405, #406 and #408 to #413) are not ancestors of the
tag and are not counted. The first start migrates and verifies the 3.3 data and leaves it
untouched; [Upgrading to 3.4](wiki/Upgrading-to-3.4.md) lists every visible change.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/46264358923) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:75d6a0279a3277a04bb673291cf1c1ce2877b242933fb9a2a9fff54f2f228ce3`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.4.0.md) for the verified delivery and the known risks
of this release.

## v3.3.1 delivery

Published on **2026-11-28** at `b3ffce8417d870ede505688823b5f61fec0df72e`. The tag first includes
10 merged PRs after v3.3.0: the host identity probe (#377) and host roles with service
logos (#378), authentication and Tailscale SSH hardening with sign-in protection settings
(#375), the findings of the v3.3.0 review (#371, #373), less main-thread work (#374),
removal of unused code and shared security checks (#376), tolerant Socket.IO argument
handling (#370), the v3.3.0 record (#369) and the release preparation (#379). It is the
last release of the Python server and the way back from 3.4.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/46167424333) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:ab3133ad32a6525d9b3ff6c31f24f73681e888a3d2b813139199f52a884138ea`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.3.1.md) for changes, upgrade precautions and the
explicit limits of automated acceptance.

## v3.3.0 delivery

Published on **2026-11-23** at `8b7601ea9bddc4fde2c80b1e1ba65b319cf93a2f`. The tag first includes
11 merged PRs after v3.2.0: the optional Herdr integration (#354), sign-in and
deployment hardening with the password reset from the host, the SFTP upload
conflict fix and dependency updates (#361), SFTP path, editor encoding and
transfer fixes (#360), terminal refit and paste confirmation (#359), CSRF
tokens for the whole session (#357), the Python 3.15 runtime (#353), the
digest-pinned Playwright image (#355), the Unraid support links (#350, #356),
the v3.2.0 record (#349) and the release preparation (#368). It resolves issues
#358 and #364.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/45263874128) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:4979ba1bdd1f6856c9363cc54fbf63218d6a258e418db9dcb4a35655eacee20f`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.3.0.md) for changes, upgrade precautions and the
explicit limits of automated acceptance.

## v3.2.0 delivery

Published on **2026-11-15** at `5c5c8edd53ca547d32add20edef5bc3292b526cf`. The tag first includes
8 merged PRs after v3.1.0: the Unraid template, read-only application code and
clearer start-up errors (#346), custom-UID recovery volumes across recreation
(#345), jump host management from route settings (#343), image manifest
retention (#341), attribution checks (#342), lightweight release tags (#344),
the v3.1.0 record (#340) and the release preparation (#348).
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/43699318358) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:c2edfb472515a896db38eddf52b44aafbbb5a31530090be41cfefea4ff486f09`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.2.0.md) for changes, upgrade precautions and the
explicit limits of automated acceptance.

## v3.1.0 delivery

Published on **2026-11-14** at `4eac73cbc319206bce7887e8dba0643a8b0c7ad5`. The tag first includes
18 merged PRs after v3.0.0: SOCKS5 proxy routes (#336, #337, issue #334),
automation through jump hosts, run comparison and restart status (#319-#321),
the task-first overview, presets and access transparency (#332, #333, #335),
the version display (#328, issue #327), support links (#331), dependency and
lock maintenance (#324-#326), documentation and site updates (#317, #318, #329,
#330) and the release preparation (#339).
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/43615783301) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:8714d603a359b7fb9dd210cddf1d8afaaef1b405b4ddfbfc7f3a275bddc13a9f`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.1.0.md) for changes, upgrade precautions and the
explicit limits of automated acceptance.

## v3.0.0 delivery

Published on **2026-11-08** at `c6ecb87c23a1b9369b1534770f248df4a6994933`. The tag first includes
five merged PRs after v2.7.0: #311 delivers version 3, #313 the listed
private-network exception (#312), #315 HTTPS detection behind TLS reverse
proxies without proxy trust, #316 the README captures and #310 the 2.7 record.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/42480130060) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:126bfd4c2a35f9d1f7424060bced4b7ecf88bd701f33f7ec8398ffe66333b178`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.
See [release notes](releases/v3.0.0.md) for changes, upgrade precautions and the
explicit limits of automated acceptance.

## v2.7.0 delivery

Published on **2026-11-04** at `271c5fca33f74ba3ea108ae44549c910f6de7bbb`. The tag first includes
16 merged PRs after v2.6.0, including #290's prior-release documentation and
#309's 2.7 preparation. [Tag CI](https://github.com/bifrost0x/webssh/actions/runs/41798705520) and native image publication passed.
The immutable AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:1a9ac06d0aca3e88bb8f48d0395b8f87e39d33cb2f19be437cca2b8e193aa5d2`.
Both platforms retain SPDX SBOM and SLSA provenance, verified directly in GHCR.

One mobile command-persistence test initially hit its total timeout. Its retry
then encountered leftover test entries. The failed gate passed a targeted rerun
on the unchanged commit, and five local repetitions passed. No persistent runtime
regression was established. See [release notes](releases/v2.7.0.md) for changes,
upgrade precautions and the explicit limits of automated acceptance.

## v2.6.0 delivery and remaining acceptance

The tag contains 24 merged PRs first included after v2.5.0, including #255's
v2.5.0 history documentation. Direct commits remain visible in the comparison.
[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/39916394736) and native image publication passed on `6806b56cafd3445f0abd14ff2aef5b6b3883504b`.
The published AMD64/ARM64 index is `ghcr.io/bifrost0x/webssh@sha256:27bcf7bf013a39243192dccc6ca9078bd7bb610e5e9295fd83ee7cecb1bf0b37`;
SPDX SBOM and SLSA provenance accompany both architectures.

SFTP chmod and server mutations remain default-off and enforce their existing
server-side ownership, capability and review boundaries. Parameterized `argv`
command-set steps introduce an explicit older-version downgrade boundary; see
[upgrade and rollback guidance](wiki/Upgrading-Rollback-and-FAQ.md).
[Release record #289](https://github.com/bifrost0x/webssh/issues/289) separates
publication from the deployment-specific checks in [#288](https://github.com/bifrost0x/webssh/issues/288),
which was closed with remaining unrun checks explicitly documented.
No native-device or real-environment certification is inferred from browser-engine CI.

## v2.5.0 delivery and remaining acceptance

The original 2026-10-03 planning baseline contained 13 merged PRs after v2.4.0.
The published v2.5.0 tag adds #249, #250, #251 and #252, for 17 merged PRs in this release.
PR #253 was superseded by #252 and is not counted as a separately merged PR.

[Tag CI](https://github.com/bifrost0x/webssh/actions/runs/37276528581) and native image publication passed on `07f472691e61eab6554dd6f75cf56fb8333964ba`.
The maintainer authorized publication after the remaining deployment acceptance was
explicitly reported. The then-unrun real Warpgate, deployment canary, upgrade/recovery and
environment-specific checks were recorded in the now-closed historical [#254](https://github.com/bifrost0x/webssh/issues/254).
Release closure does not mark those checks passed.

[#237](https://github.com/bifrost0x/webssh/issues/237) and
[#238](https://github.com/bifrost0x/webssh/pull/238) first ship in v2.5.0, not v2.4.0.
[#245](https://github.com/bifrost0x/webssh/issues/245) was resolved by the reporter's
Warpgate PROXY-protocol configuration; it remains support evidence, not a shipped fix.
[#62](https://github.com/bifrost0x/webssh/issues/62) was converted to a database proposal
discussion and is likewise not counted as delivered implementation.

## Lessons for future planning

These are retrospective recommendations, not invented historical decisions:

1. **Validate observable behavior.** #165 explains why an emitted event was insufficient
   proof of scrolling. Acceptance should check what the user sees, including real devices
   when automated browser coverage cannot reproduce their input stack.
2. **Treat integration and delivery separately.** A merged feature or closed issue can
   precede a versioned release. Keep a separate release gate and record the exact candidate.
3. **Preserve compatibility explicitly.** #225 moved hardening into an opt-in overlay
   after it threatened established deployments. Capacity, identity-provider and rollback
   checks belong in the release record, not an implicit claim that green CI covers everything.
4. **Keep reasons and deferred work visible.** #20 explicitly deferred the large Paramiko
   upgrade; #60 later included Paramiko 5 with broader runtime/security work. Record such
   trade-offs instead of leaving a future reader to infer them from commit order.

## Limits of this reconstruction

No original release deadlines or complete private planning history were available. The
table summarizes documented purposes rather than claiming a pre-existing strategy.
Issue timelines show use of GitHub Projects, but this retrospective does not verify or
change the board's complete structure/status. The manifest preserves the dated native milestone backfill and subsequent release
updates. Check live GitHub metadata before making further assignments.
