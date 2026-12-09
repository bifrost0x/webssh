# WebSSH Roadmap

WebSSH is a self-hosted SSH and file workspace. This roadmap explains the
direction and how proposals become work. It is not a release-date promise or
a replacement for issues, pull requests, and release notes.

## Releases

What each release contains, how to update and how far back an update can be
reverted is in the
[GitHub releases](https://github.com/bifrost0x/webssh/releases) and their
versioned notes under [docs/releases](docs/releases/). This file does not
repeat them. Coming from 3.3, read
[Upgrading from 3.3](docs/wiki/Upgrading-from-3.3.md).

## Product direction

- Keep terminals, files, commands, diagnostics, and notes aligned with the active server.
- Preserve explicit authentication, ownership, host-trust, network-policy and resource boundaries.
- Make the same workspace useful on mobile devices and multi-pane desktops.
- Keep deployment, upgrades, recovery and container publication verifiable and self-hosted.

These themes summarize the existing product and published release history; they do not
add new feature commitments.

## Next: verified feedback and security maintenance

Prioritize reproducible bugs, compatibility feedback and security updates.
Security fixes may take a separate patch path; follow [SECURITY.md](SECURITY.md)
for private vulnerability reporting.

## Later: proposals are not promises

Propose a feature with the
[feature request template](https://github.com/bifrost0x/webssh/issues/new?template=feature_request.md).
Keep exploratory integration and architecture ideas in
[Discussions](https://github.com/bifrost0x/webssh/discussions) until scope and constraints
are reviewed. The PostgreSQL proposal in [#62](https://github.com/bifrost0x/webssh/issues/62),
for example, was converted to a discussion; its closure is not evidence of PostgreSQL support.
An external database alone would not solve process-local SSH state or make multi-worker/HA
deployment supported. Do not promote an idea into a promised release by listing it here.

## Earlier records

These records are kept as they were and are no longer updated:

- [Project history](docs/project-history.md): what shipped up to 3.4.2, documented reasons and lessons.
- [Retrospective mapping](docs/release-history.json): release, pull request and issue membership up to 3.4.2.
- [Planning and release workflow](docs/project-planning.md): how issues, pull requests and milestones fit together.
- [Milestones](https://github.com/bifrost0x/webssh/milestones): native release grouping up to 3.3.0.
