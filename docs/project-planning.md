# Planning and Release Workflow

The [roadmap](../ROADMAP.md) holds the direction, issues hold problems and
outcomes, pull requests hold the implementation and its evidence, and the
release notes say what shipped. Small fixes and dependency updates need no
issue. Security vulnerabilities are reported privately, see
[SECURITY.md](../SECURITY.md).

Merging a pull request does not publish a versioned release.

## Before a release

- Required CI is green on the exact commit that will be tagged, and review
  comments are addressed.
- The last weekly run of `acceptance.yml` passed, or run it by hand.
- The Windows lab passed. CI has no Windows server, and the SFTP write paths
  must work against it
  ([Windows lab](../tests/lab/README.md#before-every-release-windows-lab)).
- Changes to stored data: the upgrade and the way back to the previous
  release are tested, and the release notes name any limit.
- New file system paths, network families or programs the release uses are in
  the AppArmor/SELinux checklist in
  [Install in LXC, Incus and Proxmox](wiki/Install-in-LXC-Incus-Proxmox.md).

Required CI and security gates are not waived. A check that did not run is
named in the release pull request or the notes, not counted as passed.

## Publish and verify

1. Set the release version (the default of the `VERSION` build argument in the
   `Dockerfile`) in the same change as the notes in `docs/releases/`. The tag
   build refuses a tag that differs from it.
2. After the merge, tag the merged commit and publish:

   ```bash
   git tag vX.Y.Z <merged-sha>
   git push origin vX.Y.Z
   gh release create vX.Y.Z --verify-tag --notes-file docs/releases/vX.Y.Z.md
   ```

   Use a lightweight tag, not an annotated one. GitHub shows a lightweight tag
   as verified when its commit is signed, which holds for merges made on
   GitHub. An annotated tag is an object of its own and shows as unverified
   unless the tag itself is signed. Releases are immutable, so a published tag
   cannot be replaced afterwards.
3. Check the tag pipeline, the versioned AMD64 and ARM64 image, its SBOM and
   its provenance.

## Earlier records

[release-history.json](release-history.json) and
[project-history.md](project-history.md) describe the releases up to v3.4.2.
Both are frozen. Later releases are described by their notes in
[releases/](releases/) and on GitHub.
