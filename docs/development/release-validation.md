# Release validation

A release is published only after its tag revision passed the gates below.
Its notes in [releases/](../releases/) record the image identity or name the
tag build as its source. The release workflow derives container tags such as
`3.5.0` and `3.5` from the Git tag `v3.5.0`.

Before publication:

- Run CI and native AMD64/ARM64 image acceptance against the final revision.
  Emulated ARM64 checks do not replace native acceptance.
- Rebuild and scan the final image. Since 3.4 it holds no OS packages, but
  the Go standard library, the Go modules and the CA bundle age without a
  code change. Imported backup databases are parsed during verification,
  including upload verification; administrator authorization does not make an
  external archive trustworthy.
- Recheck backup, restore and rollback against that image. Exported credentials
  remain excluded; internal rollback snapshots must preserve recovery state.
- Assess every remaining scanner finding. A release with unresolved findings
  needs an explicit, documented maintainer decision.

Checksums establish archive integrity, not the provenance of an imported backup.
Use backups from controlled, trusted sources. Do not interpret successful
validation as proof that an arbitrary SQLite database is safe to parse.
