# LDAP and Active Directory

LDAP authentication is optional and disabled by default. The standard Compose
deployment creates no LDAP volume, mount, helper, route, or background job.
Opt in with `docker-compose.ldap.yml`, which uses the same WebSSH image; no
`.env` file or hand-written secret mount is required. With `LDAP_ENABLED=false`
WebSSH reads no LDAP file and makes no directory connection.

## Security model

- `ldap://` always upgrades with StartTLS before any bind.
- `ldaps://` starts TLS immediately.
- TLS 1.2 is the minimum version.
- Referrals are never followed.
- Plain LDAP authentication and disabled certificate verification are not
  supported.
- A least-privilege service account performs read-only user searches.
- The submitted user password is used only for the final user bind and is never
  stored.
- Usernames are escaped as RFC 4515 filter values.
- Searches are subtree-scoped, limited to two results, and must resolve to
  exactly one entry; a search that matches more than one entry is refused.
- With the safe default `LDAP_AUTO_PROVISION=false`, an administrator links a
  stable directory identity to an existing WebSSH account. Explicit opt-in can
  create a non-admin account only after successful directory authentication;
  username-only trust is never sufficient.
- Linked LDAP users cannot be administrators and cannot fall back to a local
  password or OIDC. After recent directory verification they may enroll local
  Passkey or TOTP second factors and receive second-factor Recovery Codes.
- LDAP sessions are periodically revalidated and fail closed.

Keep at least one unlinked local break-glass administrator.

## Directory information required

Collect these values from the directory administrator:

1. An LDAP server DNS name covered by the server certificate and, optionally,
   a backup server with its own certificate-matching DNS name.
2. `ldap://host:389` with mandatory StartTLS or `ldaps://host:636`.
3. The user search base DN.
4. A read-only bind DN and password.
5. A PEM CA bundle containing the issuer chain needed by WebSSH.
6. A user filter containing exactly one literal `{username}` placeholder.
7. A stable unique-ID attribute: usually `entryUUID` for OpenLDAP or
   `objectGUID` for Active Directory. A binary value such as `objectGUID` is
   keyed by its full bytes. 3.3 read a value that starts with a digit
   followed by a NUL byte as that digit alone, so several directory accounts
   could share one key. A link stored that way keeps working only for the
   directory entry it was recorded for (same DN), and moves to the full
   value at that entry's next sign-in. Any other entry is refused with
   `LDAP_LOGIN_REJECTED` (`ambiguous_subject`) until an administrator
   relinks it. The migration report lists every link whose stored
   key could be such a short form (`True`, `False` or a whole number) under
   the warning `ldap_subject_truncated`; with a numeric attribute such as
   `uidNumber` these entries are expected and need nothing.
8. The directory's real disabled or locked account rule.

DNS and system time must work inside the WebSSH container. Do not use an IP
address when the certificate contains only a DNS name.

For example, use `ldap://ldap.example.com:389` with mandatory StartTLS or
`ldaps://ldap.example.com:636` for TLS from connection start.

## Configure the Compose overlay

Edit `docker-compose.ldap.yml` and fill every empty directory value. Selecting
the overlay enables LDAP; the secret helper below can run first without
starting the WebSSH service. Use the base and LDAP files from the same WebSSH
release or commit.

### Active Directory example

```yaml
services:
  webssh:
    environment:
      LDAP_ENABLED: "true"
      LDAP_AUTO_PROVISION: "false"
      LDAP_PROVIDER_ID: corp-ad
      LDAP_URL: ldaps://dc01.ad.example.com:636
      LDAP_BACKUP_URL: ldaps://dc02.ad.example.com:636
      LDAP_BASE_DN: OU=People,DC=ad,DC=example,DC=com
      LDAP_BIND_DN: CN=svc-webssh,OU=Service Accounts,DC=ad,DC=example,DC=com
      LDAP_USER_FILTER: "(&(objectCategory=person)(objectClass=user)(sAMAccountName={username})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
      LDAP_UNIQUE_ID_ATTRIBUTE: objectGUID
```

The final filter clause excludes disabled AD accounts. If access is restricted
to a group, use a directory-approved `memberOf` rule. Nested group semantics
vary and must be validated by the AD administrator.

`LDAP_BACKUP_URL` is optional and must identify another server for the same
logical directory. It is tried only after the primary endpoint is unavailable.
WebSSH connects to each URL directly, so every endpoint DNS name must match its
own TLS certificate and be trusted by `LDAP_CA_FILE`; a round-robin alias is not
needed. A completed bind that rejects a user's password is authoritative and
is not retried against the other endpoint. Keep the provider ID, base DN, bind
account, filter and stable-ID attribute identical across both endpoints.

### OpenLDAP example

```yaml
services:
  webssh:
    environment:
      LDAP_ENABLED: "true"
      LDAP_AUTO_PROVISION: "false"
      LDAP_PROVIDER_ID: primary-openldap
      LDAP_URL: ldap://ldap.example.com:389
      # LDAP_BACKUP_URL: ldap://ldap-backup.example.com:389
      LDAP_BASE_DN: ou=people,dc=example,dc=com
      LDAP_BIND_DN: cn=svc-webssh,ou=services,dc=example,dc=com
      LDAP_USER_FILTER: "(&(objectClass=inetOrgPerson)(uid={username})(!(pwdAccountLockedTime=*)))"
      LDAP_UNIQUE_ID_ATTRIBUTE: entryUUID
```

Remove or replace the `pwdAccountLockedTime` clause if that operational
attribute is not available.

## Configuration reference

| Variable | Default | Requirement |
|---|---:|---|
| `LDAP_ENABLED` | `false` | Enable the subsystem |
| `LDAP_PROVIDER_ID` | `default` | Stable 1-64 character local provider identifier |
| `LDAP_URL` | empty | Exact `ldap://` or `ldaps://` server URL |
| `LDAP_BACKUP_URL` | empty | Optional second URL for the same directory, tried after transport failure |
| `LDAP_BASE_DN` | empty | User subtree base |
| `LDAP_BIND_DN` | empty | Least-privilege search account DN |
| `LDAP_BIND_PASSWORD_FILE` | `/run/webssh-auth/ldap_bind_password` | Absolute private file path |
| `LDAP_CA_FILE` | `/run/webssh-auth/ldap_ca.pem` | Absolute PEM CA bundle path |
| `LDAP_USER_FILTER` | empty | Exactly one `{username}` placeholder |
| `LDAP_UNIQUE_ID_ATTRIBUTE` | empty | LDAP attribute name or numeric OID |
| `LDAP_CONNECT_TIMEOUT` | `5` | 1-15 seconds |
| `LDAP_OPERATION_TIMEOUT` | `5` | 1-30 seconds |
| `LDAP_SESSION_REVALIDATION_SECONDS` | `300` | 60-3600 seconds |
| `LDAP_LOGIN_RATE_LIMIT` | `5 per minute` | Per-IP login and diagnostic limit |
| `LDAP_AUTO_PROVISION` | `false` | `true` creates a non-admin account at the first successful directory sign-in |

When LDAP is disabled, WebSSH does not read the secret files.

`LDAP_ENABLED=true` is the deployment ceiling. Once the container starts with
a valid directory configuration and LDAP is ready, it is active at once: the
switch under **Settings → Administration → Authentication → Authentication
features** is on by default,
and the local break-glass administrator can switch LDAP off there. If Compose
leaves LDAP disabled, the Admin toggle is locked and cannot create a provider
at runtime.

## Populate the secret volume

The overlay creates `webssh_auth_secrets`. WebSSH mounts it read-only at
`/run/webssh-auth`. The helper service is the only Compose service with write
access; it has no network, runs read-only apart from the volume, drops all
capabilities, and uses `no-new-privileges`.

Set the bind password with a hidden interactive prompt:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  --profile ldap-tools \
  run --rm ldap-tools set-password
```

Install and validate the CA bundle on Linux or macOS:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  --profile ldap-tools \
  run --rm -T ldap-tools install-ca --stdin < company-ca.pem
```

PowerShell:

```powershell
Get-Content -Raw .\company-ca.pem | docker compose `
  -f docker-compose.yml `
  -f docker-compose.ldap.yml `
  --profile ldap-tools `
  run --rm -T ldap-tools install-ca --stdin
```

Check only file presence; contents are never printed:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  --profile ldap-tools \
  run --rm ldap-tools status
```

The helper validates input, caps file sizes, writes atomically, and applies
private permissions. An unusable secret or CA file does not stop WebSSH from
starting: LDAP is shown as not ready in the log and in Administration until the
files are fixed.

## Activate LDAP

1. Confirm every empty overlay value is filled.
2. Populate the bind password and CA.
3. Inspect the effective configuration:

   ```bash
   docker compose \
     -f docker-compose.yml \
     -f docker-compose.ldap.yml \
     config
   ```

4. Start or recreate WebSSH:

   ```bash
   docker compose \
     -f docker-compose.yml \
     -f docker-compose.ldap.yml \
     up -d
   ```

5. Review startup logs:

   ```bash
   docker compose \
     -f docker-compose.yml \
     -f docker-compose.ldap.yml \
     logs webssh
   ```

Invalid URLs, file paths, attribute names and timeouts, and a filter without
exactly one `{username}` placeholder stop startup. An unusable bind-password or
CA file, or a filter the LDAP parser rejects, leaves LDAP not ready instead.
Once readiness succeeds, the login form offers LDAP at once. It is shown while
deployment allowance, readiness and the Admin switch (on by default) are all
true.

For production, apply the production overlay last:

```bash
export WEBSSH_ORIGIN=https://ssh.example.com
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  -f docker-compose.production.yml \
  up -d
```

## Link users

With `LDAP_AUTO_PROVISION=false` (recommended for controlled rollouts):

1. Sign in with the local break-glass administrator.
2. Open **Settings → Administration → Authentication → LDAP directory**.
3. Run **Check connection**. The browser receives only readiness category,
   transport, and provider ID, never secrets.
4. Create the target standard WebSSH account if it does not exist.
5. On the Users tab, select **Link LDAP**.
6. Complete the administrator Step-up prompt, then enter the directory username
   and exact target WebSSH username.
7. Sign out and test sign-in with the directory account. While LDAP is enabled, its
   `LDAP_PROVIDER_ID` is the default **Authentication source** on the login
   form; local sign-in remains selectable.

Start with one non-admin pilot.

For larger directories, `LDAP_AUTO_PROVISION=true` creates a non-admin,
LDAP-managed WebSSH account only after the first successful directory password
bind, and only while an active local break-glass administrator exists.
Automatic provisioning never claims an existing local username, never
creates an administrator, rejects names that collide case-insensitively with
an existing account, contain control characters or are longer than 80
characters, without silently truncating them, and does not automatically delete stored data when a directory
account later disappears. It also rejects names that NFKC normalization changes,
such as full-width or mathematical letters (`ａｌｉｃｅ`), which many directories
match to the plain name and which would look like another account.

The per-name sign-in ceiling also counts per directory entry, so spellings of
a name that the directory matches to the same entry share one ceiling.

Linking stores the stable provider and subject plus the current DN and directory
username. A renamed DN can be updated after successful authentication as long as
the stable ID still matches.

Linking destroys the account's dormant local password and removes an
incompatible OIDC mapping. Existing local MFA factors remain owned by the same
WebSSH account and can protect LDAP primary login. The link operation revokes
the target account's active access so the new identity boundary applies on its
next login.

## LDAP with optional MFA

LDAP proves the primary credential only. If the WebSSH account has not enabled
MFA, successful directory verification completes login as before. If the user
has enabled MFA, WebSSH creates a short-lived pending transaction and offers
the account's active Passkey, TOTP, and Recovery methods. The LDAP password is
discarded after the bind and is never stored for the second step.

An LDAP-managed user can enroll a Passkey or authenticator app under **Settings → Sign-in & security → Passkeys & MFA**
after a recent successful directory login. Recovery Codes can then recover the
second factor, but only after LDAP primary verification succeeds.

## Session revalidation

Every linked account is revalidated at the configured interval. WebSSH revokes
browser, realtime, SSH, transfer, and pooled-connection access when:

- LDAP is disabled;
- the directory is unavailable;
- certificate validation fails;
- the user disappears;
- the stable ID changes;
- the account no longer matches the filter;
- the mapping is missing or no longer eligible.

An LDAP outage therefore signs users out by design.

Every sign-in, step-up confirmation and session renewal that proves no
directory password also checks the directory at once, without waiting for
the interval: a passkey sign-in, a second factor, an OIDC or GitHub sign-in of
an LDAP-linked account, and a step-up granted because of a recent strong
sign-in. A refused entry gets no session or grant, and its existing access ends
as above. If the directory cannot be reached, that sign-in or confirmation is
refused with "Directory sign-in is temporarily unavailable", as the LDAP
password sign-in is; existing sessions are left to the next revalidation.

## Disable LDAP

Omit only `docker-compose.ldap.yml` when recreating WebSSH. For a homelab
deployment, use the base file:

```bash
docker compose \
  -f docker-compose.yml \
  up -d --force-recreate
```

For a production deployment, retain the production overlay:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.production.yml \
  up -d --force-recreate
```

This removes LDAP environment and mounts without dropping the production
security profile. The named secret volume remains detached, new LDAP logins
stop, existing LDAP sessions end, and linked users do not regain old
passwords. Container recreation closes open WebSSH and SSH sessions, so
schedule this change as maintenance.

Automation schedules of LDAP users keep running while LDAP is off, whether it
is off in the configuration or in the administration, so that a temporary
change does not void their approvals. The server log names their number at
start. To stop the schedules of one user, lock the account.

Directory removal or filter exclusion revokes access without deleting the
account's stored WebSSH data; delete that data only through the normal
administrator account lifecycle.

## Return one user to local authentication

While LDAP is working, choose **Manage LDAP**, complete administrator Step-up,
provide the exact target username and a new local password, then unlink the
identity. The new password establishes a fresh local credential.

## Remove LDAP secrets

After all identities are unlinked and LDAP is disabled:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.ldap.yml \
  --profile ldap-tools \
  run --rm ldap-tools remove
```

Do not delete the normal WebSSH data volume. LDAP mappings live in SQLite and
are covered by native backup/restore. The bind password and CA remain in the
separate volume and are intentionally excluded.

## Troubleshooting

### Application refuses to start

Run the standalone `status` helper, then read the exact configuration error in
the WebSSH logs.

### Certificate failure

Verify DNS, certificate SAN, system time, the complete issuer chain, and PEM
encoding. DER and PKCS#12 files are not CA bundles for this setting.

### Zero or multiple search results

Test the search base and filter with the directory administrator. WebSSH never
selects one entry from an ambiguous result.

### AD user is found but bind fails

Check disabled, locked, expired, and logon-restricted state plus the domain
controller's accepted username flow.

### LDAP outage signs users out

Restore directory and TLS service. Periodic directory revalidation is
intentionally fail-closed and revokes the affected LDAP-managed account when
the directory cannot verify it. Do not add a password fallback.

Every signed-in LDAP account is checked at each revalidation
(`LDAP_SESSION_REVALIDATION_SECONDS`, 5 minutes by default). A directory that
does not answer during one check, or a service account whose password expired
or was changed in the directory but not in WebSSH, therefore ends the sessions
of all LDAP users at once, with their SSH terminals and persistent tmux
sessions. Change the service account password in WebSSH at the same time as in
the directory, and plan directory maintenance outside working hours of WebSSH
users.

### Provider ID changed

Restore the original `LDAP_PROVIDER_ID`. It is part of every mapping and must
remain stable for the lifetime of that directory integration.
