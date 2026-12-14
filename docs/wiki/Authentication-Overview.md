# Authentication Overview

WebSSH supports local credentials plus optional external identity methods. All
methods resolve to an existing WebSSH `User`; identity providers do not grant
unbounded access to application state.

Authentication assurance is derived conservatively from the completed method
and its verified factors. Missing, malformed, or unmapped provider claims never
upgrade a session silently.

## Method comparison

| Method | Default | Identity binding | Suitable for |
|---|---:|---|---|
| Local password | Enabled | WebSSH username | Bootstrap, break-glass, ordinary local accounts |
| Passkey/WebAuthn | Disabled | Credential owned by a local account | Phishing-resistant local sign-in |
| Authenticator app (TOTP) | Disabled | Encrypted secret owned by a local account | Optional second factor after password, LDAP, or basic OIDC |
| Recovery code | Enabled | One-time code owned by a local account | Second-factor recovery after valid primary login |
| OIDC | Disabled | Exact issuer and subject linked by the user or an admin | Existing OpenID Provider |
| GitHub App | Disabled | Immutable numeric GitHub user ID | Linked GitHub identities and optional controlled provisioning |
| LDAP/Active Directory | Disabled | Stable directory ID linked by an admin | Lab or organization directory authentication |

## Common controls

![WebSSH authentication assurance flow from primary identity through optional MFA and Recovery to step-up for sensitive actions](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/authentication-assurance.png?raw=true)

Primary authentication, account MFA, Recovery, and administrator Step-up are
separate contracts. Recovery never substitutes for the primary credential, and
an authenticated Admin session still needs a fresh one-use grant for each
sensitive action and target.

- Browser sessions are server-side records; the cookie holds only a random token, stored as a MAC.
- Forms and state-changing API requests carry a CSRF token bound to the browser (`<SESSION_COOKIE_NAME>_binding`) and pass an origin check. Each page carries the token under a fresh random mask, so a reverse proxy that compresses HTML does not leak it through response sizes (BREACH).
- New passwords are hashed with Argon2id; bcrypt hashes from earlier releases are verified and converted at the next sign-in. Unknown-user password checks perform the same hashing work.
- Login and reauthentication paths are rate-limited. Source-address limits
  count each address on its own by default; IPv6 clients can be grouped per
  network (for example /64) in the sign-in protection settings. Failed
  password sign-ins are also limited per submitted username and source, with a much higher ceiling per username across all sources that
  only slows distributed guessing; successful sign-ins do not count. These
  are time windows, not lockouts, and apply whether or not the account
  exists. A sender using many sources can still fill the ceiling for one
  username while it keeps sending, so a browser that completed a password
  sign-in before is exempt from it: after each successful password or LDAP
  password step WebSSH sets a signed, HttpOnly known-device cookie (90 days,
  rotated on every success, bound to the account, to the sign-in form that
  issued it (local or LDAP) and to a digest of the typed username keyed with
  the instance secret). A cookie from the local form never counts at the LDAP
  form and the other way round, and at the LDAP form it counts for the
  directory entry only when the entry belongs to the cookie's account.
  With that cookie only the ceiling across sources is skipped; the limits per
  source and per username and source still apply, and five failures with one
  cookie within an hour end its exemption, so a stolen cookie gives no
  unlimited guessing. Anything that ends all sessions of the account (password
  change or reset, lock, MFA reset, identity link or unlink) invalidates its
  device cookies; when the owner changes the password or unlinks their own
  OIDC or GitHub identity, the browser that stays signed in receives a fresh
  one. The remaining
  risk: during such an attack, a browser without a valid device cookie (a new
  device, cleared cookies, a private window) cannot sign in to that username
  until the attack stops. Both username limits and the IPv6 grouping prefix
  are Admin settings under **Settings → Administration → Authentication →
  Sign-in protection**; changes apply immediately, require reauthentication
  and are audited. See
  [Configuration Reference](Configuration-Reference#sign-in-protection-admin-setting).
- Rejected TOTP codes are counted per account in the database, separately for
  sign-in and for step-up, so failures in one never delay the other. After
  three consecutive rejections each further code waits 30 seconds, doubling up
  to 15 minutes; an accepted code resets the count, and every full 30 minutes
  without a rejection halve it, so a pause does not restore the three free
  attempts at once. A Recovery Code or
  passkey sign-in, a passkey step-up, enrolling or disabling TOTP, and an
  administrator MFA reset clear both counts. From five
  consecutive rejections on, a rejected sign-in code discards the pending
  login, so the password step has to be repeated. The account is never
  locked. Someone who holds the password can keep delaying new TOTP sign-ins;
  Recovery Codes and passkeys stay available, and changing the password from
  an existing session is not affected.
- Unlinking an OIDC or GitHub identity signs out every session of the
  account and ends its live connections, like LDAP link and unlink. When the
  account owner unlinks their own identity, the acting browser stays signed in
  and persistent tmux sessions keep running, as after signing out.
- Session cookies are `HttpOnly` and `SameSite=Lax`; production requires the
  `Secure` flag.
- Lock, deletion, logout, and failed LDAP revalidation revoke tracked live
  resources.
- The realtime WebSocket requires an authenticated session at the upgrade,
  and resource operations add ownership checks.

## Browser sign-in duration

A normal WebSSH browser sign-in expires after 30 minutes by default, even while
an SSH session is active. This authentication lifetime is separate from the SSH
idle timeout. Each user can select 30 minutes, 1 hour, 2 hours, 4 hours, or 8
hours under **Settings → Sign-in & security → Sign-in session**. The selected duration
applies to the next sign-in. Shortly before the end, a notice offers **Stay
signed in**; only that click extends the sign-in, and never beyond 12 hours
after the authentication that started it
([Account Access Controls](Account-Access-Controls)).

The server-side authentication-session record is the authoritative per-user
expiry. A shorter selection therefore cannot be extended
by retaining or replaying the browser cookie. When the sign-in expires, its open
realtime connections close at that moment; no terminal input or request is
accepted after it.

Selecting **Remember me** at sign-in continues to use the separate seven-day
remember duration. It is not changed by the personal normal-session setting.
Longer normal sessions still retain server-side authentication records,
account-generation checks, ownership enforcement, and immediate revocation on
logout, account lock, or deletion. No option disables expiration.

## Deployment and Admin feature gates

Passkeys, TOTP, OIDC, LDAP, and Recovery each have three states:

1. Compose/environment configuration allows the feature.
2. Startup validation reports its dependencies and provider configuration ready.
3. Its switch under **Settings → Administration → Authentication → Authentication features** is on.

All three must be true. The switch is on by default for Passkeys, OIDC, LDAP
and Recovery: a feature that the deployment allows and that is ready is active
at once, and an administrator can switch it off there. TOTP is the exception:
it stays off until an administrator switches it on. If, for example, `OIDC_ENABLED=false` in Compose, the
Admin toggle cannot start OIDC: it is locked with a deployment-configuration
reason. Recreate the container with valid configuration first and verify
readiness. A browser setting alone therefore cannot enable an incomplete
provider setup.

Disabling a feature blocks later login or enrollment attempts. It does not
force-close an already authenticated browser session or active SSH work. Those
sessions retain their ordinary idle/lifetime limits. Explicit account lock,
delete, logout, or administrator MFA reset remains a revoking operation.

## Optional MFA

MFA is never forced globally. Users without an enrolled and enabled factor keep
their current login. Once a user enables MFA, password or LDAP performs the
primary step and WebSSH offers only factors actually available to that account:
Passkey, TOTP, and Recovery when enabled. A signed OIDC login can satisfy MFA
only when its exact `acr` or `amr` value matches operator configuration.

## Local passwords

WebSSH account passwords are stored as Argon2id hashes (see Common controls).
They are separate from SSH target passwords. Target passwords are used for connection establishment
and are not written into profiles, the database, or audit logs.

Keep one local administrator even when external identity is enabled. An
external provider outage should not remove the operator's only recovery path.

## Passkeys

Passkeys are username-less discoverable WebAuthn credentials. The browser and
server must agree on the exact RP ID and origin. HTTPS is required outside the
localhost homelab exception.

Server-side challenges are bound to the browser session, one use only, and
expire after five minutes.

See [Passkeys and Recovery Codes](Passkeys-and-Recovery-Codes).

## Recovery codes

Recovery codes are one-time second-factor recovery for accounts that enabled
MFA. WebSSH stores only domain-separated hashes and performs fixed expensive
verification work. A new set invalidates the old set. The primary password or
LDAP verification must succeed before a code can be submitted.

The resulting recovery session is restricted to `/security`, replacement-factor
enrollment, explicit MFA disable, logout, and required static resources. Store
the plaintext set offline; it cannot be displayed again.

## OpenID Connect

OIDC uses the authorization-code flow with PKCE, nonce, state, and a
session-bound one-use state record. An eligible signed-in user can link the
provider-verified issuer and subject to their own local account after
action-bound confirmation. An administrator-managed link remains available as
a recovery fallback. Optional subject and email-domain rules are additional
admission filters, not identity keys.

Assurance is conservative: absent, malformed, or unmapped signed claims remain
`BASIC`. Provider push can be used only through the provider's own policy and a
documented signed claim; WebSSH does not operate a mobile push service.

See [OpenID Connect](OpenID-Connect).

## LDAP and Active Directory

LDAP uses mandatory certificate-verified StartTLS or LDAPS. A service account
searches for exactly one entry, then WebSSH binds with the submitted user
password. The password is not stored.

An administrator links the directory's stable ID to an existing non-admin
account. The primary credential becomes exclusively LDAP-managed and is
periodically revalidated fail-closed. After a recent directory login the user
may enroll local Passkey or TOTP second factors; WebSSH never stores the LDAP
password.

See [LDAP and Active Directory](LDAP-and-Active-Directory).

## GitHub App authentication

GitHub is configured at runtime in the Admin Panel and does not require a
Compose overlay, environment variables, or an additional secret mount. The
authorization-code flow uses PKCE and server-side one-use state. WebSSH keeps
only the immutable numeric GitHub user ID and display metadata; temporary user
access tokens are discarded after identity and optional organization checks.

Username or email equality never links accounts. Auto-provisioning is disabled
by default and can create only non-admin users. See
[GitHub Authentication](GitHub-Authentication).

## Login-mode separation

The login UI presents optional identity methods as deliberate modes. A user who
chooses LDAP enters a dedicated LDAP form with a clear way back instead of
mixing directory fields into the local login form.

Local, OIDC, GitHub, Passkey, TOTP, Recovery and LDAP sign-in fail and
recover differently, so they stay separate.

## Administrator step-up

Sensitive Admin mutations require a fresh, action-bound authorization. Local
administrators without MFA confirm their password. MFA-enabled administrators
use Passkey or TOTP. Recent sufficient OIDC assurance may be reused; otherwise
WebSSH opens provider reauthentication with `prompt=login`, `max_age=0`, and
configured `acr_values`.

The opaque grant lasts at most five minutes, works once, and is bound to the
current server-side authentication session, exact action, exact target, and
required assurance. A token for locking user 7 cannot promote user 7, lock user
8, or be replayed. It is never placed in browser local/session storage.

Administrator step-up confirms Admin actions only. Changes to an
administrator's own passkeys, TOTP, recovery codes and MFA use the account
step-up, which proves an OIDC session at the provider; account step-up in
turn never confirms an Admin action.

## Session revocation

Account revocation is broader than clearing a cookie. WebSSH attempts to cancel
transfers, close realtime connections, close SSH sessions, close pooled
connections, and remove persisted session metadata.

LDAP adds periodic directory revalidation. A missing or changed identity,
directory exclusion, TLS failure, or outage fails the managed user's later
authorization. A passkey, second-factor, provider or step-up confirmation of an
LDAP-managed account checks the directory at once as well; see
[LDAP and Active Directory](LDAP-and-Active-Directory#session-revalidation).
OIDC and GitHub offer no status query WebSSH could make without the user's
browser: an account disabled at the provider can no longer sign in through the
provider, but keeps its passkey and TOTP sign-in until an administrator locks
or deletes the WebSSH account. Feature-policy changes themselves do not mass-kill existing SSH
sessions; users can finish within the normal configured lifetime.

## Recommended rollout order

1. Deploy WebSSH with a local administrator.
2. Test local login and store break-glass Recovery Codes offline.
3. Put the instance behind its final HTTPS origin.
4. Allow and activate Passkeys/TOTP, then let a pilot user enroll voluntarily.
5. Configure one external provider.
6. Link one non-admin pilot account.
7. Test provider outage and rollback behavior.
8. Expand only after the break-glass path is verified.
