# Saved Passwords

Administrators enable **Save passwords** in **Administration → SSH security → Connection rules**. No Compose change or restart is required. New installations require explicit activation. Passwords belong to individual users; enabling the feature does not grant administrators access to another user's secrets.

For a host that accepts keys, a key is the safer choice: WebSSH can [switch a saved host from password to key](SSH-Connections-and-Host-Keys#switch-a-host-from-password-to-key) for you.

## HTTPS is required

Saved passwords work only when the browser reaches WebSSH over HTTPS, directly or through a reverse proxy listed in `TRUSTED_PROXY_CIDRS`. Over plain HTTP the switch can be turned on, but passwords can neither be saved nor used; Administration marks the switch as needing HTTPS, and the host form says that the password is asked for when you connect. Password sign-in to SSH hosts itself works over HTTP: type the password for each connection. See [Production Deployment](Production-Deployment) and [Reverse Proxy and Subfolder Deployment](Reverse-Proxy-and-Subfolder-Deployment) for HTTPS setups.

## Create and assign

Open **Hosts → Passwords**, beside SSH Keys. Give the entry a recognizable name, optionally suggest a username, and enter its password. Assign one entry to several of your SSH hosts, jump hosts, SOCKS5 proxies or SMB sources. You can also create a password while configuring a new connection. Saving neither connects nor changes the password on the remote server.

WebSSH always signs in with the username of the host. Terminal, SFTP and supported Automation connections use the same assigned password. In Quick Connect choose **Saved password** as the authentication method, then select an entry. Connecting authorizes that exact destination without creating a permanent host. Manual one-time input remains available.

The detail view shows assigned destinations. **Assign to hosts** opens a searchable checklist of password-authenticated SSH hosts with their addresses, usernames and current assignments. Select the hosts and apply the changes; filtering preserves your selection. If a batch partly fails, completed assignments remain visible and the remaining selections are preserved for retry. You can also select the saved password in a host, jump-host, SOCKS5-proxy or SMB editor. A saved SMB share with an assigned password opens from the host list of Files without asking; as with SSH hosts, anyone with access to your signed-in session can open it. Save pending password edits before changing assignments.

Each saved resource has exactly one password assignment. Selecting a different entry shows the previous and new password names and asks for confirmation. A checklist batch presents all replacements together. Cancel leaves the assignments unchanged; concurrent assignment changes are rejected and require a fresh review. Applying the same password to the same destination preserves existing schedule authorization.

Sending a saved password to a destination it is not yet assigned to is treated like reading it: assigning it to a host, using it for a one-off Quick Connect target and importing the old vault ask you to confirm your WebSSH account once. The confirmation covers further assignments from the same sign-in for five minutes, so a checklist batch asks only once. Connecting to a host that already has the password assigned, creating a password, replacing its value, renaming, unassigning and deleting need no extra confirmation. HTTPS, CSRF protection, ownership checks and single-use intents bound to the exact change remain enforced. Immediate Automation execution and unattended schedule approval also require explicit account verification.

**Replace password** accepts a new value; saved passwords are never returned by the API or displayed. Renaming does not replace a secret. Remove assignments before deleting an entry in use; assignments of deleted hosts no longer count. While an administrator has disabled password storage, you can still delete your entries, which also removes their assignments.

Changing address, port, username, authentication mode, jump or SOCKS route, SMB domain or share invalidates its destination approval. Changing a SOCKS proxy's remote-DNS setting also invalidates its binding and bindings that depend on that route. Explicitly approve the new target before reuse. Names and groups do not change its access identity. SSH host-key verification, ownership, interactive MFA, protocol policy and quotas remain enforced.

The password list counts assignments that need review. Each assignment in the
detail view shows **Ready** or **Review required**. Use **Review and authorize
again** to reload the current destination, inspect its exact address and account,
and confirm it through the existing target-bound authorization and account
verification. Cancelling leaves the assignment unusable; a concurrently changed
destination or assignment requires a fresh review. This does not test the remote
password or bypass host-key verification.

## SOCKS5 proxy passwords

A proxy configured for username/password authentication needs its own password,
separate from the target's SSH password. Enter it for that connection, or assign
a named password in **SOCKS5 Proxies** or **Passwords**. The proxy's saved username
is authoritative; a proxy using no authentication cannot receive a password
assignment. No password is stored with the host or proxy record.

The assignment binds the proxy address, port, username, authentication type and
remote-DNS setting. Hosts using that proxy also bind its current route identity.
Proxy edits require reviewing affected assignments before reuse; hosts without
a SOCKS route keep their existing password bindings.

SOCKS5 sends the proxy login unencrypted between WebSSH and the proxy. HTTPS to
the WebSSH browser does not encrypt that separate connection. Use proxy password
authentication only on trusted networks or over a separately secured transport.
The tunneled SSH connection, including its target password and SFTP traffic,
retains normal SSH encryption and host-key verification. SOCKS routes are not
supported by Automation. Standalone Quick SFTP uses the proxy and the jump host
of a saved host; each takes its saved password or one typed in the connection
dialog.

## Availability and encryption

New credentials have no separate passphrase or 15-minute unlock. The server decrypts them for authorized connections and explicitly approved schedules. The browser receives references, not saved passwords.

Replacing a used password, changing its assignment, disabling storage or revoking account access invalidates pending authorization. An unrelated credential change does not interrupt another credential. Already authenticated manual terminals and file sources remain open when storage is disabled. Disabling preserves encrypted records.

Named passwords use AES-256-GCM with fresh 96-bit nonces. HKDF derives domain-separated keys from the application's SECRET_KEY and the installation's key material, bound to record ID and owning account. Encryption at rest cannot protect against control of the running server or possession of both data and the application secret. The server cannot guarantee erasure of every temporary memory copy.

Preserve the exact original **SECRET_KEY** securely with deployment recovery material. Backups never contain a `SECRET_KEY` supplied through the environment unless `backup create --include-secret-key` is used; keep that value with your recovery material. Saved passwords cannot be decrypted with a different key or without the key material in the data volume.

Native backup exports exclude saved passwords, their assignments, the legacy automation vault and SSH keys. Normal restore ignores these files even in older archives and removes existing copies to prevent credential reuse by a different restored account. Recreate passwords, reimport SSH keys and reassign credentials after restore; review and re-enable schedules.

SOCKS5 proxy metadata is included in the native backup, but its
assigned passwords are excluded with the other named credentials. Recreate and
reassign proxy passwords after restore. A backup predating proxy metadata
restores with an empty proxy store.

Historical backups are not rewritten and may still contain replaced/deleted passwords and SSH keys. Rotate credentials on the actual servers when those copies must stop working. Private internal recovery snapshots retain encrypted credentials for failed-restore or secret-rotation rollback; they are separate from downloadable exports and require restricted access and their own retention and cleanup. Backups still retain account authentication data and may retain the application secret. Encrypt them separately and store them off-host. These exclusions do not detect arbitrary secrets embedded in commands, notes or run history.

Never put secrets in commands, exported profiles, URLs, browser storage or logs.

## Existing passphrase vaults

Existing `automation-vault.json` files remain intact. **Import existing vault** asks for the old passphrase once (16 to 1024 characters) and imports named entries and valid assignments; the button disappears after a successful import. Entries for hosts behind a jump host or SOCKS5 proxy show as changed and need a confirmation. The old ciphertext is not deleted. Failed import leaves it recoverable; repeating the same source revision does not duplicate records. Changed old destination bindings require explicit correction.

New installations need no vault passphrase. A lost old passphrase cannot be repaired by the new store: import the existing vault using the original passphrase or enter remote passwords again. Native backup restore does not restore the legacy vault. Saved passwords created in 3.4 do not exist in 3.3 after a way back; see [Upgrading from 3.3](Upgrading-from-3.3).

## Recovery check

After a portable restore, open **Account → Recovery check** (administrators can also open it from **Backup & Restore**). The checklist shows only your own saved hosts, missing keys/password assignments, host-trust decisions and schedule state. It inspects configuration without opening remote connections, testing credentials or granting approvals. Re-provision credentials from your separate trusted source, review each host, and explicitly approve schedules again. The last-restore timestamp is informational and does not certify recovery.
