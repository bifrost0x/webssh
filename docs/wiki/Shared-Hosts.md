# Shared Hosts

An account can let another account of the same WebSSH server open one of its
saved hosts. The recipient gets a terminal and the files of that host with the
saved sign-in of the owner. The key or password stays on the server and is
never shown or sent to the recipient.

Sharing is off until an administrator allows it.

## Allow sharing

Open **Administration → SSH security → Host sharing** and turn on **Allow users
to share hosts**. The change needs the administrator's confirmation and is
audited as a warning. The same page lists every share on the server and can end
each of them.

Turning the switch off closes all sessions opened through shares at once and
keeps the shares. They work again when it is turned back on.

## Share a host

1. Connect to the host once yourself, so that its host key is known. For a
   route through a jump host, the key of the jump host has to be known too.
2. Open **Hosts**, choose the host and press the **Share** icon. On a phone,
   open the details of the host and press **Share**.
3. Enter the WebSSH username of the other person and choose how long the share
   lasts: 1 to 365 days, or no end date.
4. Confirm with your password, authenticator app or passkey.

The same dialog lists who can use the host and stops sharing with one of them.

A host can be shared if WebSSH can open it without asking:

- it signs in with an uploaded key, or with a
  [saved password](Saved-Passwords) assigned to it;
- its jump host or SOCKS5 proxy does the same.

Hosts behind an SSH gateway and Tailscale SSH hosts cannot be shared.

Prefer a key for a host you share. A recipient who has administrator rights on
the host can read a password there while WebSSH signs in; a key never leaves
the server. The dialog offers to
[switch the host to a key](SSH-Connections-and-Host-Keys#switch-a-host-from-password-to-key).
Existing shares stay and use the key from then on.

## Use a shared host

Shared hosts are listed under **Shared with you** below your own hosts, with the
name of their owner and the end date. **Connect** opens a terminal; the files
of the session are open to you as in any other session. A host that signs in
with a saved password needs [HTTPS](Saved-Passwords#https-is-required), as it
does for its owner.

You cannot edit the host, use it in Automation, start a persistent tmux session
through WebSSH, or share it further. Startup commands of the owner do not run.
You can remove a host from your list at any time.

## When a share stops

| What happens | Effect |
|---|---|
| the owner, the recipient or an administrator ends the share, or the switch is turned off | open sessions close at once |
| an administrator sets a new password for the owner with [`webssh reset-password`](Users-and-Account-Management#forgotten-password) | all shares of the owner end for good; open sessions close within 30 seconds |
| the owner changes their own password | nothing; the **Share** dialog of each host lists who can use it |
| the end date passes | open sessions close within 30 seconds; the tab, and every attempt to connect again, says that the share has expired and that its owner can renew it |
| the owner's account is locked or deleted | open sessions close within 30 seconds |
| the owner changes the address, port, user or route of the host | the share rests and open sessions close within 30 seconds; sharing the host again renews it |
| the owner replaces the key or the password of the host | nothing; the share uses the new one |
| the host key of the server changes | new connections are refused, and the recipient is told to inform the owner, who has to check and accept the key |

## What a share means

A recipient has a shell as the shared user. Everything that user can do on the
host, the recipient can do as well, including reading files and adding a key of
their own to `authorized_keys`. Ending a share closes the sessions; it does not
undo anything done in them. Share an account of the host with limited rights
where that matters.

Shares, their end and every session opened through one are in the
[security audit log](Administration-Audit-and-Diagnostics#security-audit-log).
