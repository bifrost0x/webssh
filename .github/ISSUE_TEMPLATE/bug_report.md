---
name: Bug report
about: Report something that does not work as documented
title: ''
labels: ''
assignees: ''

---

Vulnerabilities are not reported here; see [SECURITY.md](https://github.com/bifrost0x/webssh/blob/main/SECURITY.md).

**What happened**
What you saw, and what you expected instead.

**Steps to reproduce**
1. ...
2. ...

**Environment**
- WebSSH version (`/app/webssh version` or the account menu):
- Deployment: Docker Compose, Unraid, release binary with systemd (LXC, Incus, Proxmox), source build; behind a reverse proxy?
- Browser and operating system:
- Target, if relevant (SSH server, SFTP, SMB, LDAP or OIDC provider):

**Logs and screenshots**
Relevant lines from the server log (`docker compose logs webssh` for the
container, `journalctl -u webssh` for the systemd service) or the browser
console. Remove host names, user names and secrets first.

**Additional context**
