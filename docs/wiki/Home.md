# WebSSH Wiki

WebSSH is a self-hosted workspace for SSH terminals, SFTP, SMB and local
server files and SSH automation in the browser, for homelabs and small teams. It runs as one
container or one service and needs no hosted control plane. This Wiki is the
user and operator guide; the [repository](https://github.com/bifrost0x/webssh)
has the project overview and the source code.

## Choose your path

| Goal | Start here |
|---|---|
| Try WebSSH on a trusted network | [Quick Start](Quick-Start) |
| Install from an Unraid template | [Install on Unraid](Install-on-Unraid) |
| Run without Docker in LXC, Incus or Proxmox | [Install in LXC, Incus or Proxmox](Install-in-LXC-Incus-Proxmox) |
| Understand volumes, images and Compose | [Docker and Docker Compose](Docker-and-Docker-Compose) |
| Expose WebSSH through HTTPS | [Production Deployment](Production-Deployment) |
| Update from 3.3 | [Upgrading from 3.3](Upgrading-from-3.3) |
| Find your way around the dashboard | [Overview and Dashboard](Overview-and-Dashboard) |
| Work in terminals and keep sessions with tmux | [Terminal and Persistent tmux Sessions](Terminal-and-Persistent-tmux-Sessions) |
| Browse and transfer files over SFTP or SMB | [SFTP and SMB File Workspace and Transfers](SFTP-File-Workspace-and-Transfers) |
| Connect to SSH hosts safely | [SSH Connections and Host Keys](SSH-Connections-and-Host-Keys) |
| Share directories of the WebSSH server as file sources | [Local Directories](Local-Directories) |
| Run commands on several hosts or on a schedule | [Automation](Automation) |
| Save passwords for hosts | [Saved Passwords](Saved-Passwords) |
| Let another account use a saved host | [Shared Hosts](Shared-Hosts) |
| See what runs on a server and how it hangs together | [X-ray View](X-ray-View) |
| Add users, LDAP, OIDC or GitHub sign-in | [Authentication Overview](Authentication-Overview) |
| Configure every environment setting | [Configuration Reference](Configuration-Reference) |
| Operate backups and recovery | [Backup, Restore and Secret Rotation](Backup-Restore-and-Secret-Rotation) |
| Diagnose an unhealthy instance | [Health Checks and Troubleshooting](Health-Checks-and-Troubleshooting) |
| Contribute code or documentation | [Development and Testing](Development-and-Testing) |

> **Upgrading from 3.3?** WebSSH 3.4 and later run a new server written in Go
> that migrates the data once at the first start. Read
> [Upgrading from 3.3](Upgrading-from-3.3) before the update.

## Deployment model at a glance

![WebSSH trust boundaries from the browser through the single WebSSH process to owned SSH and SFTP targets](https://github.com/bifrost0x/webssh/blob/main/docs/media/diagrams/system-trust-boundaries.png?raw=true)

The browser connects to WebSSH, and WebSSH opens the SSH, SFTP and SMB
connections to your hosts. WebSSH therefore sees terminal input and output,
file data and connection credentials: it is trusted infrastructure, not an
end-to-end encrypted relay. Persistent state lives below `DATA_DIR`, and
exactly one WebSSH process serves a data directory.

The shipped Compose file and the Unraid template use the homelab profile:
plain HTTP on a trusted network. Saved passwords and automation need HTTPS.
For access from untrusted networks, follow
[Production Deployment](Production-Deployment) and use the
[Security Model and Hardening](Security-Model-and-Hardening) page as the
checklist.

## Useful project links

- [Source repository](https://github.com/bifrost0x/webssh) and [releases](https://github.com/bifrost0x/webssh/releases)
- [Container image](https://github.com/bifrost0x/webssh/pkgs/container/webssh)
- [Issues](https://github.com/bifrost0x/webssh/issues) and [Discussions](https://github.com/bifrost0x/webssh/discussions)
- [Security advisories](https://github.com/bifrost0x/webssh/security/advisories)
- [Product website](https://getwebssh.com/)
