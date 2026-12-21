---
uid: Tmds.Ssh
summary: *content
---

## Main Types

The library provides two client types:

- <xref:Tmds.Ssh.SshClient> - For connecting to SSH servers to execute remote commands, forward connections, and perform filesystem operations.
- <xref:Tmds.Ssh.SftpClient> - For performing filesystem operations on SSH servers using SFTP (SSH File Transfer Protocol).

The documentation for both types includes examples to help you get started.

## Logging

The library supports logging through `Microsoft.Extensions.Logging`.

In production, the log level should be set to `Information` or higher.

Under these levels, the logged messages may include:
- usernames
- hostnames
- key exchange algorithms
- key types
- authentication methods
- public keys
- key file paths

At `Trace` level, all packets are logged, including their payloads. This level **exposes sensitive data** such as passwords and other credentials, and channel data such as keystrokes typed into a remote shell. `Trace` is intended for protocol-level debugging of the SSH connection itself. **Do not enable `Trace` in production, and do not share `Trace` logs.**
