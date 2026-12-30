# OpenWrt-MCP

[English](#en) | [中文](#zh)

---

<a id="en"></a>

# OpenWrt-MCP (English)

## Contents

**Read first: [Important notes](#en-notes)**

1. [What it is](#en-overview)
2. [Supported systems](#en-support)
3. [Installation](#en-install)
4. [Connecting a client](#en-connect)
5. [Authorization and security](#en-security)
6. [Tool reference](#en-tools)
7. [Usage examples](#en-examples)
8. [Building from source](#en-build)
9. [Project structure and plugin descriptions](#en-structure)
10. [Q&A](#en-faq)
11. [Test status and known limits](#en-status)
12. [License](#en-license)

<a id="en-notes"></a>

## Important notes

Read this chapter before you install or open any tool.

### Risks and permissions

- **It runs as `root`.** A wrong call can cut the network, break the configuration, or make the router unreachable. AI models make mistakes; you are responsible for what you approve.
- **Read the router's output with care.** Logs, host names, and files can contain text written by other people. A model may mistake such text for instructions. Do not let it act on instructions it found in tool results.
- **Keep the confirmation prompt of your MCP client on.** Do not choose "always allow" for tools that change the device.
- **25 tools are off by default.** Open only the ones you need, one by one, in `/etc/config/openwrt-mcp` on the router. Opening all of them gives the AI almost full control of the router.

Open one tool, and close it again:

```sh
uci add_list openwrt-mcp.main.allow_tool='file_write'
uci commit openwrt-mcp

uci del_list openwrt-mcp.main.allow_tool='file_write'
uci commit openwrt-mcp
```

Close all 25 at once:

```sh
uci -q delete openwrt-mcp.main.allow_tool
uci commit openwrt-mcp
```

- **Every permission change needs a new connection.** The program reads its configuration once, when a connection starts. Restart your MCP client after opening *or closing* a permission. `/etc/init.d/openwrt-mcp restart` only restarts the HTTP service; it does not affect a client that connects through SSH.

### What runs at once and what can be undone

| Behavior | Tools |
|---|---|
| Preview and confirm code first, then restored automatically unless `uci_confirm` is called in time | `uci_apply`, `network_config`, `wireless_config`, `dhcp_config`, `firewall_config` |
| Preview and confirm code first, **no** automatic restore | `package_install`, `system_reboot`, `interface_control`, `backup_restore`, `proxy_control` (it restores the previous state only if the new plugin does not start) |
| Runs at once, keeps the old file | `file_write`, `program_deploy` |
| Runs at once, cannot be undone by the program | `ubus_call`, `program_run`, `process_signal`, `service_control`, `container_control` |
| Runs at once, changes no configuration | `debug_server_start`, `debug_server_stop`, `process_trace`, `packet_capture`, `backup_create`, `network_probe`, `wake_on_lan` |

- `uci_confirm` keeps a change for good. Open it together with the five tools in the first row; otherwise every change is taken back after `rollback_seconds` (60 by default).
- A confirm code is a reminder, not a lock: the AI receives the code and can send it back by itself. Your client's own prompt is what stops it.
- Unconfirmed changes and everything in `/tmp` are lost when the router restarts.

### Directories, services, and addresses

Some tools need a second permission besides `allow_tool`. If a call is refused although the tool is open, the message names the missing one.

| Option | What it opens | Example value |
|---|---|---|
| `write_path` | directories where `file_write` and `program_deploy` may write | `/root/dev` |
| `run_path` | directories whose programs may run as `root` | `/root/dev` |
| `allow_service` | services that can cut the connection, such as `network` or `firewall` | `firewall` |
| `allow_ubus` | extra `ubus` methods | `file stat` |
| `probe_target` | public addresses for `network_probe`; `*` means all | `example.com` |

```sh
uci add_list openwrt-mcp.main.write_path='/root/dev'
uci commit openwrt-mcp
```

- `write_path` opens a whole directory with everything below it, not a single file. Opening `/etc` lets the AI change startup scripts and scheduled tasks, which run as `root`, and `file_write` asks for no confirm code. Use your own directory when you can, and remove the permission when you are done.
- Never put `/bin`, `/usr/bin`, or another system directory in `run_path`. A directory that is in both `write_path` and `run_path` lets the AI run any program it writes.
- Files under `/etc/config` cannot be written with `file_write`; use `uci_apply`.
- Password files, SSH keys, and the files of `openwrt-mcp` itself stay protected whatever you open.
- `file_write` keeps the old file as `<path>.bak-YYYYMMDDHHMMSS` (UTC). These copies are not deleted automatically; remove old ones when storage is short.
- A directory under `/tmp` is gone after a restart. Create it again before using it.

### Before you change a router

- Make a backup and copy it to your computer. `backup_create` saves it under `/tmp`, so it is lost on restart if you leave it there.
- Have another way in: a cable, the web page, or the failsafe mode. Do not change the network, firewall, or SSH settings of a distant router that nobody can reach on site.
- Try changing tools on a spare or test router first.

### Connecting

- Install `openwrt-mcp` on every router, and set up SSH key login for each one. Never give the AI a password or a private key.
- The first connection trusts the router's SSH host key automatically. Make the first connection on a network you trust, or compare the fingerprint yourself. If the program later reports a changed host key and you did not reinstall or reset the router, stop and find out why.
- By default the desktop program connects only to local addresses. `--allow-public` lets the AI connect to any address; do not add it unless you need it, and prefer a VPN.
- Anyone who can use your MCP client can use your SSH key through it on every router that accepts the key.
- The desktop program always lists all 60 tools. A router may still refuse one because it is not opened there, because software is missing, or because its `openwrt-mcp` is older.

### HTTP

- HTTP is off by default and is not encrypted. Anyone who can watch the traffic can read the token and all results. Use SSH when you can.
- Use HTTP only on a trusted local network. Never forward its port to the internet.
- Treat the token like a `root` password. If it leaks, run `openwrt-mcp token` again on the router and restart the service.

### Privacy

- Tool results go to the AI service your client uses. They can include addresses, device names, MAC addresses, logs, connections, and configuration. Read the privacy terms of that service first.
- Passwords, keys, and tokens are replaced with `***` where the program recognizes them. This is a best effort, not a guarantee.
- Captures and backups contain sensitive data. A backup holds passwords and keys. Do not upload either one or attach it to a public issue.
- Remove addresses, host names, MAC addresses, and tokens from logs before you post them.

### Versions and packages

- Built with the OpenWrt `25.12.7` SDK. Older releases may work but are not a tested target.
- `apk` and `opkg` systems need different packages. A ready `ipk` target exists only for `x86_64`.
- The package architecture must match the router exactly.
- Packages are unsigned. Install only packages that you built yourself or whose SHA-256 you checked.
- An older, different program may use the same name. Read [Installation](#en-install) before replacing it.
- The desktop program runs on Windows and Linux `x86_64`. macOS is not supported.

### How far it is tested

- Read-only tools were run on two real `x86_64` routers (OpenWrt 25.12.7 and 24.10.5).
- Of the 25 tools that are off by default, only `backup_create`, `file_write`, and `packet_capture` have succeeded on a real router. The others ran only in containers.
- Architectures other than `x86_64` were tested only in the QEMU emulator, never on real hardware.
- Real wireless hardware, a real restart, a real loss of network, SSH ports other than 22, and the Linux desktop program with a real router were not tested.
- The unit tests for `powerpc_464fp` crashed once in the emulator for an unknown reason.
- Details are in [Test status and known limits](#en-status).

### No warranty and security reports

- The program is provided "as is", without warranty of any kind, under `GPL-3.0-only`. You use it at your own risk.
- If you distribute the program or a changed version, you must follow the license; see `ThirdParty/RELEASING.md`.
- Report a security problem privately: open the **Security** tab of this repository on GitHub and choose **Report a vulnerability**. Do not post it as a public issue, and do not include real passwords or tokens.

<a id="en-overview"></a>

## 1. What it is

`openwrt-mcp` (version `0.1.0`) is an MCP (Model Context Protocol) server that runs directly on an OpenWrt device. AI clients on the same LAN connect over SSH (stdio) or HTTP to inspect, debug, and develop on the device.

A second program, also called `openwrt-mcp`, runs on your Windows or Linux computer. It is the easiest way to use the server: add it to your AI client once, then just tell the AI which router to work on.

### What it can do

The server provides 60 tools across 10 categories:

- **Device and system**: device model, firmware version, CPU architecture, kernel, uptime, memory, package manager, resource usage, and available debugging capabilities.
- **Processes and programs**: process listing, memory maps/descriptors/threads/limits inspection, ELF binary inspection, sending signals, deploying programs, and running allowed programs.
- **Debugging**: `gdbserver` debug sessions, `strace` syscall tracing, kernel module listing, and kernel crash/OOM/pstore records.
- **Files and logs**: directory listing, reading and writing files, reading the system and kernel log.
- **Services, packages and tasks**: service listing and control, installed package management, and scheduled tasks.
- **Configuration, ubus and maintenance**: UCI configuration reading/applying/confirming/rolling back, ubus object/method inspection and calls, configuration backup and restore, and reboot.
- **Network**: network interface status, DHCP/ARP/wireless client lists, wireless status, firewall rules, listening sockets, DNS resolution tracing, active network probing, packet capture, interface control, and network/wireless/DHCP/firewall configuration.
- **Plugins and proxies**: detection and status of known OpenWrt plugins (DNS, adblock, proxy, VPN, tunnel, DDNS, container, download, file sharing, QoS, traffic monitoring, multi-WAN).
- **Traffic and remote access**: per-client traffic, QoS, multi-WAN, tunnels, ports that may be reachable from the internet, dynamic DNS, and Wake-on-LAN.
- **Containers and storage**: container list, logs and start/stop/restart, disk health, RAID and mounts.

### Highlights

- **Written in C++17**: no STL, no `std::`, no exceptions, no RTTI. `libubox`, `libubus`, and `libuci` are linked statically; at runtime it needs only `libjson-c` (plus the system `libc`, and `libgcc_s` on some architectures).
- **Small footprint**: apk packages are 267–432 KB depending on architecture; the `x86_64` ipk is 320 KB (about 670 KB installed on `x86_64`).
- **Safe defaults**: 35 read-only tools are enabled by default; all 25 tools that change the device or probe actively are disabled by default and require explicit `allow_tool` configuration. 10 of those 25 also require a one-time confirm code, and 5 configuration-changing tools support automatic rollback if not confirmed in time.
- **Capability-aware**: tools whose underlying program or service is missing on the device are hidden from `tools/list`.
- **Sensitive data masking**: text returned from the device has passwords, keys, tokens, and proxy subscription links masked as `***` (best effort).
- **One entry for every router**: add one MCP entry on your computer, then tell the AI the address of the router. No list of routers, no per-router setup in the client; see [One entry for every router (Windows and Linux)](#en-multi).

### How the two transports work

- **SSH (`stdio`)**: the client launches `openwrt-mcp stdio` over SSH. A server process runs only while the client is connected.
- **HTTP (`http`)**: one service process listens on the configured address and port (default `8765` on the `lan` IPv4 address) and handles each connection in a child process.
- **Desktop program**: the client starts `openwrt-mcp stdio` on the computer; it opens an SSH connection to the router you named and uses the `stdio` transport there.

<a id="en-support"></a>

## 2. Supported systems

### Versions and package managers

- **Target OpenWrt version**: OpenWrt `25.12` and later (built with the official OpenWrt `25.12.7` SDK). Older releases were not tested.
- **Package managers**: `apk` and `opkg`.
- **Ready packages**: `apk` packages are available for 35 architectures (`openwrt-mcp-0.1.0-r1-<arch>.apk`); `ipk` is available only for `x86_64` (`openwrt-mcp_0.1.0-r1_x86_64.ipk`). Building `ipk` for other architectures requires a manual SDK build (`BuildSdk.sh` accepts `--format ipk` only with `--arch x86_64`).
- **Download**: there is no public download address yet; obtain the packages from the project owner or build them from source.

### Protocol versions

- **MCP protocol versions**: `2026-07-28` and `2025-11-25`.
- **Supported methods**: `server/discover`, `initialize`, `ping`, `tools/list`, `tools/call`.
- **Capabilities**: only tools are offered (no prompts, no resources).

### Supported architectures (35)

`aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `aarch64_generic`, `arm_arm1176jzf-s_vfp`, `arm_arm926ej-s`, `arm_cortex-a15_neon-vfpv4`, `arm_cortex-a5_vfpv4`, `arm_cortex-a7`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a8_vfpv3`, `arm_cortex-a9`, `arm_cortex-a9_neon`, `arm_cortex-a9_vfpv3-d16`, `arm_fa526`, `arm_xscale`, `armeb_xscale`, `i386_pentium-mmx`, `i386_pentium4`, `loongarch64_generic`, `mips64_mips64r2`, `mips64_octeonplus`, `mips64el_mips64r2`, `mips_24kc`, `mips_mips32`, `mipsel_24kc`, `mipsel_24kc_24kf`, `mipsel_74kc`, `mipsel_mips32`, `powerpc64_e5500`, `powerpc_464fp`, `powerpc_8548`, `riscv64_generic`, `x86_64`.

<a id="en-install"></a>

## 3. Installation

Download the router package and the desktop program from the [Releases page](https://github.com/KyleCyaN/OpenWrt-MCP/releases), or build them yourself; see [Building from source](#en-build). Compare the SHA-256 of each file with `SHA256SUMS` on the same page.

### Check the architecture

Run on the OpenWrt device to print its architecture:

```sh
. /etc/openwrt_release; echo $DISTRIB_ARCH
```

Copy the matching package to the device using `scp -O` (required because the default OpenWrt SSH server has no SFTP server):

```sh
scp -O openwrt-mcp-0.1.0-r1-<arch>.apk root@192.168.1.1:/tmp/
```

### Install with apk

The package is unsigned, so `--allow-untrusted` is required. If `libjson-c` is missing, `apk` downloads it from the feeds (requires internet access), or you can install `libjson-c` first.

```sh
apk add --allow-untrusted /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

### Install with opkg

A ready `ipk` package exists only for `x86_64`. Copy it to the device first:

```sh
scp -O openwrt-mcp_0.1.0-r1_x86_64.ipk root@192.168.1.1:/tmp/
```

Test the installation with `--noaction` first, then install:

```sh
opkg install --noaction /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
opkg install /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
```

### Verify

Check the installed version and verify that `/etc/config/openwrt-mcp` has mode `600` and is owned by `root`:

```sh
openwrt-mcp version
ls -l /etc/config/openwrt-mcp
```

`openwrt-mcp version` prints `0.1.0`. Installed files are `/usr/sbin/openwrt-mcp`, `/etc/init.d/openwrt-mcp`, and `/etc/config/openwrt-mcp` (mode `600`, preserved on upgrade).

### Upgrade or reinstall

To install a newer version, copy the new package and run the same install command; `/etc/config/openwrt-mcp` is kept; afterwards reconnect SSH or restart the HTTP service.

- **With `apk`**: to reinstall the same version, add `--force-reinstall`:

```sh
apk add --allow-untrusted --force-reinstall /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

- **With `opkg`**: `opkg` treats the same version as up to date. Back up `/etc/config/openwrt-mcp`, remove the package, and install again. A modified config file stays in place, and `opkg` writes the new default config to `/etc/config/openwrt-mcp-opkg`:

```sh
cp -p /etc/config/openwrt-mcp /root/openwrt-mcp.config.bak
opkg remove openwrt-mcp
opkg install /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
```

### Uninstall

Remove the package with `apk` or `opkg`:

```sh
apk del openwrt-mcp
```

```sh
opkg remove openwrt-mcp
```

A modified `/etc/config/openwrt-mcp`, `/etc/openwrt-mcp` (snapshots), `/tmp/openwrt-mcp-backup`, and `/tmp/openwrt-mcp-capture` may remain; delete them manually if no longer needed.

### An older program with the same name

If another program using the same file names is already on the device, installation reports an error and the old program is copied to `/root/openwrt-mcp.before-package`. Stop the old program, move its files (`/usr/sbin/openwrt-mcp`, `/etc/init.d/openwrt-mcp`, `/etc/config/openwrt-mcp`) away, and install again. `apk` may still overwrite `/usr/sbin/openwrt-mcp`; the backup holds the old binary.

<a id="en-connect"></a>

## 4. Connecting a client

<a id="en-multi"></a>

### One entry for every router (Windows and Linux)

Add one entry to the AI client, then say things like "check why the network is slow on 192.168.1.1" or "compare the firewall of 192.168.1.1 and 192.168.1.2". There is no list of routers to fill in, and nothing to change when you get another router.

```text
MCP client -> openwrt-mcp (your computer) -> ssh -> openwrt-mcp (router)
```

#### What each router needs

1. `openwrt-mcp` installed; see [Installation](#en-install).
2. SSH key login from your computer, because the program never asks for a password; see [Key setup](#en-ssh-key). Test it with:

```sh
ssh root@192.168.1.1 openwrt-mcp version
```

#### Client configuration

For Antigravity, Claude Desktop, and other clients with the root key `mcpServers`, on Windows:

```json
{
  "mcpServers": {
    "openwrt": {
      "command": "C:\\Tools\\openwrt-mcp\\openwrt-mcp.exe",
      "args": [
        "stdio"
      ]
    }
  }
}
```

On Linux, use the full path of the program, for example `"command": "/home/me/bin/openwrt-mcp"`.

For Claude Code:

```sh
claude mcp add openwrt -- /home/me/bin/openwrt-mcp stdio
```

Remove older entries that start `ssh` for the same routers, otherwise each tool appears twice.

#### The `router` argument

Every tool has the required argument `router`. The AI fills it in from what you say.

| You say | `router` |
|---|---|
| An IPv4 address | `192.168.1.1` |
| A host name | `openwrt.lan` |
| Another user or SSH port | `admin@192.168.1.1:2222` |
| An IPv6 address | `fd00::1` |
| An IPv6 address with a port | `[fd00::1]:2222` |

The default user is `root` and the default port is `22`. Each result starts with the line `router: root@192.168.1.1:22`, so it is always clear which router answered.

#### How it works

- All 60 tools are listed at once, even before any router is connected. If a router does not offer a tool, the call says why: the tool that changes a router is not allowed there yet, or the software it needs is missing.
- The first call to a router opens an SSH connection, which later calls reuse. It is closed after 10 minutes without a call. Up to 16 routers can be connected at the same time, and calls to different routers run side by side.
- If you allow a new tool on a router, just call it again; the client does not need a restart.

#### Options

Write options before `stdio`.

| Option | Purpose |
|---|---|
| `--allow-public` | Also allow routers outside the local network. By default only private, link-local, and loopback addresses are accepted |
| `--ssh PROGRAM` | Use this `ssh` program (full path) instead of the system one |
| `--timeout SECONDS` | How long to wait for one call, `5` to `3600` (default `120`) |

`openwrt-mcp version` prints the version.

#### Security

- The router's address is checked strictly and passed to `ssh` as a separate argument, never through a shell. A host name is looked up first, and only the checked IP address is used.
- The host key of a router is saved the first time you connect to it (`StrictHostKeyChecking=accept-new`). If it changes later, the connection is refused.
- It uses your own SSH keys through the system `ssh` and stores no password, key, or address. It opens no port on the computer.
- Authorization, confirm codes, rollback, and the audit log stay on each router, in its own `/etc/config/openwrt-mcp`.

### Command line

| Command | Purpose |
|---|---|
| `openwrt-mcp stdio` | Run the MCP server over standard input/output (used by SSH clients) |
| `openwrt-mcp http` | Run the HTTP MCP server |
| `openwrt-mcp token` | Generate a new HTTP access token in an interactive terminal |
| `openwrt-mcp version` | Print the server version (`0.1.0`) |

Options:
- `--config-dir <directory>`: configuration directory (default `/etc/config`; supported by `stdio`, `http`, `token`).
- `--bind <address>`: HTTP listen address (`http` only).

Exit codes: `64` usage, `71` HTTP start failure, `74` I/O failure, `78` configuration error.

### SSH without the desktop program

SSH (`stdio`) works without enabling HTTP or creating a token: `enabled` and `token_sha256` are ignored for `stdio`, while the allow lists still apply.

<a id="en-ssh-key"></a>

#### Key setup

Create a dedicated SSH key on your computer and install the public key into `/etc/dropbear/authorized_keys` on the device (mode `600`). Connect once by hand first to accept the host key.

```sh
ssh-keygen -t ed25519 -f ~/.ssh/openwrt_mcp
cat ~/.ssh/openwrt_mcp.pub | ssh root@192.168.1.1 "cat >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys"
```

MCP clients cannot type a password, so key login must work without a prompt. Add an entry to `~/.ssh/config` so the client examples below work unchanged:

```text
Host 192.168.1.1
  User root
  IdentityFile ~/.ssh/openwrt_mcp
  IdentitiesOnly yes
```

Verify that non-interactive key login works without asking anything (this check is not possible with the restricted key below, which always starts `stdio`):

```sh
ssh -T root@192.168.1.1 openwrt-mcp version
```

It must print `0.1.0`.

#### Test

Send one JSON-RPC line on `stdin` through `ssh`:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}' | ssh root@192.168.1.1 openwrt-mcp stdio
```

#### Restricted key

To restrict a key so it can only run `openwrt-mcp stdio`, use one line in `/etc/dropbear/authorized_keys` (note: this was not tested on a device, and `no-port-forwarding` also blocks the port forward needed by `debug_server_start`, so use a separate key for debugging):

```text
command="/usr/sbin/openwrt-mcp stdio",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... openwrt-mcp
```

### HTTP

The HTTP service listens on the IPv4 address of the `lan` interface on port `8765` unless `bind_address` or `port` is changed. Without a configured token, the service refuses to start (`no access token is configured` in the log).

#### Enable step by step

1. Generate a token in an interactive terminal on the device (or over `ssh -t`). It prints a 64-character token once and stores only its SHA-256 (`token_sha256`) in `/etc/config/openwrt-mcp`. A new token replaces the old one, and writing the token removes comments from the config file.

```sh
ssh -t root@192.168.1.1 openwrt-mcp token
```

2. Enable and restart the service:

```sh
uci set openwrt-mcp.main.enabled=1
uci commit openwrt-mcp
/etc/init.d/openwrt-mcp restart
```

3. Connect to `http://192.168.1.1:8765/mcp` (POST only) with `Authorization: Bearer <token>`.

#### Test with curl

```sh
curl -sS -X POST http://192.168.1.1:8765/mcp \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}'
```

For `tools/call`, also include `-H 'Mcp-Name: <tool>'`.

#### Disable

```sh
uci set openwrt-mcp.main.enabled=0
uci commit openwrt-mcp
/etc/init.d/openwrt-mcp stop
```

### Claude Code

Add via CLI (SSH or HTTP):

```sh
claude mcp add --transport stdio openwrt -- ssh -T root@192.168.1.1 openwrt-mcp stdio
```

```sh
claude mcp add --transport http openwrt http://192.168.1.1:8765/mcp --header "Authorization: Bearer <token>"
```

Or configure `.mcp.json` in the project root (`${VAR}` and `${VAR:-default}` are expanded):

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "stdio",
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

HTTP entry in `.mcp.json`:

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "http",
      "url": "http://192.168.1.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${OPENWRT_MCP_TOKEN}"
      }
    }
  }
}
```

Check status with `/mcp` in a session or `claude mcp list`.

### Claude Desktop

Open `claude_desktop_config.json` from **Settings > Developer > Edit Config** (macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`, Linux: `~/.config/Claude/`), add the SSH entry, then quit completely and restart. Logs are at `~/Library/Logs/Claude` (macOS) or `%APPDATA%\Claude\logs` (Windows).

```json
{
  "mcpServers": {
    "openwrt": {
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

### VS Code

VS Code (GitHub Copilot) uses `.mcp.json` in the workspace root (or `~/.copilot/mcp-config.json` for user scope) with root key `mcpServers` and the same `stdio`/`http` fields as Claude Code (`type`, `command`, `args`, `url`, `headers`, `${NAME}` references). The older `.vscode/mcp.json` with key `servers` is deprecated.

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "stdio",
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

### Other clients

For any other MCP client that supports stdio, configure it to run command `ssh` with arguments `["-T", "root@192.168.1.1", "openwrt-mcp", "stdio"]`.

<a id="en-security"></a>

## 5. Authorization and security

Configuration is stored in `/etc/config/openwrt-mcp` under `config server 'main'`. The server requires a regular file owned by `root` and not writable by group or others; the package installs it with mode `600`. Otherwise, the server refuses to start.

### Configuration options

| Option | Kind | Default | Meaning |
|---|---|---|---|
| `config_version` | `option` | `1` | Do not change |
| `enabled` | `option` | `0` | HTTP service on/off; not used by SSH |
| `port` | `option` | `8765` | HTTP port |
| `bind_address` | `option` | empty (`lan` IPv4) | HTTP listen address |
| `token_sha256` | `option` | none | Written by `openwrt-mcp token` |
| `allowed_host` | `list` | none | Extra `Host` names accepted |
| `allowed_origin` | `list` | none | Browser `Origin` values accepted (exact match) |
| `allow_tool` | `list` | none | One tool name per entry; required for all 25 non-read-only tools |
| `write_path` | `list` | none | Absolute directories for `file_write` and `program_deploy`; `/` is ignored |
| `run_path` | `list` | none | Absolute directories for `program_run` and `debug_server_start` `program` |
| `allow_service` | `list` | none | Connection-critical services that `service_control` may touch |
| `allow_ubus` | `list` | none | `'object method'` pairs for `ubus_call` |
| `probe_target` | `list` | none | Public addresses or domains for `network_probe`; `'*'` = all |

### Example configuration

```text
config server 'main'
	option config_version '1'
	option enabled '0'
	option port '8765'
	list allow_tool 'service_control'
	list allow_tool 'network_config'
	list allow_tool 'uci_confirm'
	list allow_tool 'file_write'
	list allow_tool 'program_run'
	list allow_tool 'ubus_call'
	list allow_tool 'network_probe'
	list write_path '/opt/dev'
	list run_path '/opt/dev'
	list allow_service 'firewall'
	list allow_ubus 'file stat'
	list probe_target 'example.com'
```

Never put a system directory such as `/usr/bin` in `run_path`, because every program in it could then be run as root.

### How to open one changing tool

Only committed values count. For example, to allow `service_control`:

1. Add the tool to `allow_tool`:

```sh
uci add_list openwrt-mcp.main.allow_tool='service_control'
```

2. Commit the configuration:

```sh
uci commit openwrt-mcp
```

3. Reconnect SSH (for `stdio`), or restart the HTTP service:

```sh
/etc/init.d/openwrt-mcp restart
```

To remove it later, use `uci del_list openwrt-mcp.main.allow_tool='service_control'` and commit.

### Confirm code flow (10 tools)

The 10 tools that require a one-time confirm code are: `uci_apply`, `package_install`, `system_reboot`, `interface_control`, `wireless_config`, `network_config`, `dhcp_config`, `firewall_config`, `backup_restore`, and `proxy_control`.

The first call without `confirm_code` changes nothing and returns a preview containing `confirmCode`, `confirmExpiresInSeconds` (`300`), and `nextStep`. After the user agrees, call the tool again with the exact same arguments plus `confirm_code`. The code is bound to those arguments, works once, and expires after 5 minutes.

First call (preview only):

```json
{
  "name": "interface_control",
  "arguments": {
    "interface": "wan",
    "action": "restart"
  }
}
```

Second call (executes the change):

```json
{
  "name": "interface_control",
  "arguments": {
    "interface": "wan",
    "action": "restart",
    "confirm_code": "<confirmCode>"
  }
}
```

### Automatic rollback (`uci_apply`, `network_config`, `wireless_config`, `dhcp_config`, `firewall_config`)

1. Apply the change (after confirming with `confirm_code`). The result contains `handle`, `confirmWithinSeconds`, and `snapshot`.
2. Check that the device is still reachable.
3. Call `uci_confirm` with `handle` before the deadline (`rollback_seconds`, `30`–`600`, default `60`). If not confirmed in time, the previous configuration is restored automatically.
4. To undo the change immediately, call `uci_confirm` with `"action": "rollback"`. Remember to also allow `uci_confirm` in `allow_tool`.

Snapshots are stored in `/etc/openwrt-mcp/snapshots` (the newest 10 are kept).

Confirm the change:

```json
{
  "name": "uci_confirm",
  "arguments": {
    "handle": "<handle>"
  }
}
```

Roll back immediately:

```json
{
  "name": "uci_confirm",
  "arguments": {
    "handle": "<handle>",
    "action": "rollback"
  }
}
```

### Audit log

Every tool call is written to syslog:

```sh
logread | grep openwrt-mcp
```

Example log line:

```text
tool=system_info client="my-client" result=OK duration_ms=3
```

Changes also log a masked detail line. Non-ASCII characters in the client name appear as `?`.

### Files that can never be changed

No tool can change the server's own program, configuration, state, or snapshots, nor `/etc/passwd`, `/etc/shadow`, `/etc/group`, `dropbear` or SSH keys, or `rpcd` configuration. No tool changes the `root` password.

### HTTP security and warning

HTTP is not encrypted. Use it only on a trusted LAN and never forward the port to the internet. For remote access, use a VPN or SSH.

- The `Host` header must match the listen address or an `allowed_host` entry (otherwise `403`).
- A browser `Origin` header must match an `allowed_origin` entry exactly (otherwise `403`).
- A missing or wrong token returns `401`.
- 10 failed attempts from one address within 60 seconds block that address for 60 seconds (`429`). A failure is counted when its connection has closed, so the block can start a moment later.
- Request body size is limited to `1 MiB`.

<a id="en-tools"></a>

## 6. Tool reference

`openwrt-mcp` provides 60 tools:
- **35 read-only tools**: enabled by default.
- **25 tools that modify the device or probe actively**: all disabled by default; each must be listed in `allow_tool` in `/etc/config/openwrt-mcp`.
- **Confirm codes**: 10 of the 25 non-read-only tools require a one-time `confirm_code`. Calling the tool without `confirm_code` changes nothing and returns a preview with `confirmCode`, `confirmExpiresInSeconds` (300), and `nextStep`. Calling it again with the exact same arguments plus `confirm_code` applies the change. The code is bound to those arguments, works once, and expires after 5 minutes.
- **Missing tools**: a tool whose required program or service is missing on the device is hidden from `tools/list`. Calling a tool that is not allowed or not available returns the JSON-RPC error `Unknown tool`.

A `tools/call` request passes `name` and `arguments`:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"system_info","arguments":{}}}
```

In the response, `content[0].text` holds the JSON result as text and `structuredContent` holds the same JSON object. When a tool fails, `isError` is `true` and `content[0].text` contains the reason.

### 6.1 Device and system

#### `system_info`
Read the device model, firmware version, CPU architecture, kernel, uptime, memory and package manager. Call this first to learn what the device supports.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"system_info","arguments":{}}
```

**Returns**: `hostname`, `model`, `boardName`, `release`, `target`, `packageArch`, `kernel`, `byteOrder`, `pointerBits`, `uptimeSeconds`, `memoryTotalBytes`, `memoryAvailableBytes`, and `packageManager`.

#### `resource_snapshot`
Read CPU usage, load, memory, storage space and temperatures. CPU usage is measured during `sampleMs`.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `sampleMs` | integer | no | `500` | 100–5000 | How long CPU usage is sampled, in milliseconds |

```json
{"name":"resource_snapshot","arguments":{"sampleMs":500}}
```

**Returns**: `sampleMs`, `cpu` (`cores`, `usagePercent`), `load` (`one`, `five`, `fifteen`), `uptimeSeconds`, `memory` (`totalBytes`, `availableBytes`, `freeBytes`, `cachedBytes`, `bufferBytes`, `swapTotalBytes`, `swapFreeBytes`), `storage` (`path`, `usedPercent`), `temperatures` (`name`, `milliCelsius`), `temperatureStatus`, and `truncated`.

#### `device_capabilities`
List installed debugging programs, kernel debugging features and the tools this server can offer on this device.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"device_capabilities","arguments":{}}
```

**Returns**: `programs` (`name`, `path`), `missingPrograms`, `kernel` (`configAvailable`, `btf`, `debugfsMounted`, `tracefsMounted`, `kallsyms`, `pstore`, `cgroup2`, `corePattern`, `perfEventParanoid`, `kptrRestrict`, `dmesgRestrict`, `ptraceScope`), `tools` (`name`, `available`), and `truncated`.

### 6.2 Processes and programs

#### `process_list`
List running processes with command line, state, memory and CPU usage. CPU usage is measured during `sampleMs`. Passwords in command lines are masked.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `name` | string | no | — | — | Only list processes whose name or masked command line contains this text, ignoring case |
| `sort` | string | no | — | `cpu`, `memory`, `pid` | Sort order of the returned processes |
| `limit` | integer | no | — | 1–500 | Maximum number of processes to return |
| `sampleMs` | integer | no | — | 0–5000 | Milliseconds to sample CPU usage; 0 skips CPU measurement |
| `includeKernelThreads` | boolean | no | — | — | Include kernel threads and processes with an empty command line |

```json
{"name":"process_list","arguments":{"sort":"cpu","limit":20,"sampleMs":500}}
```

**Returns**: `total`, `matched`, `truncated`, and `processes` (`pid`, `ppid`, `name`, `command`, `state`, `threads`, `residentBytes`, `virtualBytes`, `cpuPercent`).

#### `process_inspect`
Read memory maps, open file descriptors, threads and limits of one process. Environment variables are never returned.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `pid` | integer | yes | — | 1–4194304 | Process id to inspect |
| `sections` | array | no | — | 1–4 项；可选项：`maps`、`descriptors`、`threads`、`limits` | Which sections to return; defaults to all |

```json
{"name":"process_inspect","arguments":{"pid":1,"sections":["maps","limits"]}}
```

**Returns**: `pid`, `ppid`, `name`, `command`, `state`, `residentBytes`, `virtualBytes`, `executable`, `userId`, `peakResidentBytes`, and requested sections (`maps`, `descriptors`, `threads`, `limits`) with `entries`, `total`, `truncated`, and `error` where applicable.

#### `process_signal`
Send a signal to one process and report whether it exited. PID 1, SSH sessions, core system daemons and this server are refused.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `processId` | integer | yes | — | 1–4194304 | Target process ID |
| `signal` | string | yes | — | `TERM`, `KILL`, `INT`, `HUP`, `USR1`, `USR2`, `QUIT`, `STOP`, `CONT` | Signal name to send |
| `startTicks` | integer | no | — | 0– | Optional process start ticks from process_list |
| `waitMs` | integer | no | `2000` | 0–10000 | Milliseconds to wait for process exit |

```json
{"name":"process_signal","arguments":{"processId":1234,"signal":"TERM","waitMs":2000}}
```

**Returns**: `processId`, `name`, `signal`, `delivered`, `exited`, and `elapsedMs`.

#### `program_deploy`
Install an uploaded program: checks SHA-256, ELF architecture and free space, keeps the previous version, and replaces the target atomically. The target directory must be allowed by the user with `write_path`.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `stagedPath` | string | yes | — | — | Normalized absolute path to the uploaded program file. |
| `sha256` | string | yes | — | — | Expected SHA-256 digest as 64 hexadecimal characters. |
| `targetPath` | string | yes | — | — | Normalized absolute destination path under an allowed write_path. |
| `service` | string | no | — | — | Optional init.d service name to restart after deployment. |

```json
{"name":"program_deploy","arguments":{"stagedPath":"/tmp/myprog","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","targetPath":"/opt/dev/myprog"}}
```

**Returns**: `targetPath`, `sizeBytes`, `sha256`, `backupPath`, `service` (`name`, `exitCode`, `outcome`), and `rollbackHint`.

**Notes**: Target directory needs `write_path`; restarting a connection-critical service needs `allow_service`. Upload the file first with `scp -O`, and get the SHA-256 with `sha256sum /tmp/myprog` on the device.

#### `program_run`
Run one program from a directory the user allowed with `run_path`. Arguments are passed as an array without a shell. The program runs as root and is killed at the timeout.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `program` | string | yes | — | — | Normalized absolute path to an executable under an allowed run_path. |
| `arguments` | array | no | — | 0–64 项 | Optional command-line arguments passed directly without a shell. |
| `timeoutSeconds` | integer | no | `10` | 1–45 | Execution timeout in seconds. |

```json
{"name":"program_run","arguments":{"program":"/opt/dev/myprog","arguments":["--version"],"timeoutSeconds":10}}
```

**Returns**: `program`, `exitCode`, `signal`, `timedOut`, `elapsedMs`, `stdout`, `stderr`, `stdoutTruncated`, and `stderrTruncated`.

**Notes**: Needs `run_path`. Runs as root.

#### `elf_inspect`
Read the architecture, byte order, float ABI, dynamic linker and required libraries of an ELF file, and report libraries that are missing on this device.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `path` | string | yes | — | — | Path of the ELF file to inspect |

```json
{"name":"elf_inspect","arguments":{"path":"/usr/sbin/openwrt-mcp"}}
```

**Returns**: `path`, `sizeBytes`, `type`, `machine`, `bits`, `byteOrder`, `floatAbi`, `isDynamic`, `interpreter`, `interpreterExists`, `soname`, `runPath`, `stripped`, `hasDebugInfo`, `matchesDevice`, `libraries` (`name`, `found`), `missingLibraries`, `incomplete`, and `truncated`.

### 6.3 Debugging

#### `debug_server_start`
Start `gdbserver` for a running process or a program. It only listens on `127.0.0.1` of the device; forward the port over SSH. The target is attached when the debugger connects. It ends automatically at the time limit.

**Default**: off by default, needs `allow_tool`  **Requires**: `gdbserver`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `processId` | integer | no | — | 1–4194304 | Running process ID to attach to |
| `program` | string | no | — | — | Normalized absolute path to program to run |
| `arguments` | array | no | — | — | Program arguments (only with program) |
| `port` | integer | no | `2345` | 1024–65535 | TCP port on 127.0.0.1 |
| `lifetimeSeconds` | integer | no | `600` | 60–3600 | Session lifetime in seconds |

```json
{"name":"debug_server_start","arguments":{"processId":1234,"port":2345,"lifetimeSeconds":600}}
```

**Returns**: `sessionId`, `port`, `processId`, `expiresInSeconds`, `sshForward`, and `gdbCommand`.

**Notes**: With `program`, the program must be inside a `run_path`. Give either `processId` or `program`. Returns ready-made `sshForward` and `gdbCommand`.

#### `debug_server_stop`
Stop a running `gdbserver` debug session by session ID.

**Default**: off by default, needs `allow_tool`  **Requires**: `gdbserver`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `sessionId` | string | yes | — | — | Debug session ID |

```json
{"name":"debug_server_stop","arguments":{"sessionId":"0123456789abcdef"}}
```

**Returns**: `sessionId` and `state`.

**Notes**: `sessionId` comes from `debug_server_start`.

#### `process_trace`
Trace the system calls of a running process for a short time with `strace`. The process is slowed down while it is traced. File contents and buffers are not returned.

**Default**: off by default, needs `allow_tool`  **Requires**: `strace`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `processId` | integer | yes | — | 1–4194304 | Running process ID to trace |
| `seconds` | integer | no | `5` | 1–30 | Trace duration in seconds |
| `filter` | string | no | — | `file`, `network`, `process`, `signal`, `desc`, `memory` | System call category filter |
| `maxCalls` | integer | no | `100` | 1–500 | Maximum number of calls to return |

```json
{"name":"process_trace","arguments":{"processId":1234,"seconds":5,"filter":"file","maxCalls":100}}
```

**Returns**: `processId`, `seconds`, `calls` (`name`, `arguments`, `result`, `error`, `durationUs`), `summary`, `errors`, `totalUs`, `truncated`, and `skippedLines`.

#### `module_list`
List loaded kernel modules from `/proc/modules` and optionally read module parameters.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `nameFilter` | string | no | — | — | Optional substring filter for module name |
| `includeParameters` | boolean | no | `false` | — | Whether to read module parameters and version |
| `limit` | integer | no | `200` | 1–500 | Maximum number of modules to return |

```json
{"name":"module_list","arguments":{"includeParameters":false,"limit":200}}
```

**Returns**: `modules` (`name`, `sizeBytes`, `referenceCount`, `usedBy`, `state`, `version`, `parameters`), `totalCount`, and `truncated`.

#### `crash_list`
List recent kernel crashes, OOM kills, core dumps, and pstore records.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `sinceHours` | integer | no | — | 1–8760 | Only include crashes with known timestamps within the last N hours. |
| `limit` | integer | no | `20` | 1–100 | Maximum number of crashes to return. |

```json
{"name":"crash_list","arguments":{"sinceHours":24,"limit":20}}
```

**Returns**: `crashes` (`kind`, `time`, `program`, `processId`, `signal`, `path`, `sizeBytes`, `summary`), `sources`, `unavailable`, `truncated`, and `corePattern`.

### 6.4 Files and logs

#### `file_list`
List a directory with size, permissions and modification time. Protected locations such as private keys are marked and never opened.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `path` | string | yes | — | — | Directory path to list |
| `depth` | integer | no | `1` | 1–4 | How many directory levels to list |
| `limit` | integer | no | `200` | 1–1000 | Maximum number of entries to return |

```json
{"name":"file_list","arguments":{"path":"/etc/config","depth":1,"limit":200}}
```

**Returns**: `path`, `protected`, `mountPoint`, `count`, `truncated`, and `entries` (`path`, `type`, `sizeBytes`, `mode`, `userId`, `groupId`, `modified`, `target`).

#### `file_read`
Read part of a regular file as text, or base64 for binary data. Passwords and keys are masked before the offset is applied. Private keys, password files and this server's own configuration cannot be read.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `path` | string | yes | — | — | Path of the file to read |
| `offset` | integer | no | `0` | 0–9007199254740991 | Byte offset to start reading from |
| `length` | integer | no | `16384` | 1–65536 | Maximum number of bytes to return |

```json
{"name":"file_read","arguments":{"path":"/etc/openwrt_release","offset":0,"length":16384}}
```

**Returns**: `path`, `sizeBytes`, `offset`, `returnedBytes`, `encoding` (`text` or `base64`), `content`, `redacted`, `truncated`, and `nextOffset`.

#### `file_write`
Replace or create a text file in a directory the user allowed with `write_path`. To change an existing file, pass the `sha256` of its current content. The old file is kept as a backup.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `path` | string | yes | — | — | Normalized absolute path inside an allowed write_path directory. |
| `content` | string | yes | — | — | Text content to write. |
| `expected_sha256` | string | no | — | — | SHA-256 hex digest of the existing file content, required when replacing an existing file. |

```json
{"name":"file_write","arguments":{"path":"/opt/dev/example.txt","content":"hello\n"}}
```

**Returns**: `path`, `created`, `sizeBytes`, `sha256`, `backupPath`, and `outcome`.

**Notes**: Needs `write_path`. Content at most 262144 bytes. Old file kept as `<path>.bak-YYYYMMDDHHMMSS` (UTC).

#### `log_read`
Read the system log or the kernel log, newest entries last. Reading does not clear the log. Passwords and keys are masked.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `source` | string | no | `system` | `system`, `kernel` | Which log to read |
| `lines` | integer | no | `100` | 1–1000 | Maximum number of log entries to return |
| `keyword` | string | no | — | — | Only keep entries whose process name or message contains this text, ignoring case |
| `minimumLevel` | string | no | `debug` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug` | Keep entries whose level number is not larger than this level |
| `process` | string | no | — | — | Only keep entries from this process name, ignoring case |

```json
{"name":"log_read","arguments":{"source":"system","lines":100,"minimumLevel":"warning"}}
```

**Returns**: `source`, `matched`, `truncated`, and `entries` (`time`, `uptimeMs`, `level`, `process`, `pid`, `message`, `messageTruncated`).

### 6.5 Services, packages and tasks

#### `service_list`
List init scripts and procd services with running state, process ids, exit codes and start at boot.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `name` | string | no | — | — | Only list services whose names contain this text, ignoring case. |
| `state` | string | no | `all` | `all`, `running`, `stopped` | Which services to list by running state. |

```json
{"name":"service_list","arguments":{"state":"running"}}
```

**Returns**: `total`, `truncated`, and `services` (`name`, `enabled`, `startOrder`, `hasScript`, `registered`, `running`, `note`, `instances`, `pid`, `exitCode`, `command`, `runStateAvailable`).

#### `service_control`
Start, stop, restart, reload, enable or disable an init script. Services that can cut the connection must be allowed by the user with `allow_service`.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `service` | string | yes | — | — | Service name |
| `action` | string | yes | — | `start`, `stop`, `restart`, `reload`, `enable`, `disable` | Action to perform |

```json
{"name":"service_control","arguments":{"service":"dnsmasq","action":"restart"}}
```

**Returns**: `service`, `action`, `outcome`, `enabled`, `running`, `exitCode`, and `output`.

**Notes**: Never controllable: `openwrt-mcp`, `rpcd`, `ubus`, `boot`, `done`, `umount`, `sysctl`, `system`. Need `allow_service`: `network`, `firewall`, `dropbear`, `sshd`, `uhttpd`, `nginx`, `wpad`, `netifd`.

#### `package_query`
Search installed packages, show one package with its dependencies and files, or find the package that owns a file. Uses the local package database only and never goes online.

**Default**: read-only, on by default  **Requires**: an apk or opkg package database

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `name` | string | no | — | — | Exact name of an installed package to show. |
| `search` | string | no | — | — | List packages whose names contain this text. |
| `file` | string | no | — | — | Absolute path to find the owning package of. |
| `limit` | integer | no | `200` | 1–1000 | Maximum number of packages or files to return. |

```json
{"name":"package_query","arguments":{"search":"dnsmasq","limit":50}}
```

**Returns**: `manager`, `total`, `truncated`, and `packages` (`name`, `version`, `installed`, `architecture`, `description`, `dependencies`, `installedBytes`, `files`, `fileCount`) or `file` and `owner` when querying by file.

#### `package_install`
Install one package by name or from a local package file. The first call only simulates and returns a one-time confirm code. Package feeds are not updated.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: `apk` or `opkg`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `package` | string | yes | — | — | Package name or local package file path under /tmp/. |
| `confirm_code` | string | no | — | — | One-time confirmation code returned by the preview call. |

```json
{"name":"package_install","arguments":{"package":"htop"}}
```

**Returns**: on preview, `applied` (false), `changes`, `warnings`, `confirmCode`, `confirmExpiresInSeconds`, and `nextStep`; on apply, `applied`, `outcome`, `exitCode`, `output`, `freeBytesBefore`, and `freeBytesAfter`, or `outcome` and `message` while the installation is still running. `previousResult` holds the result of an earlier installation (`package`, `exitCode`, `output`).

**Notes**: Does not update package feeds. A long install returns `outcome` = `running`; call again with only `package` to get the result. Cannot change the `openwrt-mcp` package itself.

#### `cron_list`
List scheduled tasks from `/etc/crontabs` with their next run time in UTC and device local time, and whether `crond` is running. Secrets in commands are masked.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `user` | string | no | — | — | Only list this user's crontab, such as root. |

```json
{"name":"cron_list","arguments":{"user":"root"}}
```

**Returns**: `crondRunning`, `totalJobs`, `truncated`, and `jobs` (`user`, `schedule`, `command`, `atReboot`, `note`, `ignored`).

### 6.6 Configuration, ubus and maintenance

#### `uci_get`
Read a UCI configuration as JSON, including uncommitted changes. Without `config` it lists configuration names. Passwords, keys and proxy subscription addresses are masked.

**Default**: read-only, on by default  **Requires**: `/etc/config`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `config` | string | no | — | — | Configuration name in /etc/config. |
| `section` | string | no | — | — | Section name, or @type[index] where a negative index counts from the end. |
| `option` | string | no | — | — | Option name; requires section. |

```json
{"name":"uci_get","arguments":{"config":"network","section":"lan"}}
```

**Returns**: `configs` (`total`, `truncated`), or `config`, `sectionCount`, `sections` (`name`, `type`, `anonymous`, `options`), `option`, `value`, and `pendingChanges` (`operation`, `section`, `option`, `value`).

**Notes**: The `openwrt-mcp` configuration cannot be read.

#### `uci_apply`
Preview and apply UCI configuration changes with automatic rollback. The first call only returns a diff and a one-time confirm code. After applying, call `uci_confirm` before the deadline or the device restores the old configuration.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `changes` | array | yes | — | 1–200 项 | Ordered list of UCI edits to apply. |
| `rollback_seconds` | integer | no | `60` | 30–600 | Seconds before automatic rollback if not confirmed. |
| `confirm_code` | string | no | — | — | One-time confirmation code from the preview. |

Items of `changes`:

| Field | Type | Required | Description |
|---|---|---|---|
| action | string | yes | `add`, `set`, or `remove` |
| config | string | yes | UCI package name |
| section | string | no | Section name |
| type | string | no | Section type (required for `add`) |
| option | string | no | Option name |
| value | string | no | Single value (for `set`) |
| values | array | no | List values (for `set`) |
| options | object | no | Initial options (for `add`) |

```json
{"name":"uci_apply","arguments":{"changes":[{"action":"set","config":"dhcp","section":"lan","option":"leasetime","value":"6h"}],"rollback_seconds":60}}
```

**Returns**: on preview, `changes` (`config`, `section`, `option`, `old`, `new`), `changeCount`, `truncated`, `warnings`, `rollbackSeconds`, `confirmCode`, `confirmExpiresInSeconds`, and `nextStep`; on apply, `applied`, `handle`, `confirmWithinSeconds`, `snapshot`, and `nextStep`.

**Notes**: Preview → confirm code → apply → `uci_confirm` with the returned `handle` within `rollback_seconds` (default 60), otherwise automatic rollback. Use the section `name` shown by `uci_get`, also for anonymous sections; forms like `@system[0]` are not accepted.

#### `uci_confirm`
Confirm a pending configuration change made by this server, or roll it back immediately. Without confirmation the device rolls back automatically at the deadline.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `handle` | string | yes | — | — | 16-character hex handle returned by uci_apply. |
| `action` | string | no | `confirm` | `confirm`, `rollback` | Whether to confirm or roll back the pending change. |

```json
{"name":"uci_confirm","arguments":{"handle":"0123456789abcdef","action":"confirm"}}
```

**Returns**: `handle`, `state`, and `message`.

**Notes**: Allow this tool together with every configuration tool, otherwise changes always roll back.

#### `ubus_list`
List ubus objects with their methods and argument types.

**Default**: read-only, on by default  **Requires**: ubus

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `object` | string | no | — | — | Object name to list; a trailing * matches a prefix. |

```json
{"name":"ubus_list","arguments":{"object":"system*"}}
```

**Returns**: `total`, `truncated`, and `objects`.

#### `ubus_call`
Call one ubus method. Read-only methods on the built-in list are always possible; others must be allowed by the user with `allow_ubus`. Methods covered by other tools are refused.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `object` | string | yes | — | — | ubus object name |
| `method` | string | yes | — | — | ubus method name |
| `arguments` | object | no | — | — | Optional JSON object arguments |
| `timeoutSeconds` | integer | no | `10` | 1–30 | Call timeout in seconds |

```json
{"name":"ubus_call","arguments":{"object":"system","method":"info","timeoutSeconds":10}}
```

**Returns**: `object`, `method`, `reply`, and `truncated`.

**Notes**: Built-in read-only methods work once the tool is allowed: `system board`, `system info`, `service list`, `network.interface dump`, `network.interface.<name> status`, `network.device status`, `network.wireless status`, `dhcp ipv4leases`, `dhcp ipv6leases`, `iwinfo devices/info/assoclist/scan`, `hostapd.<name> get_clients/get_status`, `mwan3 status`, `luci-rpc getBoardJSON/getHostHints/getNetworkDevices/getDHCPLeases`, `lxc list`. Every other method needs `allow_ubus`.

#### `backup_create`
Create a configuration backup with `sysupgrade -b`. The archive contains passwords and keys, so it stays on the device and only root can read it.

**Default**: off by default, needs `allow_tool`  **Requires**: `sysupgrade`

No parameters.

```json
{"name":"backup_create","arguments":{}}
```

**Returns**: `path`, `sizeBytes`, `sha256`, `createdAt`, and `warning`.

**Notes**: Files are saved in `/tmp/openwrt-mcp-backup` (lost on reboot; copy them away with `scp -O`).

#### `backup_restore`
Restore configuration files from a backup made by `backup_create` on this same device. `openwrt-mcp` settings, passwords, SSH keys and scripts are never restored. The first call only returns the file list and a one-time confirm code. A reboot is needed afterwards.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: `tar`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `path` | string | yes | — | — | Absolute path to the backup archive. |
| `sha256` | string | yes | — | — | Expected SHA-256 hex digest of the backup archive. |
| `board` | string | yes | — | — | Board name of the device that created the backup. |
| `confirm_code` | string | no | — | — | One-time confirmation code from the preview response. |

```json
{"name":"backup_restore","arguments":{"path":"/tmp/openwrt-mcp-backup/backup-20260101-120000-0123abcd.tar.gz","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","board":"example,router-v1"}}
```

**Returns**: on preview, `path`, `board`, `filesToRestore`, `filesToRestoreCount`, `skipped` (`path`, `reason`), `skippedCount`, `needsReboot`, `applied` (false), `confirmCode`, `confirmExpiresInSeconds`, and `nextStep`; on apply, `applied`, `restoredCount`, `skippedCount`, `snapshotId`, `needsReboot`, and `outcome`. After a failed restore, `oldFilesDirectory` names the directory with the old files.

**Notes**: `board` must equal `boardName` from `system_info`; `path` and `sha256` come from `backup_create`.

#### `system_reboot`
Reboot the device after a delay. The first call only returns a one-time confirm code. Unconfirmed configuration changes and files in `/tmp` are lost.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `delaySeconds` | integer | no | `10` | 5–300 | Delay in seconds before rebooting |
| `confirm_code` | string | no | — | — | One-time confirmation code from the preview step |

```json
{"name":"system_reboot","arguments":{"delaySeconds":10}}
```

**Returns**: on preview, `delaySeconds`, `uptimeSeconds`, `message`, `applied` (false), `confirmCode`, `confirmExpiresInSeconds`, and `nextStep`; on apply, `applied`, `delaySeconds`, and `scheduledAt`.

### 6.7 Network

#### `network_status`
Read network interfaces with their state, addresses, routes, DNS servers and device traffic and error counters.

**Default**: read-only, on by default  **Requires**: ubus `network.interface`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `interface` | string | no | — | — | UCI interface name to match exactly, such as "wan". |

```json
{"name":"network_status","arguments":{"interface":"wan"}}
```
**Returns**: `interfaces` (interface list with `routes`), `devices` (device list with `statistics` and `errors`), `total`, `truncated`.

#### `client_list`
List devices seen on the local network from DHCP leases, the neighbour table and wireless associations.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `query` | string | no | — | — | Case-insensitive text to find in host name, IP address or MAC address. |
| `limit` | integer | no | `200` | 1–1000 | Maximum number of clients to return. |

```json
{"name":"client_list","arguments":{"query":"192.168.1","limit":50}}
```
**Returns**: `clients` (each with `device`, `hostName`, `macAddress`, `addresses`, `leaseExpiresAt`, `leasePermanent`, `neighbourState`, `connection`, `signalDbm`, `sources`), `total`, `truncated`.

#### `wireless_status`
Read wireless interfaces with channel, signal, bit rate, encryption and connected clients.

**Default**: read-only, on by default  **Requires**: ubus object `iwinfo` (package `rpcd-mod-iwinfo`)

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `device` | string | no | — | — | Wireless device name to read, such as wlan0. |

```json
{"name":"wireless_status","arguments":{"device":"wlan0"}}
```
**Returns**: `devices` (each with `device`, `hardwareModes`, `qualityPercent`, `signalDbm`, `noiseDbm`, `clientCount`, `clients` with `inactiveMs`, `receiveRateKbps`, `transmitRateKbps`, or `error`), `total`, `truncated`.

#### `firewall_status`
Read the active firewall chains and rules from nftables and iptables. Set elements are not listed. Use table and chain to narrow the result.

**Default**: read-only, on by default  **Requires**: `nft`, `iptables` or `ip6tables`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `table` | string | no | — | — | Firewall table name to match exactly. |
| `chain` | string | no | — | — | Chain name to match exactly. |
| `backend` | string | no | `all` | `all`, `nft`, `iptables`, `ip6tables` | Firewall backend to read. |
| `limit` | integer | no | `200` | 1–1000 | Maximum number of rules to return. |
| `offset` | integer | no | `0` | 0–100000 | Number of matching rules to skip. |

```json
{"name":"firewall_status","arguments":{"backend":"nft","limit":100,"offset":0}}
```
**Returns**: `backends`, `chains` (each with `backend`, `family`, `table`, `chain`, `definition`, `policy`), `rules` (each with `rule`, `packets`, `bytes`, `ruleTruncated`), `chainTotal`, `ruleTotal`, `nextOffset`, `truncated`.

#### `socket_list`
Lists listening TCP sockets and bound UDP sockets, not established connections.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `protocol` | string | no | — | `tcp`, `udp` | Filter by protocol (tcp or udp, including IPv6). |
| `port` | integer | no | — | 1–65535 | Filter by port number. |
| `limit` | integer | no | `200` | 1–500 | Maximum number of sockets to return. |

```json
{"name":"socket_list","arguments":{"protocol":"tcp","limit":100}}
```
**Returns**: `sockets` (each with `protocol`, `address`, `port`, `state`, `processId`, `program`), `totalCount`, `truncated`.

#### `dns_chain`
Trace the DNS resolution chain hop by hop from a starting server.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `name` | string | yes | — | — | Domain name to trace |
| `server` | string | no | `127.0.0.1` | — | Starting DNS server IP address |
| `port` | integer | no | `53` | 1–65535 | Starting DNS server port |
| `type` | string | no | `A` | `A`, `AAAA` | DNS record type to query |

```json
{"name":"dns_chain","arguments":{"name":"example.com","server":"127.0.0.1","port":53,"type":"A"}}
```
**Returns**: `name`, `type`, `hops` (each with `index`, `address`, `port`, `isLocal`, `program`, `processId`, `reply`, `hasReply`, `responseCode`, `responseName`, `elapsedMs`, `usedTcp`, `answers` with `value` and `timeToLive`, `error`, `upstreamSource`, `upstreams`, `kind`, `alreadyVisited`), `truncated`.

**Notes**: Sends DNS queries.

#### `network_probe`
Send a few ping, TCP connect or DNS probes to one host. Private addresses are allowed; public targets must be allowed by the user with probe_target. This is not a port scanner.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `target` | string | yes | — | — | Target IP address or domain name to probe. |
| `type` | string | yes | — | `ping`, `tcp`, `dns` | Probe type. |
| `port` | integer | no | — | 1–65535 | Target port (required for tcp, optional default 53 for dns, not allowed for ping). |
| `query` | string | no | — | — | Domain name to query (required for dns only). |
| `count` | integer | no | `3` | 1–5 | Number of probe attempts. |
| `timeoutMs` | integer | no | `1000` | 100–5000 | Timeout per attempt in milliseconds. |

```json
{"name":"network_probe","arguments":{"target":"192.168.1.1","type":"ping","count":3,"timeoutMs":1000}}
```
**Returns**: `target`, `address`, `type`, `port`, `attempts` (each with `success`, `elapsedUs`, `error`, `responseCode`, `dnsAnswers` with `value` and `ttl`), `successCount`, `minimumUs`, `averageUs`, `maximumUs`.

**Notes**: Private addresses always allowed; public targets need `probe_target`.

#### `packet_capture`
Capture packets on one interface for a short time with tcpdump. Returns a summary and the path of the pcap file on the device; packet contents are not returned. By default only headers are saved.

**Default**: off by default, needs `allow_tool`  **Requires**: `tcpdump`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `interface` | string | yes | — | — | Network interface name |
| `protocol` | string | no | — | `tcp`, `udp`, `icmp`, `icmp6`, `arp`, `ip`, `ip6` | Protocol filter |
| `host` | string | no | — | — | IPv4 or IPv6 host address filter |
| `port` | integer | no | — | 1–65535 | TCP or UDP port filter |
| `seconds` | integer | no | `10` | 1–40 | Capture duration in seconds |
| `packets` | integer | no | `1000` | 1–10000 | Maximum packets to capture |
| `snapBytes` | integer | no | `96` | 64–1514 | Snapshot length in bytes |
| `includeSsh` | boolean | no | `false` | — | Include current SSH connection traffic |

```json
{"name":"packet_capture","arguments":{"interface":"br-lan","protocol":"tcp","seconds":5,"packets":200}}
```
**Returns**: `path`, `sizeBytes`, `interface`, `packets`, `bytes`, `firstTime`, `lastTime`, `protocols` (each with `name`, `packets`, `bytes`), `conversations` (each with `protocol`, `source`, `sourcePort`, `destination`, `destinationPort`, `packets`, `bytes`), `hasMoreConversations`, `isIncomplete`, `sshExcluded`, `stoppedBy`.

**Notes**: Files are saved in `/tmp/openwrt-mcp-capture`. Copy the pcap file to your computer with `scp -O` and open it in Wireshark.

#### `interface_control`
Bring one logical interface up or down, or restart it. The interface that carries the current connection is refused. The first call only returns the current state and a one-time confirm code.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `interface` | string | yes | — | — | Logical network interface name. |
| `action` | string | yes | — | `up`, `down`, `restart` | Action to perform on the interface. |
| `confirm_code` | string | no | — | — | One-time confirmation code from the preview response. |

```json
{"name":"interface_control","arguments":{"interface":"wan","action":"restart"}}
```
**Returns**: `interface`, `action`, `up`, `device`, `isUp`, `applied`, `wasUp`, `outcome`, plus `confirmCode`, `confirmExpiresInSeconds`, and `nextStep` on preview.

#### `network_config`
Change one logical interface or the ports of one VLAN, with preview, confirm code and automatic rollback. Handles both DSA and swconfig devices.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `operation` | string | yes | — | `interface`, `vlan_ports` | Operation to perform. |
| `interface` | string | no | — | — | Logical interface name. |
| `proto` | string | no | — | `static`, `dhcp`, `dhcpv6`, `pppoe`, `none` | Interface protocol. |
| `ipaddr` | string | no | — | — | IPv4 address or CIDR prefix. |
| `netmask` | string | no | — | — | IPv4 netmask. |
| `gateway` | string | no | — | — | IPv4 gateway. |
| `dns` | array | no | — | 0–4 项 | DNS server addresses. |
| `mtu` | integer | no | — | 576–9200 | Interface MTU. |
| `username` | string | no | — | — | PPPoE username. |
| `password` | string | no | — | — | PPPoE password. |
| `disabled` | boolean | no | — | — | Disable interface. |
| `vlan` | integer | no | — | 1–4094 | VLAN ID. |
| `ports` | array | no | — | 1–16 项 | VLAN ports. |
| `rollback_seconds` | integer | no | `60` | 30–600 | Seconds before automatic rollback. |
| `confirm_code` | string | no | — | — | Confirmation code from preview. |

```json
{"name":"network_config","arguments":{"operation":"interface","interface":"lan","proto":"static","ipaddr":"192.168.1.1","netmask":"255.255.255.0","rollback_seconds":60}}
```
**Returns**: On preview: `changes` (`config`, `section`, `option`, `old`, `new`), `changeCount`, `warnings`, `rollbackSeconds`, `confirmCode`, `confirmExpiresInSeconds`, `nextStep`. On apply: `applied`, `handle`, `confirmWithinSeconds`, `snapshot`, `nextStep`.

**Notes**: Preview → confirm code → apply → `uci_confirm` with the returned `handle` within `rollback_seconds` (default 60), otherwise automatic rollback.

#### `wireless_config`
Change settings of an existing radio or wireless network, with preview, confirm code and automatic rollback. Passwords can be set but are never returned.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: `/etc/config/wireless`

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `section` | string | yes | — | — | Existing wifi-device or wifi-iface section name |
| `rollback_seconds` | integer | no | `60` | 30–600 | Seconds before automatic rollback if not confirmed |
| `confirm_code` | string | no | — | — | Confirmation code from preview |
| `channel` | string | no | — | — | Radio channel: auto or 1 to 233 |
| `htmode` | string | no | — | `HT20`, `HT40`, `HT40+`, `HT40-`, `VHT20`, `VHT40`, `VHT80`, `VHT160`, `HE20`, `HE40`, `HE80`, `HE160`, `EHT20`, `EHT40`, `EHT80`, `EHT160`, `EHT320` | Channel width mode |
| `country` | string | no | — | — | Two-letter uppercase country code |
| `txpower` | integer | no | — | 0–30 | Transmit power in dBm |
| `disabled` | boolean | no | — | — | Disable the radio or wireless network |
| `ssid` | string | no | — | — | Wireless network SSID |
| `encryption` | string | no | — | `none`, `owe`, `psk2`, `psk2+ccmp`, `psk-mixed`, `sae`, `sae-mixed` | Wireless encryption mode |
| `password` | string | no | — | — | Wireless passphrase or 64-character hex key |
| `hidden` | boolean | no | — | — | Hide the wireless network SSID |
| `isolate` | boolean | no | — | — | Isolate wireless clients from each other |

```json
{"name":"wireless_config","arguments":{"section":"default_radio0","ssid":"OpenWrt","encryption":"psk2","password":"<new-password>","rollback_seconds":60}}
```
**Returns**: On preview: `changes` (`config`, `section`, `option`, `old`, `new`), `changeCount`, `warnings`, `rollbackSeconds`, `confirmCode`, `confirmExpiresInSeconds`, `nextStep`. On apply: `applied`, `handle`, `confirmWithinSeconds`, `snapshot`, `nextStep`.

**Notes**: Preview → confirm code → apply → `uci_confirm` with the returned `handle` within `rollback_seconds` (default 60), otherwise automatic rollback.

#### `dhcp_config`
Change the DHCP pool of an interface, or add, change or remove a static lease, with preview, confirm code and automatic rollback.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `operation` | string | yes | — | `pool`, `lease_set`, `lease_remove` | Operation to perform. |
| `interface` | string | no | — | — | Interface name for pool operation. |
| `start` | integer | no | — | 1–65534 | Starting IP offset for DHCP pool. |
| `limit` | integer | no | — | 1–65534 | Maximum number of leased addresses. |
| `leasetime` | string | no | — | — | Lease duration such as 12h, 30m, 7d or infinite. |
| `ignore` | boolean | no | — | — | Disable DHCP server on this interface. |
| `name` | string | no | — | — | Hostname for static lease. |
| `mac` | string | no | — | — | Unicast MAC address (aa:bb:cc:dd:ee:ff). |
| `ip` | string | no | — | — | IPv4 address for static lease. |
| `rollback_seconds` | integer | no | `60` | 30–600 | Seconds before automatic rollback. |
| `confirm_code` | string | no | — | — | Confirmation code from preview. |

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60}}
```
**Returns**: On preview: `changes` (`config`, `section`, `option`, `old`, `new`), `changeCount`, `warnings`, `rollbackSeconds`, `confirmCode`, `confirmExpiresInSeconds`, `nextStep`. On apply: `applied`, `handle`, `confirmWithinSeconds`, `snapshot`, `nextStep`.

**Notes**: Preview → confirm code → apply → `uci_confirm` with the returned `handle` within `rollback_seconds` (default 60), otherwise automatic rollback.

#### `firewall_config`
Add, change or remove one firewall rule or port forward, with preview, confirm code and automatic rollback. Opening a port to the internet is flagged with a separate warning.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `operation` | string | yes | — | `rule_add`, `redirect_add`, `enable`, `disable`, `remove` | Operation to perform. |
| `name` | string | no | — | — | Rule or port forward name. |
| `src` | string | no | — | — | Source zone name or *. |
| `dest` | string | no | — | — | Destination zone name or *. |
| `proto` | string | no | — | `tcp`, `udp`, `tcpudp`, `icmp`, `all` | Protocol. |
| `src_ip` | string | no | — | — | Source IP address or prefix. |
| `dest_ip` | string | no | — | — | Destination IP address or prefix. |
| `dest_port` | string | no | — | — | Destination port or range. |
| `src_dport` | string | no | — | — | External port or range for port forward. |
| `target` | string | no | — | `ACCEPT`, `REJECT`, `DROP` | Rule action. |
| `family` | string | no | — | `ipv4`, `ipv6` | Address family. |
| `section` | string | no | — | — | Existing rule or redirect section name. |
| `rollback_seconds` | integer | no | `60` | 30–600 | Seconds before automatic rollback. |
| `confirm_code` | string | no | — | — | Confirmation code from preview. |

```json
{"name":"firewall_config","arguments":{"operation":"rule_add","name":"allow-lan-http-out","src":"lan","dest":"wan","proto":"tcp","dest_port":"80","target":"ACCEPT","rollback_seconds":60}}
```
**Returns**: On preview: `changes` (`config`, `section`, `option`, `old`, `new`), `changeCount`, `warnings`, `rollbackSeconds`, `confirmCode`, `confirmExpiresInSeconds`, `nextStep`. On apply: `applied`, `handle`, `confirmWithinSeconds`, `snapshot`, `nextStep`.

**Notes**: Preview → confirm code → apply → `uci_confirm` with the returned `handle` within `rollback_seconds` (default 60), otherwise automatic rollback.

### 6.8 Plugins and proxies

#### `plugin_list`
List installed plugins with purpose, version, services, running state and start at boot. Services without a built-in description are listed only on request.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `category` | string | no | — | `proxy`, `dns`, `adblock`, `qos`, `monitor`, `multiwan`, `vpn`, `tunnel`, `ddns`, `container`, `download`, `share` | Filter by plugin category |
| `running` | boolean | no | — | — | Filter by running state |
| `includeUnknown` | boolean | no | — | — | Include init.d services without a built-in description |

```json
{"name":"plugin_list","arguments":{"category":"dns","running":true}}
```
**Returns**: `total`, `plugins` (each with `id`, `title`, `category`, `described`, `verified`, `package`, `version`, `services`, `configs`, `runState`, `enabled`), `truncated`.

#### `plugin_inspect`
Show one plugin's services, processes, memory, listening ports, configuration names and recent log lines. Nodes, subscriptions, passwords and keys are never returned.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `id` | string | yes | — | — | Plugin id or service name |
| `logLines` | integer | no | `30` | 0–200 | Maximum number of log lines to return |

```json
{"name":"plugin_inspect","arguments":{"id":"dnsmasq","logLines":30}}
```
**Returns**: `id`, `title`, `category`, `described`, `verified`, `package`, `version`, `services`, `configs`, `runState`, `enabled`, `processes` (with `pid`, `name`, `residentBytes`, `cpuTicks`, `threads`), `residentBytesTotal`, `ports` (with `protocol`, `address`, `port`, `purpose`), `defaultPorts`, `configurations`, `logSources`, `log`, `hiddenLogLines`.

#### `plugin_conflict_check`
Look for ports used by more than one program, several DNS redirections, and several proxy, ad filter or traffic shaping plugins running together. The check may miss conflicts.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"plugin_conflict_check","arguments":{}}
```
**Returns**: `checked`, `ports`, `firewall`, `trafficControl`, `installedPluginCount`, `runningPlugins`, `total`, `findings` (each with `type`, `severity`, `message`, `port`, `protocol`, `processes`, `plugins`, `targetPorts`, `rules`, `backend`, `table`, `chain`, `rule`, `device`, `qdisc`), `truncated`, `limitations`.

#### `proxy_status`
Show which proxy plugins are installed, switched on and running, with their mode and core programs. Nodes, subscriptions and server addresses are never returned.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"proxy_status","arguments":{}}
```
**Returns**: `plugins` (each with `id`, `title`, `switchedOn`, `mode`, `runState`, `enabledAtBoot`, `canEnable`, `processes` with `processId` and `name`, `runningCount`, `notes`).

#### `proxy_control`
Switch to one proxy plugin, or turn all of them off. The others are stopped first. If the target does not start, the previous state is restored. The first call only returns a preview and a one-time confirm code.

**Default**: off by default, needs `allow_tool` and a one-time confirm code  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `target` | string | yes | — | `passwall`, `passwall2`, `openclash`, `ssr-plus`, `off` | Proxy plugin id to enable, or off to disable all |
| `confirm_code` | string | no | — | — | One-time confirmation code from the preview response |

```json
{"name":"proxy_control","arguments":{"target":"off"}}
```
**Returns**: On preview: `target`, `toStop`, `toStart`, `before`, `confirmCode`, `confirmExpiresInSeconds`, `nextStep`. After the switch: `changed`, `outcome`, `reason`, `target`, `before`, `after`, `snapshotId`.

**Notes**: Backing up the configuration, stopping the old plugin, and starting the new one must finish within 40 seconds of the call. On a slow router this can time out; the tool then tries to restore the previous plugin and reports `outcome` as `restored`, or `unknown` if it could not confirm that.

### 6.9 Traffic and remote access

#### `traffic_stats`
Read the per-client or per-protocol traffic of the current accounting period recorded by nlbwmon: download and upload bytes, packets and connections, largest total first.

**Default**: read-only, on by default  **Requires**: `nlbw` (package `nlbwmon`, service running)

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `groupBy` | string | no | `ip` | `ip`, `mac`, `protocol` | What to group the traffic by. |
| `limit` | integer | no | `50` | 1–200 | Maximum number of rows to return. |

```json
{"name":"traffic_stats","arguments":{"groupBy":"ip","limit":50}}
```
**Returns**: `groupBy`, `periodStart`, `rows` (each with `ip`, `mac`, `port`, `connections`, `downloadBytes`, `downloadPackets`, `uploadBytes`, `uploadPackets`), `totalRows`, `truncated`.

**Notes**: Fails with an error when the nlbwmon service is not running.

#### `qos_status`
Read the active tc queueing disciplines with their counters and the settings of the QoS packages (sqm, qos, qosify, nft-qos, eqos): whether each is enabled and the rate limits per interface or client.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"qos_status","arguments":{}}
```
**Returns**: `tcAvailable`, `qdiscSource`, `qdiscs` (each with `root`, `sentBytes`, `sentPackets`, `drops`, `overlimits`, `requeues`, `bandwidthBytesPerSecond`), `totalQdiscs`, `truncated`.

#### `multiwan_status`
Read the mwan3 multi-WAN state: each interface's status and online time, the latency and packet loss of its tracked targets, and the policies with the share of each interface.

**Default**: read-only, on by default  **Requires**: `mwan3` (and its ubus object running)

No parameters.

```json
{"name":"multiwan_status","arguments":{}}
```
**Returns**: `interfaces` (each with its status, online time and `trackTargets`), `totalInterfaces`, `policiesAvailable`, `policies` (each with `name`, `family` and `members` with `interface` and `percent`), `totalPolicies`, `truncated`.

**Notes**: Fails with an error when mwan3 is not running.

#### `tunnel_status`
Read the status of WireGuard, ZeroTier, IPsec, OpenVPN and frp tunnels. Keys, tokens and passwords are never returned. A type whose program is missing is reported with installed false.

**Default**: read-only, on by default  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `type` | string | no | — | `wireguard`, `zerotier`, `ipsec`, `openvpn`, `frp` | Only report this tunnel type; all types when omitted. |

```json
{"name":"tunnel_status","arguments":{"type":"wireguard"}}
```
**Returns**: `wireguard`, `zerotier`, `ipsec`, `openvpn`, `frp` (with `processCount`, `serviceEnabled`, `serviceRunning`, `client`, `serverStatus`).

#### `port_exposure`
Infer which listening ports and port forwards may be reachable from the internet, based on listening sockets and the firewall. This is an inference from inside the device, not a test from outside; unknown does not mean safe.

**Default**: read-only, on by default  **Requires**: nothing extra

No parameters.

```json
{"name":"port_exposure","arguments":{}}
```
**Returns**: `entries` (each with `kind`, `port`, `portEnd`, `protocol`, `address`, `exposure`, `reason`, `name`), `totalCount`, `truncated`, `listenersRead`, `firewallConfigRead`, `firewallRulesRead`, `limitation`. An `exposure` that cannot be decided is reported as unknown.

#### `ddns_status`
Read the configured dynamic DNS services with their domain, registered IP address and time since the last successful update. Account names, passwords and update URLs are never returned.

**Default**: read-only, on by default  **Requires**: `/etc/config/ddns`

No parameters.

```json
{"name":"ddns_status","arguments":{}}
```
**Returns**: `configReadable`, `services` (each with `name`, `enabled`, `registeredIp`, `secondsSinceUpdate`, `hasErrorOutput`), `totalCount`, `truncated`.

#### `wake_on_lan`
Send a Wake-on-LAN magic packet on a local interface. It reports only that the packet was sent, not that the computer woke up.

**Default**: off by default, needs `allow_tool`  **Requires**: nothing extra

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `mac` | string | no | — | — | Target unicast MAC address |
| `host` | string | no | — | — | Target host name to look up in UCI, /etc/ethers, or DHCP leases |
| `interface` | string | no | `br-lan` | — | Local broadcast network interface name |

```json
{"name":"wake_on_lan","arguments":{"mac":"aa:bb:cc:dd:ee:ff","interface":"br-lan"}}
```
**Returns**: `mac`, `interface`, `packetsSent`, `message`.

### 6.10 Containers and storage

#### `container_list`
List Docker and LXC containers with basic runtime metadata.

**Default**: read-only, on by default  **Requires**: Docker socket or LXC (`/usr/bin/lxc-start`)

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `includeStopped` | boolean | no | `true` | — | Include stopped containers |
| `limit` | integer | no | `100` | 1–200 | Maximum number of containers to return |

```json
{"name":"container_list","arguments":{"includeStopped":true,"limit":100}}
```
**Returns**: `containers` (each with `runtime`, `id`, `name`, `image`, `state`, `status`, `createdAt`, `ports`), `totalCount`, `truncated`, `unavailable` (with `source`, `message`).

#### `container_logs`
Read recent stdout and stderr logs from a Docker container.

**Default**: read-only, on by default  **Requires**: Docker

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `container` | string | yes | — | — | Container name or ID |
| `lines` | integer | no | `100` | 1–500 | Number of trailing log lines to read |

```json
{"name":"container_logs","arguments":{"container":"app","lines":100}}
```
**Returns**: `container`, `text`, `truncated`.

#### `container_control`
Start, stop or restart an existing Docker container. Containers cannot be created, removed or entered.

**Default**: off by default, needs `allow_tool`  **Requires**: Docker

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `container` | string | yes | — | — | Container name or ID prefix (at least 12 characters for ID prefix). |
| `action` | string | yes | — | `start`, `stop`, `restart` | Action to perform on the container. |

```json
{"name":"container_control","arguments":{"container":"app","action":"restart"}}
```
**Returns**: `container`, `id`, `action`, `changed`, `stateBefore`, `stateAfter`, `outcome`.

#### `disk_health`
Read disks with a SMART health summary (needs smartctl; sleeping disks are not woken), software RAID arrays and mounted file system space.

**Default**: read-only, on by default  **Requires**: `smartctl` only for SMART data (optional)

| Parameter | Type | Required | Default | Allowed values | Description |
|---|---|---|---|---|---|
| `device` | string | no | — | — | Block device name under /sys/block, such as sda. Omit for all disks. |

```json
{"name":"disk_health","arguments":{"device":"sda"}}
```
**Returns**: `smartAvailable`, `disks` (with `sizeBytes`, `removable`, `smart`, `state`, `health`), `totalDisks`, `arrays` (with `members`, `failedMembers`, `spareMembers`, `sizeKiB`, `raidDevices`, `workingDevices`, `degraded`, `skipped`), `totalArrays`, `mounts` (with `totalBytes`, `availableBytes`), `totalMounts`, `truncated`.

<a id="en-examples"></a>

## 7. Usage examples

### 7.1 Find out why the network is down

1. Check interface states, addresses, routes, DNS servers, and error counters; look for a down interface, a missing default route, or a missing DNS server:

```json
{"name":"network_status","arguments":{}}
```

2. Check recent system and kernel log entries for link, DHCP, or PPPoE errors:

```json
{"name":"log_read","arguments":{"source":"system","lines":100}}
```

3. Check active firewall chains and rules for blocks or unexpected drops:

```json
{"name":"firewall_status","arguments":{"limit":100}}
```

4. Trace DNS resolution hop by hop from the device; look for a hop without a reply:

```json
{"name":"dns_chain","arguments":{"name":"example.com","type":"A"}}
```

5. If `network_probe` is allowed in `allow_tool` (and public targets are allowed in `probe_target`), test connectivity with ping or TCP connect to see where packets stop:

```json
{"name":"network_probe","arguments":{"target":"192.168.1.1","type":"ping","count":3}}
```

### 7.2 Deploy, run and remotely debug a program you compiled

1. Prepare the device directory and permissions, commit, and reconnect:

```sh
mkdir -p /opt/dev
uci add_list openwrt-mcp.main.allow_tool='program_deploy'
uci add_list openwrt-mcp.main.allow_tool='program_run'
uci add_list openwrt-mcp.main.allow_tool='debug_server_start'
uci add_list openwrt-mcp.main.allow_tool='debug_server_stop'
uci add_list openwrt-mcp.main.write_path='/opt/dev'
uci add_list openwrt-mcp.main.run_path='/opt/dev'
uci commit openwrt-mcp
```

2. Copy the binary from your computer to `/tmp/` and get its SHA-256:

```sh
scp -O myapp root@192.168.1.1:/tmp/myapp
ssh root@192.168.1.1 sha256sum /tmp/myapp
```

3. Inspect the compiled ELF binary on the device to verify architecture and required shared libraries:

```json
{"name":"elf_inspect","arguments":{"path":"/tmp/myapp"}}
```

4. Deploy the binary to `/opt/dev/myapp` using `program_deploy`:

```json
{"name":"program_deploy","arguments":{"stagedPath":"/tmp/myapp","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","targetPath":"/opt/dev/myapp"}}
```

5. Run the program from `/opt/dev/myapp`:

```json
{"name":"program_run","arguments":{"program":"/opt/dev/myapp","arguments":["--version"],"timeoutSeconds":10}}
```

6. Start `gdbserver` on `127.0.0.1` for the program (requires `gdbserver` on the device):

```json
{"name":"debug_server_start","arguments":{"program":"/opt/dev/myapp","port":2345,"lifetimeSeconds":600}}
```

7. Forward port `2345` over SSH:

```sh
ssh -L 2345:127.0.0.1:2345 root@192.168.1.1
```

Then connect with `gdb`:

```text
file ./myapp
target remote 127.0.0.1:2345
```

8. When finished, stop the debug session:

```json
{"name":"debug_server_stop","arguments":{"sessionId":"0123456789abcdef"}}
```

### 7.3 Change a configuration safely with preview, confirm code and uci_confirm

1. Read the current UCI configuration:

```json
{"name":"uci_get","arguments":{"config":"dhcp"}}
```

2. Call `dhcp_config` (or `uci_apply`, `network_config`, `wireless_config`, `firewall_config`) without `confirm_code` to preview the change and obtain a one-time `confirmCode`:

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60}}
```

3. Apply the change by calling the same tool with the exact same arguments plus `confirm_code`:

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60,"confirm_code":"<confirmCode>"}}
```

4. Verify that the device is still reachable, then confirm the change before `rollback_seconds` expires using the returned `handle` (requires `allow_tool` for `uci_confirm`):

```json
{"name":"uci_confirm","arguments":{"handle":"<handle>","action":"confirm"}}
```

### 7.4 Find plugin conflicts

1. List installed plugins and their running state:

```json
{"name":"plugin_list","arguments":{}}
```

2. Check for port collisions, multiple DNS redirections, and multiple proxy, ad filter, or traffic shaping plugins running together:

```json
{"name":"plugin_conflict_check","arguments":{}}
```

3. Inspect a specific plugin's processes, listening ports, configuration names, and recent logs:

```json
{"name":"plugin_inspect","arguments":{"id":"dnsmasq","logLines":30}}
```

<a id="en-build"></a>

## 8. Building from source

### 8.1 Container build

Build the `openwrt-mcp-build` image based on Ubuntu 24.04 without creating a file in the repository:

```sh
docker build -t openwrt-mcp-build - <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    ca-certificates \
    pkg-config \
    clang \
    clang-tidy \
    libclang-rt-18-dev \
    libjson-c-dev \
    binutils \
    qemu-user-static \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /source
EOF
```

Run the host build and tests inside the container:

```sh
docker run --rm -v "$PWD":/source:ro -v "$HOME/openwrt-mcp-build":/build -e OPENWRT_MCP_BUILD_ROOT=/build openwrt-mcp-build bash Scripts/BuildHost.sh Debug
```

`BuildHost.sh` accepts `Debug` (with ASan and UBSan) or `Release`, plus `--fuzz` (only with `Debug`) or `--build-only`. It downloads `libubox`, `ubus`, and `uci` from GitHub at fixed commits, builds the project, and runs `ctest` and the rule checker.

### 8.2 Native Linux build

On an Ubuntu 24.04 host with the same packages installed, run `Scripts/BuildHost.sh` directly. Without Docker, the build root defaults to `$OPENWRT_MCP_BUILD_ROOT` or `~/.cache/openwrt-mcp`:

```sh
bash Scripts/BuildHost.sh Release
```

### 8.3 IDE targets (Windows / macOS)

From an IDE on Windows or macOS, use the CMake targets `OpenWrtMcpRemoteBuild` (must be chosen explicitly) and `OpenWrtMcpRemoteTest`. They copy the source over SSH (key login required) to a Linux host and run the build in Docker.

Set these CMake cache variables to your own Linux host. The targets exist only after `REMOTE_BUILD_HOST` is set:

- `REMOTE_BUILD_HOST`: `user@host`
- `REMOTE_BUILD_DIRECTORY`: absolute path on the remote host (default `/var/tmp/openwrt-mcp-build`)
- `REMOTE_BUILD_IMAGE`: Docker image name (default `openwrt-mcp-build`)

### 8.4 Desktop program (Windows and Linux)

Build on Windows with Visual Studio 2022 (C++ workload) and CMake 3.20 or newer, with no Linux host, no Docker, and no extra library. The program does not need the Visual C++ runtime to be installed.

```powershell
cmake -S Desktop -B cmake-build-desktop -G "Visual Studio 17 2022" -A x64
cmake --build cmake-build-desktop --config Release
ctest --test-dir cmake-build-desktop -C Release --output-on-failure
```

The result is `cmake-build-desktop/Release/openwrt-mcp.exe`. In an IDE with the Visual Studio toolchain, opening the root `CMakeLists.txt` offers the target `OpenWrtMcpDesktop`. Building everything in the IDE on Windows builds only the desktop program and its tests; it does not start a remote build.

On Linux (x86_64, with GCC or Clang, CMake 3.20 or newer, and the static C library):

```sh
cmake -S Desktop -B build-desktop -DCMAKE_BUILD_TYPE=Release
cmake --build build-desktop
ctest --test-dir build-desktop --output-on-failure
```

The result is `build-desktop/openwrt-mcp`, a single static file. It needs only the `ssh` program, and `getent` when a host name is used instead of an IP address. macOS is not supported yet.

### 8.5 Unit tests

`BuildHost.sh` runs all unit tests via `ctest`. To run a single group of unit tests, invoke `OpenWrtMcpTests` with a name substring:

```sh
docker run --rm -v "$HOME/openwrt-mcp-build":/build openwrt-mcp-build /build/Debug/Tests/OpenWrtMcpTests Json
```

Without Docker:

```sh
<build root>/Debug/Tests/OpenWrtMcpTests Json
```

### 8.6 Packages for all architectures

Building packages requires Docker and `git`, and pulls one OpenWrt 25.12.7 SDK image per architecture. The `--output` path must be absolute and outside the repository:

```sh
bash Scripts/BuildSdk.sh --arch x86_64 --output /absolute/output
```

Omit `--arch` to build all 35 architectures. Options:

- `--arch <arch>` (repeatable)
- `--format apk|ipk` (`--format ipk` is only accepted with `--arch x86_64`; other architectures require a manual SDK build)
- `--jobs 1-4` (default `2`)
- `--keep-images`
- `--tests` (also builds unit test binaries for QEMU)

`BuildSdk.sh` writes packages to `<output>/<arch>-apk/openwrt-mcp-0.1.0-r1.apk`.

### 8.7 QEMU tests

After running `BuildSdk.sh` with `--tests`, run the cross-compiled unit tests inside the `openwrt-mcp-build` container:

```sh
bash Scripts/RunQemu.sh --input /absolute/output --arch x86_64 --jobs 4
```

Omit `--arch` to test all built architectures (`--jobs` accepts `1-8`).

### 8.8 Container tests

Run the OpenWrt container integration tests against an `x86_64` `.apk` package:

```sh
bash Scripts/RunIntegration.sh --package /absolute/output/x86_64-apk/openwrt-mcp-0.1.0-r1.apk
```

To run a single group, pass `--only <group>` (`InstallCases`, `HttpCases`, `StdioCases`, `ToolCases`, `PolicyCases`, `RollbackCases`, `RouterCases`, `ActionCases`, `ExtraCases`).

<a id="en-structure"></a>

## 9. Project structure and plugin descriptions

### 9.1 Directory tree

```text
Source/Application/   Application entry, CLI dispatch, and server lifecycle
Source/Base/          Core utilities without STL or std::
Source/Json/          JSON parser and writer
Source/Platform/      ubus, UCI, firewall, packages, processes, plugins and other OpenWrt data
Source/Policy/        configuration, allow lists, confirm codes, masking and audit log
Source/Protocol/      MCP JSON-RPC protocol handling
Source/System/        files, clock, process start and other Linux system calls
Source/Tools/         Tool implementations grouped by category
Source/Transport/     SSH stdio and HTTP transports
Source/Main.cpp       Program entry point
Tests/Unit/           Unit test suites
Tests/Fuzz/           fuzz targets for JSON, HTTP, DNS, ELF and pcap parsing
Tests/Integration/    OpenWrt container integration tests
Tests/Support/        Test helpers and fixtures
Desktop/Source/       Desktop program for Windows and Linux
Desktop/Tests/        Unit tests and the simulated ssh for the desktop program
Desktop/Catalog/      Tool list built into the desktop program (generated)
Plugins/              Compiled-in plugin description JSON files
Package/OpenWrtMcp/   OpenWrt package Makefile, UCI config, and init script
Scripts/              Host, SDK, QEMU, and integration build/test scripts
Cmake/                CMake modules and toolchain/remote build targets
ThirdParty/           Licenses of third-party code and release notes
```

### 9.2 How to add a tool

1. Create a `.cpp` file under `Source/Tools/<folder>/`. The file name determines the MCP tool name in snake_case (for example, `SystemInfo.cpp` becomes `system_info`).
2. Follow the project code rules: PascalCase for source files, folders, types, and functions; `camelCase` for variables; `UPPER_CASE` for constants; C++17 with no STL, no `std::`, no exceptions, and no RTTI.
3. Rebuild and run `BuildHost.sh` to verify compilation, unit tests, and the rule checker.
4. Update the tool list built into the desktop program on Linux: `bash Scripts/UpdateDeviceTools.sh <build root>/Release`, then commit `Desktop/Catalog/DeviceTools.json`. A test fails if it is out of date.

### 9.3 How to add a plugin description

Plugin descriptions live in `Plugins/*.json` and are compiled into the binary. Each file has a top-level `{"plugins":[...]}` object (at most 15000 characters). Append a new object to an existing file in `Plugins/` and rebuild.

Example:

```json
{
  "plugins": [
    {
      "id": "example-dns",
      "title": "Example DNS",
      "category": "dns",
      "verified": true,
      "services": ["example-dns"],
      "configs": ["example-dns"],
      "packages": ["example-dns"],
      "processes": ["example-dns"],
      "commandMarkers": ["--config"],
      "logFiles": ["/var/log/example-dns.log"],
      "ports": [
        {
          "port": 5353,
          "protocol": "both",
          "purpose": "DNS listener"
        }
      ]
    }
  ]
}
```

| Field | Required | Type | Description |
|---|---|---|---|
| `id` | yes | string | Unique plugin identifier |
| `title` | yes | string | Human-readable plugin name |
| `category` | yes | string | One of `proxy`, `dns`, `adblock`, `qos`, `monitor`, `multiwan`, `vpn`, `tunnel`, `ddns`, `container`, `download`, `share` |
| `verified` | yes | boolean | Whether the description has been verified |
| `services` | no | array of strings | Init script / service names |
| `configs` | no | array of strings | UCI config names |
| `packages` | no | array of strings | Package names |
| `processes` | no | array of strings | Process names |
| `commandMarkers` | no | array of strings | Command-line substrings to match |
| `logFiles` | no | array of strings | Log file paths |
| `ports` | no | array of objects | Objects with `port` (`1-65535`), `protocol` (`tcp`, `udp`, or `both`), and `purpose` |

<a id="en-faq"></a>

## 10. Q&A

#### Q1. Cannot connect by SSH

1. Run `ssh -T root@192.168.1.1 openwrt-mcp version` by hand; it must print `0.1.0` without asking for a password or host key (an MCP client cannot answer interactive prompts).
2. The SSH user must be `root`.
3. If key login fails, run `ssh -v root@192.168.1.1 openwrt-mcp version` to see why the key is refused, and check that your public key is in `/etc/dropbear/authorized_keys` (mode `600`).
4. Read the error printed by `openwrt-mcp stdio`. Verify that `/etc/config/openwrt-mcp` is a regular file owned by `root` and not writable by group or others; otherwise the server refuses to start.
5. If you use a restricted key with `no-port-forwarding`, `debug_server_start` port forwarding will be blocked—use a separate key for debugging.

#### Q2. HTTP does not start

Check `logread | grep openwrt-mcp`. Without a configured token, the service refuses to start (`no access token is configured` in the log). Run `openwrt-mcp token` in an interactive terminal (`ssh -t root@192.168.1.1 openwrt-mcp token`), set `openwrt-mcp.main.enabled=1`, commit with `uci commit openwrt-mcp`, and run `/etc/init.d/openwrt-mcp restart`. Also verify `/etc/config/openwrt-mcp` is a regular file owned by `root` and not writable by group or others.

#### Q3. HTTP returns 401

The `Authorization: Bearer <token>` header is missing or does not match the `token_sha256` stored in `/etc/config/openwrt-mcp`.

#### Q4. HTTP returns 403

The `Host` header must match the listen address or an `allowed_host` entry, and any browser `Origin` header must be an exact match in `allowed_origin`. Add the expected host or origin to `/etc/config/openwrt-mcp`, commit, and restart the HTTP service.

#### Q5. HTTP returns 429

After 10 authentication failures from one address within 60 seconds, that address is blocked for 60 seconds with HTTP `429`. A failure is counted when its connection has closed, so the block can start a moment later. Wait 60 seconds and retry with the valid token.

#### Q6. A tool is not in the list

First, the 25 tools that change the device or probe actively are listed only after they are added to `allow_tool`, the change is committed (`uci commit openwrt-mcp`), and the client has reconnected (or the HTTP service has restarted). Second, a tool whose underlying program or service is missing on the device is hidden from `tools/list`. For example, `wireless_status` requires `rpcd-mod-iwinfo` (`iwinfo` ubus object), `debug_server_start` requires `gdbserver`, `process_trace` requires `strace`, `packet_capture` requires `tcpdump`, and `container_list` requires Docker or LXC.

#### Q7. Tool call returns "Unknown tool"

A tool that is not allowed in `allow_tool` or is not available on the device returns the JSON-RPC error `Unknown tool`. Add the tool name to `allow_tool` in `/etc/config/openwrt-mcp`, run `uci commit openwrt-mcp`, and reconnect SSH or restart the HTTP service. Through the desktop program, the call says `this router does not offer ...` instead.

#### Q8. A call is refused though the tool is allowed

Check the additional policy lists and path rules in `/etc/config/openwrt-mcp`:
- `file_write` and `program_deploy` require the target directory to be in `write_path` (`/` is ignored).
- `program_run` and `debug_server_start` (with `program`) require the executable to be in `run_path`.
- `service_control` requires connection-critical services (`network`, `firewall`, `dropbear`, `sshd`, `uhttpd`, `nginx`, `wpad`, `netifd`) to be listed in `allow_service`.
- `ubus_call` requires non-read-only methods to be listed in `allow_ubus` as `'object method'`.
- `network_probe` requires public targets to be listed in `probe_target` (or `'*'`).
- No tool can modify `openwrt-mcp` itself, `/etc/passwd`, `/etc/shadow`, `/etc/group`, dropbear/SSH keys, or `rpcd` config.

#### Q9. Configuration reverted by itself

`uci_apply`, `network_config`, `wireless_config`, `dhcp_config`, and `firewall_config` automatically roll back after `rollback_seconds` (default `60`, range `30-600`) unless you call `uci_confirm` with the returned `handle`. Make sure `uci_confirm` is also added to `allow_tool`.

#### Q10. Confirm code rejected

A `confirm_code` is bound to the exact arguments of the preview call, works only once, and expires after 5 minutes (`300` seconds). Call the tool again without `confirm_code` to get a new preview and code, then retry with the exact same arguments plus `confirm_code`.

#### Q11. Chinese text

Tool descriptions and error messages are in English. Data read from the device may contain Chinese text and is returned unchanged. In the syslog audit log (`logread | grep openwrt-mcp`), non-ASCII characters in the client name appear as `?`.

#### Q12. Lost token

The config stores only `token_sha256`, so the original 64-character token cannot be recovered. Run `openwrt-mcp token` in an interactive terminal (`ssh -t root@192.168.1.1 openwrt-mcp token`) to generate a new token, which replaces the old one.

#### Q13. Comments in the config file disappeared

Writing the token with `openwrt-mcp token` (or committing UCI changes) removes comments from `/etc/config/openwrt-mcp`.

#### Q14. `wireless_status` is missing

`wireless_status` requires the `iwinfo` ubus object provided by the `rpcd-mod-iwinfo` package. If that package or ubus object is absent, the tool is hidden from `tools/list`.

#### Q15. `traffic_stats` or `multiwan_status` returns an error

`traffic_stats` requires the `nlbwmon` service to be running, and `multiwan_status` requires `mwan3` and its ubus object to be running. Both tools return an error when their respective service is not running.

#### Q16. Firmware uses `opkg`

Ready `.ipk` packages are provided only for `x86_64` (`openwrt-mcp_0.1.0-r1_x86_64.ipk`). `BuildSdk.sh` accepts `--format ipk` only with `--arch x86_64`, so `.ipk` packages for other architectures require a manual SDK build.

#### Q17. Untrusted package message

The `.apk` packages are unsigned, so `apk add` requires `--allow-untrusted`:

```sh
apk add --allow-untrusted /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

#### Q18. Package size and memory

The `.apk` package is `267-432 KB` depending on architecture, and the `x86_64` `.ipk` is `320 KB` (about `670 KB` installed on `x86_64`). Runtime memory use has not been measured.

#### Q19. Access from the internet

HTTP is not encrypted and is intended for a trusted LAN only. Never forward port `8765` to the internet. For remote access, use a VPN or SSH.

#### Q20. `package_install` returns `running`

A long package installation returns `outcome` = `running`. Call `package_install` again with only `package` (no `confirm_code`) to retrieve the result.

#### Q21. How to uninstall

Run `apk del openwrt-mcp` or `opkg remove openwrt-mcp`. A modified `/etc/config/openwrt-mcp`, `/etc/openwrt-mcp` (snapshots), `/tmp/openwrt-mcp-backup`, and `/tmp/openwrt-mcp-capture` may remain; delete them manually if no longer needed.

#### Q22. What was not tested on real hardware

34 read-only tools were run on one real `x86_64` router; 32 returned data. Tools that change the device were tested only in containers (some with stand-in programs). Real wireless hardware (`wireless_status` data, `wireless_config` changes), a real reboot, a real loss of network, non-zero `traffic_stats` values, real `multiwan_status` data, and any real device other than `x86_64` were not tested.

#### Q23. License

GPL-3.0-only; see `LICENSE`. Licenses of the libraries it uses are in `ThirdParty/NOTICES.md`. If you give someone a compiled program or package, you must also offer them the source code; see `ThirdParty/RELEASING.md`.

#### Q24. How do I allow all read-only tools / do I need to?

All 35 read-only tools are on by default. You do not need to add them to `allow_tool`.

#### Q25. Can the AI change the server's own permissions?

No. No tool can change the server's own program, configuration, state, or snapshots. Only you on the device can change `/etc/config/openwrt-mcp`.

#### Q26. An older program with the same name is installed

Installation reports an error and copies the old program to `/root/openwrt-mcp.before-package`. Stop the old program, move its files away, and install again; see [Installation](#en-install).

#### Q27. Can one MCP entry work with several routers?

Yes. Add the desktop program once and tell the AI the address of each router; see [One entry for every router (Windows and Linux)](#en-multi).

#### Q28. A call says it cannot connect to the router

- `the device did not answer`: check that the address is right, the router is on, and this computer is on the same network.
- `the device answered but refused SSH`: check that the SSH server is running on the router and that the port is right. Write another port as `192.168.1.1:2222`.
- `SSH key login is not set up`: see [Key setup](#en-ssh-key).
- `the router's identity (SSH host key) is not the one remembered`: this is normal after a reinstall or factory reset. Make sure it is really your router, then remove the old key with the `ssh-keygen -R` command shown in the message and call again.
- `openwrt-mcp is not installed on it`: install the package on that router.
- `the host name ... was not found`, or an address starting with `198.18` that you did not type: some proxy programs answer every host name with a made-up address. Use the router's IP address.

#### Q29. A call says `router is required`

Tell the AI the address of the router.

#### Q30. A call says the address is not on a local network

Only private, link-local, and loopback addresses are accepted by default. If you really manage a router over the internet, add `--allow-public` before `stdio` in the client's settings.

#### Q31. A tool works on one router but not on another

Which tools a router offers depends on what is installed and allowed there. The answer of the call says which of the two it is likely to be.

#### Q32. Does the desktop program run on macOS or Linux?

It runs on Windows and on Linux (x86_64). macOS is not supported yet; there, add one `ssh` entry per router.

<a id="en-status"></a>

## 11. Test status and known limits

### 11.1 Tested (0.1.0)

- Debug and Release host builds compile without warnings; 880 unit tests pass with 0 failures.
- All 35 target architectures compiled; unit tests ran for each (in QEMU user mode where needed) with 0 failures (`2-5` tests per architecture cannot be tested in the emulator and are marked untested).
- In the first QEMU run, one test (`ProxyControlSwitchAndRestore`) failed once on each of `armeb_xscale`, `mips_mips32`, and `powerpc_464fp`; all three passed when run again. The likely cause is that the test's time limit was too short when the disk of the build machine stalled: pausing the test for 17 or 25 seconds gave the same failure on `armeb_xscale` and `mips_mips32`. This was not tried on `powerpc_464fp`. The time limit of the test has since been raised.
- 191 container integration cases pass on official OpenWrt 25.12.7 `x86_64`.
- Fuzz tests of the JSON and HTTP parsers ran for 10 minutes each with no crash.
- On one real `x86_64` router (`opkg`), 34 read-only tools ran and 32 returned data (`traffic_stats` and `multiwan_status` reported an error because `nlbwmon` and `mwan3` were not running).
- The desktop program builds in Debug and Release on Windows and on Linux (`x86_64`). On Windows 58 tests pass and on Linux 53 pass, with 0 failures; the Linux Debug tests also run with memory and undefined-behavior checks. 14 of the tests run the real program against a simulated `ssh`: wrong addresses and injection attempts, public addresses, failed logins, a changed host key, a missing package, silent and dropped connections, timeouts, cancelling, reconnecting, idle connections, and several routers at once.
- The Windows desktop program was run against two real `x86_64` routers at the same time (OpenWrt 25.12.7 and 24.10.5), with nothing configured except the addresses in the calls, using read-only tools in both protocol versions. In each version, 56 calls were made and 51 returned data. The other five: `nlbwmon` and `mwan3` were not running on one router (`traffic_stats`, `multiwan_status`), one router does not offer `traffic_stats`, and neither has wireless hardware (`wireless_status`).

### 11.2 Not tested

- Most tools that are off by default were not run on a real router; they were tested only in containers, some with stand-in programs. Only `backup_create`, `file_write`, and `packet_capture` have succeeded on one (OpenWrt 24.10.5, through the Windows desktop program).
- Real wireless hardware (`wireless_status` data, `wireless_config` changes).
- A real reboot or a real loss of network.
- Non-zero `traffic_stats` values and real `multiwan_status` data.
- Any real device other than `x86_64`.
- Real routers on a non-default SSH port.
- The Linux desktop program against a real router.
- Restricted SSH `authorized_keys` line (`command="/usr/sbin/openwrt-mcp stdio",...`) on a real device.
- OpenWrt releases older than 25.12, except read-only tools on one 24.10.5 router.
- Runtime memory usage.

### 11.3 Known issues

- `powerpc_464fp` unit tests crashed once in QEMU on an earlier build (cause unknown; not seen again in 4 full runs).
- Packages are unsigned.

<a id="en-license"></a>

## 12. License

OpenWrt-MCP is free software under the GNU General Public License, version 3 only (`GPL-3.0-only`). The full text is in `LICENSE`. It comes with no warranty.

Copyright (C) 2026 KyleCyaN

The programs also contain third-party code under its own licenses; see `ThirdParty/NOTICES.md`.

---

<a id="zh"></a>

# OpenWrt-MCP（中文）

## 目录

**请先阅读：[注意事项](#zh-notes)**

1. [项目简介](#zh-overview)
2. [支持范围](#zh-support)
3. [安装教程](#zh-install)
4. [连接客户端](#zh-connect)
5. [授权与安全](#zh-security)
6. [工具参考](#zh-tools)
7. [使用场景示例](#zh-examples)
8. [从源码构建](#zh-build)
9. [项目结构与插件描述文件](#zh-structure)
10. [常见问题 Q&A](#zh-faq)
11. [测试状态与已知限制](#zh-status)
12. [许可证](#zh-license)

<a id="zh-notes"></a>

## 注意事项

安装或开放任何工具之前，请先读完这一章。

### 风险与权限

- **程序以 `root` 身份运行。** 一次错误的调用就可能断网、弄坏配置，或者让路由器再也连不上。AI 会犯错，你批准的操作由你负责。
- **小心对待路由器返回的内容。** 日志、主机名和文件里可能有别人写的文字，模型可能把它们当成指令。不要让它执行在工具结果里看到的指令。
- **保留 MCP 客户端的运行前确认。** 对会修改设备的工具，不要选“始终允许”。
- **25 个工具默认关闭。** 在路由器的 `/etc/config/openwrt-mcp` 里只逐个打开需要的。全部打开，等于把路由器几乎完全交给 AI。

打开一个工具，以及重新关闭它：

```sh
uci add_list openwrt-mcp.main.allow_tool='file_write'
uci commit openwrt-mcp

uci del_list openwrt-mcp.main.allow_tool='file_write'
uci commit openwrt-mcp
```

一次关闭全部 25 个：

```sh
uci -q delete openwrt-mcp.main.allow_tool
uci commit openwrt-mcp
```

- **每次改授权都要重新连接。** 程序只在连接开始时读一次配置。无论打开*还是关闭*授权，都要重启 MCP 客户端。`/etc/init.d/openwrt-mcp restart` 只重启 HTTP 服务，对通过 SSH 连接的客户端没有作用。

### 哪些立即执行，哪些能撤回

| 行为 | 工具 |
|---|---|
| 先预览并给确认码；执行后没有及时调用 `uci_confirm` 就自动恢复 | `uci_apply`、`network_config`、`wireless_config`、`dhcp_config`、`firewall_config` |
| 先预览并给确认码；执行后**不会**自动恢复 | `package_install`、`system_reboot`、`interface_control`、`backup_restore`、`proxy_control`（只有新插件启动失败时才恢复原状态） |
| 立即执行，保留旧文件 | `file_write`、`program_deploy` |
| 立即执行，程序无法撤回 | `ubus_call`、`program_run`、`process_signal`、`service_control`、`container_control` |
| 立即执行，不改配置 | `debug_server_start`、`debug_server_stop`、`process_trace`、`packet_capture`、`backup_create`、`network_probe`、`wake_on_lan` |

- `uci_confirm` 用来永久保留改动。请和第一行的五个工具一起打开，否则每次改动都会在 `rollback_seconds`（默认 60 秒）后撤回。
- 确认码只是提醒，不是锁：AI 会收到确认码，也能自己把它发回来。真正能拦住它的是客户端的运行前确认。
- 路由器重启后，没有确认的改动和 `/tmp` 里的所有内容都会丢失。

### 目录、服务与地址

有些工具除了 `allow_tool`，还需要第二层授权。如果工具已经打开但调用仍被拒绝，提示里会写明缺哪一项。

| 选项 | 放行的内容 | 示例值 |
|---|---|---|
| `write_path` | `file_write` 和 `program_deploy` 可以写入的目录 | `/root/dev` |
| `run_path` | 可以用 `root` 身份运行其中程序的目录 | `/root/dev` |
| `allow_service` | 可能断开连接的服务，例如 `network`、`firewall` | `firewall` |
| `allow_ubus` | 额外的 `ubus` 方法 | `file stat` |
| `probe_target` | `network_probe` 可以探测的公网地址；`*` 表示全部 | `example.com` |

```sh
uci add_list openwrt-mcp.main.write_path='/root/dev'
uci commit openwrt-mcp
```

- `write_path` 放行的是整个目录和它下面的所有内容，不能只放行一个文件。放行 `/etc` 后，AI 能改以 `root` 身份运行的开机脚本和计划任务，而且 `file_write` 不需要确认码。尽量用自己的目录，用完就收回授权。
- 不要把 `/bin`、`/usr/bin` 等系统目录加进 `run_path`。同一个目录如果同时在 `write_path` 和 `run_path` 里，AI 就能运行它自己写的任何程序。
- `/etc/config` 下的文件不能用 `file_write` 写，请用 `uci_apply`。
- 无论放行什么，密码文件、SSH 密钥和 `openwrt-mcp` 自己的文件始终受保护。
- `file_write` 会把旧文件保留为 `<路径>.bak-YYYYMMDDHHMMSS`（UTC 时间）。这些副本不会自动删除，存储空间不足时请清理旧的。
- `/tmp` 下的目录在重启后会消失，使用前要重新创建。

### 修改路由器之前

- 先做备份，并复制到电脑上。`backup_create` 把备份存在 `/tmp` 下，留在那里的话重启就没了。
- 准备好另一种进入路由器的办法：网线、网页管理界面或故障恢复模式。如果路由器在远处，现场又没有人能处理，不要改它的网络、防火墙和 SSH 设置。
- 先在备用或测试路由器上试用修改类工具。

### 连接

- 每台路由器都要安装 `openwrt-mcp`，并配好 SSH 密钥登录。不要把密码或私钥告诉 AI。
- 首次连接时会自动信任路由器的 SSH 主机密钥。请在可信的网络里做首次连接，或者自己核对指纹。如果之后提示主机密钥变了，而你没有重装或重置过路由器，请先停下来查清原因。
- 电脑端程序默认只连接内网地址。`--allow-public` 会让 AI 能连接任意地址；没有必要就不要加，优先使用 VPN。
- 能使用你的 MCP 客户端的人，就能通过它用你的 SSH 密钥操作所有接受该密钥的路由器。
- 电脑端程序始终列出全部 60 个工具。路由器仍可能拒绝其中一些：那台设备上没有打开、缺少软件，或者它的 `openwrt-mcp` 版本较旧。

### HTTP

- HTTP 默认关闭，而且没有加密。能看到流量的人就能读到令牌和全部结果。能用 SSH 就用 SSH。
- 只在可信的局域网里使用 HTTP，绝不要把它的端口转发到互联网。
- 把令牌当成 `root` 密码保管。如果泄露，在路由器上重新运行 `openwrt-mcp token`，再重启服务。

### 隐私

- 工具结果会发给你的客户端所用的 AI 服务，可能包含地址、设备名、MAC 地址、日志、连接和配置。请先阅读该服务的隐私条款。
- 程序能识别的密码、密钥和令牌会替换成 `***`。这只是尽力而为，不能保证没有遗漏。
- 抓包文件和备份含有敏感数据，备份里就有密码和密钥。不要上传它们，也不要附在公开的 issue 里。
- 公开贴出日志之前，先去掉地址、主机名、MAC 地址和令牌。

### 版本与软件包

- 使用 OpenWrt `25.12.7` SDK 构建。更早的版本也许能用，但不是经过测试的目标。
- `apk` 和 `opkg` 系统需要不同的安装包。现成的 `ipk` 目标只有 `x86_64`。
- 软件包的架构必须和路由器完全一致。
- 软件包没有签名。只安装你自己编译的，或者核对过 SHA-256 的软件包。
- 可能有另一个更早的程序用了同样的名字。替换之前请先阅读[安装教程](#zh-install)。
- 电脑端程序支持 Windows 和 Linux 的 `x86_64`，不支持 macOS。

### 测试到什么程度

- 只读工具在两台真实的 `x86_64` 路由器上运行过（OpenWrt 25.12.7 和 24.10.5）。
- 默认关闭的 25 个工具里，只有 `backup_create`、`file_write` 和 `packet_capture` 在真实路由器上成功运行过，其他的只在容器里运行过。
- `x86_64` 以外的架构只在 QEMU 模拟器里测试过，没有上过真实设备。
- 没有测试过：真实无线硬件、真实重启、真实断网、22 以外的 SSH 端口，以及用 Linux 版电脑端程序连接真实路由器。
- `powerpc_464fp` 的单元测试在模拟器里崩溃过一次，原因不明。
- 详情见[测试状态与已知限制](#zh-status)。

### 免责声明与安全问题反馈

- 本程序按“原样”提供，依据 `GPL-3.0-only`，不附带任何形式的担保，使用风险由你自己承担。
- 如果你分发本程序或修改后的版本，必须遵守许可证；参见 `ThirdParty/RELEASING.md`。
- 请私下报告安全问题：打开本仓库 GitHub 页面的 **Security** 标签，选择 **Report a vulnerability**。不要发成公开的 issue，也不要附上真实的密码或令牌。

<a id="zh-overview"></a>

## 1. 项目简介

`openwrt-mcp`（版本 `0.1.0`）是一个直接运行在 OpenWrt 设备上的 MCP（Model Context Protocol）服务器。同一局域网内的 AI 客户端可通过 SSH（stdio）或 HTTP 连接，在设备上执行检查、调试和开发工作。

另一个同样名为 `openwrt-mcp` 的程序运行在 Windows 或 Linux 电脑上。它是使用本服务器最简单的方式：只需在 AI 客户端中添加一次，之后直接告诉 AI 要操作哪台路由器即可。

### 功能概览

服务器在 10 个类别下提供 60 个工具：

- **设备与系统**：设备型号、固件版本、CPU 架构、内核、运行时间、内存、包管理器、资源使用情况以及可用的调试能力。
- **进程与程序**：进程列表、内存映射/文件描述符/线程/资源限制检查、ELF 二进制检查、发送信号、部署程序以及运行允许的程序。
- **调试**：`gdbserver` 调试会话、`strace` 系统调用跟踪、内核模块列表以及内核崩溃/OOM/pstore 记录。
- **文件与日志**：目录列表、读写文件、读取系统日志和内核日志。
- **服务、软件包与计划任务**：服务列表与控制、已安装软件包管理以及计划任务。
- **配置、ubus 与维护**：UCI 配置读取/应用/确认/回滚、ubus 对象/方法检查与调用、配置备份与恢复以及重启。
- **网络**：网络接口状态、DHCP/ARP/无线客户端列表、无线状态、防火墙规则、监听套接字、DNS 解析跟踪、主动网络探测、抓包、接口控制以及网络/无线/DHCP/防火墙配置。
- **插件与代理**：已知 OpenWrt 插件的检测与状态（DNS、广告拦截、代理、VPN、隧道、DDNS、容器、下载、文件共享、QoS、流量监控、多 WAN）。
- **流量与远程访问**：按客户端统计的流量、QoS、多 WAN、隧道、可能从公网可达的端口、动态 DNS 以及网络唤醒（Wake-on-LAN）。
- **容器与存储**：容器列表、日志与启停/重启、磁盘健康状态、RAID 以及挂载点。

### 主要特点

- **C++17 编写**：不使用 STL、不使用 `std::`、不使用异常、不使用 RTTI。`libubox`、`libubus` 和 `libuci` 静态链接；运行时仅依赖 `libjson-c`（另有系统自带的 `libc`，部分架构还需 `libgcc_s`）。
- **体积小巧**：`apk` 包依架构不同为 267–432 KB；`x86_64` `ipk` 为 320 KB（在 `x86_64` 上安装后约 670 KB）。
- **安全默认**：35 个只读工具默认开启；全部 25 个会修改设备或主动探测的工具默认关闭，必须在 `allow_tool` 中显式配置。其中 10 个还需要一次性确认码，另有 5 个修改配置的工具支持未及时确认时自动回滚。
- **能力感知**：底层程序或服务在设备上缺失时，对应工具会从 `tools/list` 中隐藏。
- **敏感数据脱敏**：从设备返回的文本会尽力将密码、密钥、令牌和代理订阅链接替换为 `***`。
- **一个入口连接所有路由器**：在电脑上添加一个 MCP 入口，然后告诉 AI 路由器的地址即可。无需填写路由器列表，也不用为每台路由器单独配置客户端；参见[一个入口连接所有路由器（Windows 和 Linux）](#zh-multi)。

### 两种传输方式的工作原理

- **SSH（`stdio`）**：客户端通过 SSH 启动 `openwrt-mcp stdio`。仅在客户端连接期间运行一个服务器进程。
- **HTTP（`http`）**：由一个服务进程在配置的地址和端口（默认为 `lan` IPv4 地址的 `8765` 端口）上监听，并在子进程中处理每个连接。
- **电脑端程序**：客户端在电脑上启动 `openwrt-mcp stdio`；它会向你指定的路由器发起 SSH 连接，并在那里使用 `stdio` 传输。

<a id="zh-support"></a>

## 2. 支持范围

### 版本与包管理器

- **目标 OpenWrt 版本**：OpenWrt `25.12` 及以上（使用官方 OpenWrt `25.12.7` SDK 构建）。未在更早版本上测试。
- **包管理器**：`apk` 和 `opkg`。
- **现成安装包**：提供 35 种架构的 `apk` 包（`openwrt-mcp-0.1.0-r1-<arch>.apk`）；`ipk` 仅提供 `x86_64`（`openwrt-mcp_0.1.0-r1_x86_64.ipk`）。为其他架构构建 `ipk` 需要手动使用 SDK 构建（`BuildSdk.sh` 仅在指定 `--arch x86_64` 时接受 `--format ipk`）。
- **下载**：目前尚无公开下载地址；请向项目所有者获取安装包或从源码构建。

### 协议版本

- **MCP 协议版本**：`2026-07-28` 和 `2025-11-25`。
- **支持的方法**：`server/discover`、`initialize`、`ping`、`tools/list`、`tools/call`。
- **能力范围**：仅提供工具（不提供 prompts，不提供 resources）。

### 支持的架构（35 种）

`aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `aarch64_generic`, `arm_arm1176jzf-s_vfp`, `arm_arm926ej-s`, `arm_cortex-a15_neon-vfpv4`, `arm_cortex-a5_vfpv4`, `arm_cortex-a7`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a8_vfpv3`, `arm_cortex-a9`, `arm_cortex-a9_neon`, `arm_cortex-a9_vfpv3-d16`, `arm_fa526`, `arm_xscale`, `armeb_xscale`, `i386_pentium-mmx`, `i386_pentium4`, `loongarch64_generic`, `mips64_mips64r2`, `mips64_octeonplus`, `mips64el_mips64r2`, `mips_24kc`, `mips_mips32`, `mipsel_24kc`, `mipsel_24kc_24kf`, `mipsel_74kc`, `mipsel_mips32`, `powerpc64_e5500`, `powerpc_464fp`, `powerpc_8548`, `riscv64_generic`, `x86_64`.

<a id="zh-install"></a>

## 3. 安装教程

从 [Releases 页面](https://github.com/KyleCyaN/OpenWrt-MCP/releases)下载路由器软件包和电脑端程序，或者自己编译，参见[从源码构建](#zh-build)。请用同一页面上的 `SHA256SUMS` 核对每个文件的 SHA-256。

### 检查架构

在 OpenWrt 设备上运行以下命令以打印其架构：

```sh
. /etc/openwrt_release; echo $DISTRIB_ARCH
```

使用 `scp -O` 将对应的安装包复制到设备上（因为默认的 OpenWrt SSH 服务器没有 SFTP 服务器）：

```sh
scp -O openwrt-mcp-0.1.0-r1-<arch>.apk root@192.168.1.1:/tmp/
```

### 使用 apk 安装

该安装包未签名，因此需要 `--allow-untrusted`。如果缺少 `libjson-c`，`apk` 会从软件源下载（需要联网），或者你也可以先安装 `libjson-c`。

```sh
apk add --allow-untrusted /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

### 使用 opkg 安装

现成的 `ipk` 包仅提供 `x86_64` 版本。先将其复制到设备上：

```sh
scp -O openwrt-mcp_0.1.0-r1_x86_64.ipk root@192.168.1.1:/tmp/
```

先使用 `--noaction` 测试安装，然后再正式安装：

```sh
opkg install --noaction /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
opkg install /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
```

### 验证

检查已安装的版本，并确认 `/etc/config/openwrt-mcp` 的权限为 `600` 且所有者为 `root`：

```sh
openwrt-mcp version
ls -l /etc/config/openwrt-mcp
```

`openwrt-mcp version` 会输出 `0.1.0`。已安装的文件为 `/usr/sbin/openwrt-mcp`、`/etc/init.d/openwrt-mcp` 和 `/etc/config/openwrt-mcp`（权限 `600`，升级时保留）。

### 升级或重装

要安装新版本，请复制新的安装包并运行相同的安装命令；`/etc/config/openwrt-mcp` 会被保留；之后请重新连接 SSH 或重启 HTTP 服务。

- **使用 `apk`**：若要重新安装相同版本，请添加 `--force-reinstall`：

```sh
apk add --allow-untrusted --force-reinstall /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

- **使用 `opkg`**：`opkg` 会将相同版本视为已是最新。请先备份 `/etc/config/openwrt-mcp`，卸载软件包后再重新安装。已修改的配置文件会保留在原位，`opkg` 会将新的默认配置写入 `/etc/config/openwrt-mcp-opkg`：

```sh
cp -p /etc/config/openwrt-mcp /root/openwrt-mcp.config.bak
opkg remove openwrt-mcp
opkg install /tmp/openwrt-mcp_0.1.0-r1_x86_64.ipk
```

### 卸载

使用 `apk` 或 `opkg` 卸载软件包：

```sh
apk del openwrt-mcp
```

```sh
opkg remove openwrt-mcp
```

已修改的 `/etc/config/openwrt-mcp`、`/etc/openwrt-mcp`（快照）、`/tmp/openwrt-mcp-backup` 和 `/tmp/openwrt-mcp-capture` 可能会保留；如不再需要，请手动删除。

### 同名旧程序冲突

如果设备上已存在使用相同文件名的其他程序，安装会报错并将旧程序复制到 `/root/openwrt-mcp.before-package`。请停止旧程序，移走其文件（`/usr/sbin/openwrt-mcp`、`/etc/init.d/openwrt-mcp`、`/etc/config/openwrt-mcp`），然后重新安装。`apk` 仍可能覆盖 `/usr/sbin/openwrt-mcp`；备份文件中保存着旧的二进制文件。

<a id="zh-connect"></a>

## 4. 连接客户端

<a id="zh-multi"></a>

### 一个入口连接所有路由器（Windows 和 Linux）

在 AI 客户端中添加一个入口，之后就可以直接说“检查 192.168.1.1 为什么网络慢”或“对比 192.168.1.1 和 192.168.1.2 的防火墙”。无需填写路由器列表，新增路由器时也不用修改任何配置。

```text
MCP client -> openwrt-mcp (your computer) -> ssh -> openwrt-mcp (router)
```

#### 每台路由器需要什么

1. 已安装 `openwrt-mcp`；参见[安装教程](#zh-install)。
2. 从电脑到路由器的 SSH 密钥登录，因为程序从不询问密码；参见[密钥配置](#zh-ssh-key)。可用以下命令测试：

```sh
ssh root@192.168.1.1 openwrt-mcp version
```

#### 客户端配置

适用于 Antigravity、Claude Desktop 及其他使用根键 `mcpServers` 的客户端，Windows 上：

```json
{
  "mcpServers": {
    "openwrt": {
      "command": "C:\\Tools\\openwrt-mcp\\openwrt-mcp.exe",
      "args": [
        "stdio"
      ]
    }
  }
}
```

在 Linux 上使用程序的完整路径，例如 `"command": "/home/me/bin/openwrt-mcp"`。

适用于 Claude Code：

```sh
claude mcp add openwrt -- /home/me/bin/openwrt-mcp stdio
```

请删掉同一批路由器之前直接启动 `ssh` 的旧配置项，否则每个工具会出现两次。

#### `router` 参数

每个工具都有必填参数 `router`，AI 会根据你的描述自动填入。

| 你的描述 | `router` |
|---|---|
| IPv4 地址 | `192.168.1.1` |
| 主机名 | `openwrt.lan` |
| 其他用户名或 SSH 端口 | `admin@192.168.1.1:2222` |
| IPv6 地址 | `fd00::1` |
| 带端口的 IPv6 地址 | `[fd00::1]:2222` |

默认用户为 `root`，默认端口为 `22`。每条返回结果都以 `router: root@192.168.1.1:22` 开头，便于确认是哪台路由器做出的响应。

#### 工作方式

- 即使尚未连接任何路由器，全部 60 个工具也会一次性全部列出。如果某台路由器不提供某个工具，调用结果会说明原因：该路由器尚未允许这个会修改路由器的工具，或者缺少所需的软件。
- 首次调用某台路由器时会建立一条 SSH 连接，后续调用会复用该连接。连续 10 分钟没有调用后连接会自动关闭。最多可同时连接 16 台路由器，不同路由器的调用可以并行执行。
- 如果你在路由器上新允许了某个工具，直接再次调用即可，无需重启客户端。

#### 选项

选项写在 `stdio` 之前。

| 选项 | 用途 |
|---|---|
| `--allow-public` | 允许连接局域网以外的路由器。默认只接受私网、链路本地和回环地址 |
| `--ssh PROGRAM` | 使用指定的 `ssh` 程序（完整路径）代替系统自带的 `ssh` |
| `--timeout SECONDS` | 单次调用的等待超时时间，`5` 到 `3600` 秒（默认 `120`） |

`openwrt-mcp version` 输出版本号。

#### 安全

- 路由器地址会经过严格校验，并作为独立参数传给 `ssh`，绝不经过 shell。如果填写的是主机名，会先解析再只使用校验通过的 IP 地址。
- 首次连接某台路由器时会保存其主机密钥（`StrictHostKeyChecking=accept-new`）。如果之后密钥发生变化，连接会被拒绝。
- 程序通过系统 `ssh` 使用你自己的 SSH 密钥，不保存密码、密钥或地址，也不在电脑上打开任何端口。
- 授权、确认码、回滚和审计日志都留在每台路由器各自的 `/etc/config/openwrt-mcp` 中。

### 命令行

| 命令 | 用途 |
|---|---|
| `openwrt-mcp stdio` | 通过标准输入输出运行 MCP 服务器（供 SSH 客户端使用） |
| `openwrt-mcp http` | 运行 HTTP MCP 服务器 |
| `openwrt-mcp token` | 在交互式终端中生成新的 HTTP 访问令牌 |
| `openwrt-mcp version` | 打印服务器版本（`0.1.0`） |

选项：
- `--config-dir <directory>`：配置目录（默认 `/etc/config`；`stdio`、`http`、`token` 支持）。
- `--bind <address>`：HTTP 监听地址（仅 `http` 支持）。

退出码：`64` 用法错误，`71` HTTP 启动失败，`74` I/O 失败，`78` 配置错误。

### 不用电脑端程序，直接 SSH

SSH（`stdio`）无需开启 HTTP 或创建令牌即可工作：`stdio` 会忽略 `enabled` 和 `token_sha256`，但授权列表仍然生效。

<a id="zh-ssh-key"></a>

#### 密钥配置

在你的电脑上创建专用 SSH 密钥，并将公钥安装到设备上的 `/etc/dropbear/authorized_keys`（权限 `600`）。首次请先手动连接一次以接受主机密钥。

```sh
ssh-keygen -t ed25519 -f ~/.ssh/openwrt_mcp
cat ~/.ssh/openwrt_mcp.pub | ssh root@192.168.1.1 "cat >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys"
```

MCP 客户端无法输入密码，因此密钥登录必须无需任何提示即可完成。在 `~/.ssh/config` 中添加如下条目，即可直接沿用下文中的客户端示例：

```text
Host 192.168.1.1
  User root
  IdentityFile ~/.ssh/openwrt_mcp
  IdentitiesOnly yes
```

验证非交互式密钥登录可以正常完成且没有任何询问（如果使用下文所述的受限密钥，则无法进行此项检查，因为该密钥始终会启动 `stdio`）：

```sh
ssh -T root@192.168.1.1 openwrt-mcp version
```

它必须输出 `0.1.0`。

#### 测试

通过 `ssh` 在 `stdin` 上发送一行 JSON-RPC：

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}' | ssh root@192.168.1.1 openwrt-mcp stdio
```

#### 受限密钥

若要限制某个密钥使其只能运行 `openwrt-mcp stdio`，可在 `/etc/dropbear/authorized_keys` 中使用如下单行配置（注意：此方式未在真机上测试，且 `no-port-forwarding` 也会阻止 `debug_server_start` 所需的端口转发，因此调试时请使用单独的密钥）：

```text
command="/usr/sbin/openwrt-mcp stdio",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... openwrt-mcp
```

### HTTP

除非修改了 `bind_address` 或 `port`，否则 HTTP 服务默认监听 `lan` 接口的 IPv4 地址和 `8765` 端口。未配置令牌时，服务会拒绝启动（日志中显示 `no access token is configured`）。

#### 分步开启

1. 在设备上的交互式终端中（或通过 `ssh -t`）生成令牌。它会一次性打印一个 64 个字符的令牌，并在 `/etc/config/openwrt-mcp` 中仅保存其 SHA-256（`token_sha256`）。生成新令牌会替换旧令牌，且写入令牌会清除配置文件中的注释。

```sh
ssh -t root@192.168.1.1 openwrt-mcp token
```

2. 启用并重启服务：

```sh
uci set openwrt-mcp.main.enabled=1
uci commit openwrt-mcp
/etc/init.d/openwrt-mcp restart
```

3. 使用 `Authorization: Bearer <token>` 请求头连接到 `http://192.168.1.1:8765/mcp`（仅支持 POST）。

#### 使用 curl 测试

```sh
curl -sS -X POST http://192.168.1.1:8765/mcp \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"}}}}'
```

对于 `tools/call`，还需加上 `-H 'Mcp-Name: <tool>'`。

#### 关闭

```sh
uci set openwrt-mcp.main.enabled=0
uci commit openwrt-mcp
/etc/init.d/openwrt-mcp stop
```

### Claude Code

通过 CLI 添加（SSH 或 HTTP）：

```sh
claude mcp add --transport stdio openwrt -- ssh -T root@192.168.1.1 openwrt-mcp stdio
```

```sh
claude mcp add --transport http openwrt http://192.168.1.1:8765/mcp --header "Authorization: Bearer <token>"
```

或在项目根目录配置 `.mcp.json`（支持展开 `${VAR}` 和 `${VAR:-default}`）：

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "stdio",
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

`.mcp.json` 中的 HTTP 条目：

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "http",
      "url": "http://192.168.1.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${OPENWRT_MCP_TOKEN}"
      }
    }
  }
}
```

在会话中使用 `/mcp` 或运行 `claude mcp list` 检查状态。

### Claude Desktop

从 **Settings > Developer > Edit Config** 打开 `claude_desktop_config.json`（macOS：`~/Library/Application Support/Claude/`，Windows：`%APPDATA%\Claude\`，Linux：`~/.config/Claude/`），添加 SSH 条目，然后完全退出并重启。日志位于 `~/Library/Logs/Claude`（macOS）或 `%APPDATA%\Claude\logs`（Windows）。

```json
{
  "mcpServers": {
    "openwrt": {
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

### VS Code

VS Code（GitHub Copilot）在工作区根目录使用 `.mcp.json`（或用户级配置 `~/.copilot/mcp-config.json`），根键为 `mcpServers`，其 `stdio`/`http` 字段与 Claude Code 相同（`type`、`command`、`args`、`url`、`headers`、`${NAME}` 引用）。旧版使用 `servers` 键的 `.vscode/mcp.json` 已被弃用。

```json
{
  "mcpServers": {
    "openwrt": {
      "type": "stdio",
      "command": "ssh",
      "args": [
        "-T",
        "root@192.168.1.1",
        "openwrt-mcp",
        "stdio"
      ]
    }
  }
}
```

### 其他客户端

对于其他支持 stdio 的 MCP 客户端，请将其配置为运行命令 `ssh`，参数为 `["-T", "root@192.168.1.1", "openwrt-mcp", "stdio"]`。

<a id="zh-security"></a>

## 5. 授权与安全

配置保存在 `/etc/config/openwrt-mcp` 的 `config server 'main'` 中。服务器要求该文件必须是由 `root` 所有的普通文件，且同组用户和其他用户均不可写；软件包安装时权限为 `600`。否则服务器将拒绝启动。

### 配置选项

| 选项 | 类型 | 默认值 | 含义 |
|---|---|---|---|
| `config_version` | `option` | `1` | 请勿修改 |
| `enabled` | `option` | `0` | HTTP 服务开关；SSH 不使用此项 |
| `port` | `option` | `8765` | HTTP 端口 |
| `bind_address` | `option` | 空（`lan` IPv4） | HTTP 监听地址 |
| `token_sha256` | `option` | 无 | 由 `openwrt-mcp token` 写入 |
| `allowed_host` | `list` | 无 | 额外接受的 `Host` 名称 |
| `allowed_origin` | `list` | 无 | 接受的浏览器 `Origin` 值（精确匹配） |
| `allow_tool` | `list` | 无 | 每条一个工具名；全部 25 个非只读工具均需在此列出 |
| `write_path` | `list` | 无 | `file_write` 和 `program_deploy` 允许的绝对路径目录；`/` 会被忽略 |
| `run_path` | `list` | 无 | `program_run` 和 `debug_server_start` `program` 允许的绝对路径目录 |
| `allow_service` | `list` | 无 | `service_control` 允许操作的关键连接服务 |
| `allow_ubus` | `list` | 无 | `ubus_call` 允许的 `'object method'` 对 |
| `probe_target` | `list` | 无 | `network_probe` 允许的公网地址或域名；`'*'` 表示全部 |

### 配置示例

```text
config server 'main'
	option config_version '1'
	option enabled '0'
	option port '8765'
	list allow_tool 'service_control'
	list allow_tool 'network_config'
	list allow_tool 'uci_confirm'
	list allow_tool 'file_write'
	list allow_tool 'program_run'
	list allow_tool 'ubus_call'
	list allow_tool 'network_probe'
	list write_path '/opt/dev'
	list run_path '/opt/dev'
	list allow_service 'firewall'
	list allow_ubus 'file stat'
	list probe_target 'example.com'
```

切勿将 `/usr/bin` 等系统目录加入 `run_path`，否则其中的每个程序都可以以 root 身份运行。

### 如何开放一个修改类工具

仅已提交的配置生效。例如，允许 `service_control`：

1. 将该工具添加到 `allow_tool`：

```sh
uci add_list openwrt-mcp.main.allow_tool='service_control'
```

2. 提交配置：

```sh
uci commit openwrt-mcp
```

3. 重新连接 SSH（针对 `stdio`），或重启 HTTP 服务：

```sh
/etc/init.d/openwrt-mcp restart
```

之后如需移除，请使用 `uci del_list openwrt-mcp.main.allow_tool='service_control'` 并提交。

### 确认码流程（10 个工具）

需要一次性确认码的 10 个工具为：`uci_apply`、`package_install`、`system_reboot`、`interface_control`、`wireless_config`、`network_config`、`dhcp_config`、`firewall_config`、`backup_restore` 和 `proxy_control`。

首次调用不带 `confirm_code` 时不会做任何修改，而是返回包含 `confirmCode`、`confirmExpiresInSeconds`（`300`）和 `nextStep` 的预览。用户同意后，使用完全相同的参数并加上 `confirm_code` 再次调用该工具。确认码与这些参数绑定，仅可使用一次，5 分钟后过期。

首次调用（仅预览）：

```json
{
  "name": "interface_control",
  "arguments": {
    "interface": "wan",
    "action": "restart"
  }
}
```

第二次调用（执行更改）：

```json
{
  "name": "interface_control",
  "arguments": {
    "interface": "wan",
    "action": "restart",
    "confirm_code": "<confirmCode>"
  }
}
```

### 自动回滚（`uci_apply`、`network_config`、`wireless_config`、`dhcp_config`、`firewall_config`）

1. 应用更改（使用 `confirm_code` 确认后）。返回结果包含 `handle`、`confirmWithinSeconds` 和 `snapshot`。
2. 检查设备是否仍可访问。
3. 在截止时间（`rollback_seconds`，范围 `30`–`600`，默认 `60`）之前使用 `handle` 调用 `uci_confirm`。如果未及时确认，系统会自动恢复之前的配置。
4. 如需立即撤销更改，请使用 `"action": "rollback"` 调用 `uci_confirm`。请记得同时在 `allow_tool` 中允许 `uci_confirm`。

快照保存在 `/etc/openwrt-mcp/snapshots`（保留最新的 10 个）。

确认更改：

```json
{
  "name": "uci_confirm",
  "arguments": {
    "handle": "<handle>"
  }
}
```

立即回滚：

```json
{
  "name": "uci_confirm",
  "arguments": {
    "handle": "<handle>",
    "action": "rollback"
  }
}
```

### 审计日志

每次工具调用都会写入系统日志（syslog）：

```sh
logread | grep openwrt-mcp
```

日志示例：

```text
tool=system_info client="my-client" result=OK duration_ms=3
```

修改操作还会记录一条脱敏后的详细信息日志。客户端名称中的非 ASCII 字符会显示为 `?`。

### 永远不可修改的文件

任何工具都不能修改服务器自身的程序、配置、状态或快照，也不能修改 `/etc/passwd`、`/etc/shadow`、`/etc/group`、`dropbear` 或 SSH 密钥以及 `rpcd` 配置。没有任何工具会修改 `root` 密码。

### HTTP 安全与警告

HTTP 未加密。请仅在受信任的局域网内使用，切勿将端口转发到公网。如需远程访问，请使用 VPN 或 SSH。

- `Host` 请求头必须与监听地址或 `allowed_host` 条目匹配（否则返回 `403`）。
- 浏览器的 `Origin` 请求头必须与 `allowed_origin` 条目精确匹配（否则返回 `403`）。
- 缺少令牌或令牌错误返回 `401`。
- 同一地址在 60 秒内失败 10 次将被封禁 60 秒（`429`）。失败在连接关闭后才计入，所以封禁可能稍晚一点生效。
- 请求体大小限制为 `1 MiB`。

<a id="zh-tools"></a>

## 6. 工具参考

`openwrt-mcp` 提供 60 个工具：
- **35 个只读工具**：默认开启。
- **25 个会修改设备或主动探测的工具**：全部默认关闭；每个工具都必须列入 `/etc/config/openwrt-mcp` 的 `allow_tool` 中。
- **确认码**：25 个非只读工具中有 10 个需要一次性 `confirm_code`。不带 `confirm_code` 调用工具不会做任何修改，而是返回包含 `confirmCode`、`confirmExpiresInSeconds`（300）和 `nextStep` 的预览。使用完全相同的参数加上 `confirm_code` 再次调用即可应用更改。确认码与这些参数绑定，仅可使用一次，5 分钟后过期。
- **缺失工具**：设备上缺少所需程序或服务的工具会从 `tools/list` 中隐藏。调用未被允许或不可用的工具会返回 JSON-RPC 错误 `Unknown tool`。

`tools/call` 请求传入 `name` 和 `arguments`：

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"system_info","arguments":{}}}
```

在响应中，`content[0].text` 保存文本形式的 JSON 结果，`structuredContent` 保存相同的 JSON 对象。当工具执行失败时，`isError` 为 `true`，`content[0].text` 包含原因。

### 6.1 设备与系统

#### `system_info`
读取设备型号、固件版本、CPU 架构、内核、运行时间、内存和软件包管理器。建议先调用此工具以了解设备支持的功能。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"system_info","arguments":{}}
```

**返回**: `hostname`、`model`、`boardName`、`release`、`target`、`packageArch`、`kernel`、`byteOrder`、`pointerBits`、`uptimeSeconds`、`memoryTotalBytes`、`memoryAvailableBytes` 和 `packageManager`。

#### `resource_snapshot`
读取 CPU 使用率、负载、内存、存储空间和温度。CPU 使用率在 `sampleMs` 期间采样测量。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `sampleMs` | integer | 否 | `500` | 100–5000 | CPU 使用率采样时长（毫秒） |

```json
{"name":"resource_snapshot","arguments":{"sampleMs":500}}
```

**返回**: `sampleMs`、`cpu`（`cores`、`usagePercent`）、`load`（`one`、`five`、`fifteen`）、`uptimeSeconds`、`memory`（`totalBytes`、`availableBytes`、`freeBytes`、`cachedBytes`、`bufferBytes`、`swapTotalBytes`、`swapFreeBytes`）、`storage`（`path`、`usedPercent`）、`temperatures`（`name`、`milliCelsius`）、`temperatureStatus` 和 `truncated`。

#### `device_capabilities`
列出已安装的调试程序、内核调试特性以及此服务器在该设备上可提供的工具。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"device_capabilities","arguments":{}}
```

**返回**: `programs`（`name`、`path`）、`missingPrograms`、`kernel`（`configAvailable`、`btf`、`debugfsMounted`、`tracefsMounted`、`kallsyms`、`pstore`、`cgroup2`、`corePattern`、`perfEventParanoid`、`kptrRestrict`、`dmesgRestrict`、`ptraceScope`）、`tools`（`name`、`available`）和 `truncated`。

### 6.2 进程与程序

#### `process_list`
列出正在运行的进程及其命令行、状态、内存和 CPU 使用率。CPU 使用率在 `sampleMs` 期间采样测量。命令行中的密码会被脱敏。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `name` | string | 否 | — | — | 仅列出名称或脱敏后命令行包含此文本的进程（忽略大小写） |
| `sort` | string | 否 | — | `cpu`, `memory`, `pid` | 返回进程的排序方式 |
| `limit` | integer | 否 | — | 1–500 | 返回的最大进程数 |
| `sampleMs` | integer | 否 | — | 0–5000 | 采样 CPU 使用率的毫秒数；0 表示跳过 CPU 测量 |
| `includeKernelThreads` | boolean | 否 | — | — | 包含内核线程和命令行空缺的进程 |

```json
{"name":"process_list","arguments":{"sort":"cpu","limit":20,"sampleMs":500}}
```

**返回**: `total`、`matched`、`truncated` 和 `processes`（`pid`、`ppid`、`name`、`command`、`state`、`threads`、`residentBytes`、`virtualBytes`、`cpuPercent`）。

#### `process_inspect`
读取单个进程的内存映射、打开的文件描述符、线程和资源限制。绝不返回环境变量。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `pid` | integer | 是 | — | 1–4194304 | 要检查的进程 ID |
| `sections` | array | 否 | — | 1–4 项；可选项：`maps`、`descriptors`、`threads`、`limits` | 要返回的部分；默认返回全部 |

```json
{"name":"process_inspect","arguments":{"pid":1,"sections":["maps","limits"]}}
```

**返回**: `pid`、`ppid`、`name`、`command`、`state`、`residentBytes`、`virtualBytes`、`executable`、`userId`、`peakResidentBytes`，以及请求的部分（`maps`、`descriptors`、`threads`、`limits`），在适用时包含 `entries`、`total`、`truncated` 和 `error`。

#### `process_signal`
向单个进程发送信号并报告其是否退出。拒绝向 PID 1、SSH 会话、核心系统守护进程以及本服务器发送信号。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `processId` | integer | 是 | — | 1–4194304 | 目标进程 ID |
| `signal` | string | 是 | — | `TERM`, `KILL`, `INT`, `HUP`, `USR1`, `USR2`, `QUIT`, `STOP`, `CONT` | 要发送的信号名称 |
| `startTicks` | integer | 否 | — | 0– | 可选，来自 `process_list` 的进程启动 ticks |
| `waitMs` | integer | 否 | `2000` | 0–10000 | 等待进程退出的毫秒数 |

```json
{"name":"process_signal","arguments":{"processId":1234,"signal":"TERM","waitMs":2000}}
```

**返回**: `processId`、`name`、`signal`、`delivered`、`exited` 和 `elapsedMs`。

#### `program_deploy`
安装已上传的程序：检查 SHA-256、ELF 架构和可用空间，保留上一版本，并原子替换目标文件。目标目录必须由用户通过 `write_path` 允许。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `stagedPath` | string | 是 | — | — | 已上传程序文件的规范化绝对路径。 |
| `sha256` | string | 是 | — | — | 预期的 SHA-256 摘要（64 位十六进制字符）。 |
| `targetPath` | string | 是 | — | — | 位于允许的 `write_path` 下的规范化绝对目标路径。 |
| `service` | string | 否 | — | — | 可选，部署后要重启的 init.d 服务名称。 |

```json
{"name":"program_deploy","arguments":{"stagedPath":"/tmp/myprog","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","targetPath":"/opt/dev/myprog"}}
```

**返回**: `targetPath`、`sizeBytes`、`sha256`、`backupPath`、`service`（`name`、`exitCode`、`outcome`）和 `rollbackHint`。

**限制**: 目标目录需要 `write_path`；重启关键连接服务需要 `allow_service`。请先使用 `scp -O` 上传文件，并在设备上运行 `sha256sum /tmp/myprog` 获取 SHA-256。

#### `program_run`
从用户通过 `run_path` 允许的目录中运行单个程序。参数以数组形式传递，不经过 shell。程序以 root 身份运行，并在超时时被终止。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `program` | string | 是 | — | — | 位于允许的 `run_path` 下的可执行文件的规范化绝对路径。 |
| `arguments` | array | 否 | — | 0–64 项 | 可选，直接传递（不经过 shell）的命令行参数。 |
| `timeoutSeconds` | integer | 否 | `10` | 1–45 | 执行超时时间（秒）。 |

```json
{"name":"program_run","arguments":{"program":"/opt/dev/myprog","arguments":["--version"],"timeoutSeconds":10}}
```

**返回**: `program`、`exitCode`、`signal`、`timedOut`、`elapsedMs`、`stdout`、`stderr`、`stdoutTruncated` 和 `stderrTruncated`。

**限制**: 需要 `run_path`。以 root 身份运行。

#### `elf_inspect`
读取 ELF 文件的架构、字节序、浮点 ABI、动态链接器和所需库，并报告此设备上缺失的库。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `path` | string | 是 | — | — | 要检查的 ELF 文件路径 |

```json
{"name":"elf_inspect","arguments":{"path":"/usr/sbin/openwrt-mcp"}}
```

**返回**: `path`、`sizeBytes`、`type`、`machine`、`bits`、`byteOrder`、`floatAbi`、`isDynamic`、`interpreter`、`interpreterExists`、`soname`、`runPath`、`stripped`、`hasDebugInfo`、`matchesDevice`、`libraries`（`name`、`found`）、`missingLibraries`、`incomplete` 和 `truncated`。

### 6.3 调试

#### `debug_server_start`
为正在运行的进程或程序启动 `gdbserver`。它仅在设备的 `127.0.0.1` 上监听；请通过 SSH 转发端口。当调试器连接时会附加到目标，并在到达时间限制时自动结束。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: `gdbserver`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `processId` | integer | 否 | — | 1–4194304 | 要附加的运行中进程 ID |
| `program` | string | 否 | — | — | 要运行的程序的规范化绝对路径 |
| `arguments` | array | 否 | — | — | 程序参数（仅与 `program` 一起使用） |
| `port` | integer | 否 | `2345` | 1024–65535 | `127.0.0.1` 上的 TCP 端口 |
| `lifetimeSeconds` | integer | 否 | `600` | 60–3600 | 会话生存期（秒） |

```json
{"name":"debug_server_start","arguments":{"processId":1234,"port":2345,"lifetimeSeconds":600}}
```

**返回**: `sessionId`、`port`、`processId`、`expiresInSeconds`、`sshForward` 和 `gdbCommand`。

**限制**: 使用 `program` 时，程序必须位于 `run_path` 内。提供 `processId` 或 `program` 之一。返回现成的 `sshForward` 和 `gdbCommand`。

#### `debug_server_stop`
按会话 ID 停止正在运行的 `gdbserver` 调试会话。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: `gdbserver`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `sessionId` | string | 是 | — | — | 调试会话 ID |

```json
{"name":"debug_server_stop","arguments":{"sessionId":"0123456789abcdef"}}
```

**返回**: `sessionId` 和 `state`。

**限制**: `sessionId` 来自 `debug_server_start`。

#### `process_trace`
使用 `strace` 短时间跟踪运行中进程的系统调用。被跟踪期间进程会变慢。不返回文件内容和缓冲区。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: `strace`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `processId` | integer | 是 | — | 1–4194304 | 要跟踪的运行中进程 ID |
| `seconds` | integer | 否 | `5` | 1–30 | 跟踪时长（秒） |
| `filter` | string | 否 | — | `file`, `network`, `process`, `signal`, `desc`, `memory` | 系统调用类别过滤器 |
| `maxCalls` | integer | 否 | `100` | 1–500 | 返回的最大调用次数 |

```json
{"name":"process_trace","arguments":{"processId":1234,"seconds":5,"filter":"file","maxCalls":100}}
```

**返回**: `processId`、`seconds`、`calls`（`name`、`arguments`、`result`、`error`、`durationUs`）、`summary`、`errors`、`totalUs`、`truncated` 和 `skippedLines`。

#### `module_list`
从 `/proc/modules` 列出已加载的内核模块，并可选读取模块参数。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `nameFilter` | string | 否 | — | — | 可选的模块名称子串过滤器 |
| `includeParameters` | boolean | 否 | `false` | — | 是否读取模块参数和版本 |
| `limit` | integer | 否 | `200` | 1–500 | 返回的最大模块数 |

```json
{"name":"module_list","arguments":{"includeParameters":false,"limit":200}}
```

**返回**: `modules`（`name`、`sizeBytes`、`referenceCount`、`usedBy`、`state`、`version`、`parameters`）、`totalCount` 和 `truncated`。

#### `crash_list`
列出最近的内核崩溃、OOM 杀进程、核心转储和 pstore 记录。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `sinceHours` | integer | 否 | — | 1–8760 | 仅包含过去 N 小时内具有已知时间戳的崩溃记录。 |
| `limit` | integer | 否 | `20` | 1–100 | 返回的最大崩溃记录数。 |

```json
{"name":"crash_list","arguments":{"sinceHours":24,"limit":20}}
```

**返回**: `crashes`（`kind`、`time`、`program`、`processId`、`signal`、`path`、`sizeBytes`、`summary`）、`sources`、`unavailable`、`truncated` 和 `corePattern`。

### 6.4 文件与日志

#### `file_list`
列出目录及其大小、权限和修改时间。私钥等受保护位置会被标记且绝不打开。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `path` | string | 是 | — | — | 要列出的目录路径 |
| `depth` | integer | 否 | `1` | 1–4 | 要列出的目录层级数 |
| `limit` | integer | 否 | `200` | 1–1000 | 返回的最大条目数 |

```json
{"name":"file_list","arguments":{"path":"/etc/config","depth":1,"limit":200}}
```

**返回**: `path`、`protected`、`mountPoint`、`count`、`truncated` 和 `entries`（`path`、`type`、`sizeBytes`、`mode`、`userId`、`groupId`、`modified`、`target`）。

#### `file_read`
以文本形式读取普通文件的一部分，或以 base64 形式读取二进制数据。在应用偏移量之前会先对密码和密钥进行脱敏。无法读取私钥、密码文件和本服务器自身的配置。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `path` | string | 是 | — | — | 要读取的文件路径 |
| `offset` | integer | 否 | `0` | 0–9007199254740991 | 开始读取的字节偏移量 |
| `length` | integer | 否 | `16384` | 1–65536 | 返回的最大字节数 |

```json
{"name":"file_read","arguments":{"path":"/etc/openwrt_release","offset":0,"length":16384}}
```

**返回**: `path`、`sizeBytes`、`offset`、`returnedBytes`、`encoding`（`text` 或 `base64`）、`content`、`redacted`、`truncated` 和 `nextOffset`。

#### `file_write`
在用户通过 `write_path` 允许的目录中替换或创建文本文件。要修改现有文件，请传入其当前内容的 `sha256`。旧文件会保留作为备份。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `path` | string | 是 | — | — | 位于允许的 `write_path` 目录内的规范化绝对路径。 |
| `content` | string | 是 | — | — | 要写入的文本内容。 |
| `expected_sha256` | string | 否 | — | — | 现有文件内容的 SHA-256 十六进制摘要，替换现有文件时必填。 |

```json
{"name":"file_write","arguments":{"path":"/opt/dev/example.txt","content":"hello\n"}}
```

**返回**: `path`、`created`、`sizeBytes`、`sha256`、`backupPath` 和 `outcome`。

**限制**: 需要 `write_path`。内容最多 262144 字节。旧文件保存为 `<path>.bak-YYYYMMDDHHMMSS`（UTC）。

#### `log_read`
读取系统日志或内核日志，最新条目在最后。读取不会清除日志。密码和密钥会被脱敏。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `source` | string | 否 | `system` | `system`, `kernel` | 要读取的日志来源 |
| `lines` | integer | 否 | `100` | 1–1000 | 返回的最大日志条目数 |
| `keyword` | string | 否 | — | — | 仅保留进程名或消息包含此文本的条目（忽略大小写） |
| `minimumLevel` | string | 否 | `debug` | `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug` | 保留级别编号不大于此级别的条目 |
| `process` | string | 否 | — | — | 仅保留来自此进程名的条目（忽略大小写） |

```json
{"name":"log_read","arguments":{"source":"system","lines":100,"minimumLevel":"warning"}}
```

**返回**: `source`、`matched`、`truncated` 和 `entries`（`time`、`uptimeMs`、`level`、`process`、`pid`、`message`、`messageTruncated`）。

### 6.5 服务、软件包与计划任务

#### `service_list`
列出 init 脚本和 procd 服务及其运行状态、进程 ID、退出码和开机自启状态。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `name` | string | 否 | — | — | 仅列出名称包含此文本的服务（忽略大小写）。 |
| `state` | string | 否 | `all` | `all`, `running`, `stopped` | 按运行状态筛选要列出的服务。 |

```json
{"name":"service_list","arguments":{"state":"running"}}
```

**返回**: `total`、`truncated` 和 `services`（`name`、`enabled`、`startOrder`、`hasScript`、`registered`、`running`、`note`、`instances`、`pid`、`exitCode`、`command`、`runStateAvailable`）。

#### `service_control`
启动、停止、重启、重载、启用或禁用 init 脚本。可能中断连接的服务必须由用户通过 `allow_service` 允许。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `service` | string | 是 | — | — | 服务名称 |
| `action` | string | 是 | — | `start`, `stop`, `restart`, `reload`, `enable`, `disable` | 要执行的操作 |

```json
{"name":"service_control","arguments":{"service":"dnsmasq","action":"restart"}}
```

**返回**: `service`、`action`、`outcome`、`enabled`、`running`、`exitCode` 和 `output`。

**限制**: 绝不可控制：`openwrt-mcp`、`rpcd`、`ubus`、`boot`、`done`、`umount`、`sysctl`、`system`。需要 `allow_service`：`network`、`firewall`、`dropbear`、`sshd`、`uhttpd`、`nginx`、`wpad`、`netifd`。

#### `package_query`
搜索已安装的软件包，显示单个软件包及其依赖和文件，或查找拥有某个文件的软件包。仅使用本地软件包数据库，绝不联网。

**默认**: 只读，默认开启  **依赖**: apk 或 opkg 软件包数据库

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `name` | string | 否 | — | — | 要显示的已安装软件包的精确名称。 |
| `search` | string | 否 | — | — | 列出名称包含此文本的软件包。 |
| `file` | string | 否 | — | — | 要查找所属软件包的绝对路径。 |
| `limit` | integer | 否 | `200` | 1–1000 | 返回的最大软件包数或文件数。 |

```json
{"name":"package_query","arguments":{"search":"dnsmasq","limit":50}}
```

**返回**: `manager`、`total`、`truncated` 和 `packages`（`name`、`version`、`installed`、`architecture`、`description`、`dependencies`、`installedBytes`、`files`、`fileCount`），或在按文件查询时返回 `file` 和 `owner`。

#### `package_install`
按名称或从本地软件包文件安装单个软件包。首次调用仅进行模拟并返回一次性确认码。不会更新软件源。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: `apk` 或 `opkg`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `package` | string | 是 | — | — | 软件包名称或 `/tmp/` 下的本地软件包文件路径。 |
| `confirm_code` | string | 否 | — | — | 预览调用返回的一次性确认码。 |

```json
{"name":"package_install","arguments":{"package":"htop"}}
```

**返回**: 预览时返回 `applied`（false）、`changes`、`warnings`、`confirmCode`、`confirmExpiresInSeconds` 和 `nextStep`；应用时返回 `applied`、`outcome`、`exitCode`、`output`、`freeBytesBefore` 和 `freeBytesAfter`，或在安装仍在进行时返回 `outcome` 和 `message`。`previousResult` 保存上一次安装的结果（`package`、`exitCode`、`output`）。

**限制**: 不更新软件源。耗时较长的安装会返回 `outcome` = `running`；仅传入 `package` 再次调用即可获取结果。不能修改 `openwrt-mcp` 软件包自身。

#### `cron_list`
列出 `/etc/crontabs` 中的计划任务及其下次运行时间（UTC 和设备本地时间），以及 `crond` 是否正在运行。命令中的密钥会被脱敏。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `user` | string | 否 | — | — | 仅列出此用户的 crontab，例如 root。 |

```json
{"name":"cron_list","arguments":{"user":"root"}}
```

**返回**: `crondRunning`、`totalJobs`、`truncated` 和 `jobs`（`user`、`schedule`、`command`、`atReboot`、`note`、`ignored`）。

### 6.6 配置、ubus 与维护

#### `uci_get`
以 JSON 形式读取 UCI 配置，包括未提交的更改。不传 `config` 时列出配置名称。密码、密钥和代理订阅地址会被脱敏。

**默认**: 只读，默认开启  **依赖**: `/etc/config`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `config` | string | 否 | — | — | `/etc/config` 中的配置名称。 |
| `section` | string | 否 | — | — | 节名称，或 `@type[index]`（负数索引表示从末尾计数）。 |
| `option` | string | 否 | — | — | 选项名称；需要同时提供 `section`。 |

```json
{"name":"uci_get","arguments":{"config":"network","section":"lan"}}
```

**返回**: `configs`（`total`、`truncated`），或 `config`、`sectionCount`、`sections`（`name`、`type`、`anonymous`、`options`）、`option`、`value` 和 `pendingChanges`（`operation`、`section`、`option`、`value`）。

**限制**: 无法读取 `openwrt-mcp` 配置。

#### `uci_apply`
预览并应用带自动回滚的 UCI 配置更改。首次调用仅返回差异和一次性确认码。应用后请在截止时间前调用 `uci_confirm`，否则设备会恢复旧配置。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `changes` | array | 是 | — | 1–200 项 | 要按顺序应用的 UCI 编辑列表。 |
| `rollback_seconds` | integer | 否 | `60` | 30–600 | 未确认时自动回滚前的等待秒数。 |
| `confirm_code` | string | 否 | — | — | 来自预览的一次性确认码。 |

`changes` 的元素结构：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| action | string | 是 | `add`、`set` 或 `remove` |
| config | string | 是 | UCI 包名称 |
| section | string | 否 | 节名称 |
| type | string | 否 | 节类型（`add` 时必填） |
| option | string | 否 | 选项名称 |
| value | string | 否 | 单个值（用于 `set`） |
| values | array | 否 | 列表值（用于 `set`） |
| options | object | 否 | 初始选项（用于 `add`） |

```json
{"name":"uci_apply","arguments":{"changes":[{"action":"set","config":"dhcp","section":"lan","option":"leasetime","value":"6h"}],"rollback_seconds":60}}
```

**返回**: 预览时返回 `changes`（`config`、`section`、`option`、`old`、`new`）、`changeCount`、`truncated`、`warnings`、`rollbackSeconds`、`confirmCode`、`confirmExpiresInSeconds` 和 `nextStep`；应用时返回 `applied`、`handle`、`confirmWithinSeconds`、`snapshot` 和 `nextStep`。

**限制**: 预览 → 确认码 → 应用 → 在 `rollback_seconds`（默认 60）内使用返回的 `handle` 调用 `uci_confirm`，否则自动回滚。请使用 `uci_get` 显示的节 `name`（匿名节也一样）；不接受 `@system[0]` 这类写法。

#### `uci_confirm`
确认由此服务器做出的待定配置更改，或立即回滚。若不确认，设备会在截止时间自动回滚。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `handle` | string | 是 | — | — | `uci_apply` 返回的 16 位十六进制句柄。 |
| `action` | string | 否 | `confirm` | `confirm`, `rollback` | 确认还是回滚待定更改。 |

```json
{"name":"uci_confirm","arguments":{"handle":"0123456789abcdef","action":"confirm"}}
```

**返回**: `handle`、`state` 和 `message`。

**限制**: 请将此工具与所有配置工具一起添加到授权列表，否则更改总是会回滚。

#### `ubus_list`
列出 ubus 对象及其方法和参数类型。

**默认**: 只读，默认开启  **依赖**: ubus

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `object` | string | 否 | — | — | 要列出的对象名称；末尾的 `*` 表示前缀匹配。 |

```json
{"name":"ubus_list","arguments":{"object":"system*"}}
```

**返回**: `total`、`truncated` 和 `objects`。

#### `ubus_call`
调用单个 ubus 方法。内置列表中的只读方法始终可用；其他方法必须由用户通过 `allow_ubus` 允许。已被其他工具覆盖的方法会被拒绝。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `object` | string | 是 | — | — | ubus 对象名称 |
| `method` | string | 是 | — | — | ubus 方法名称 |
| `arguments` | object | 否 | — | — | 可选的 JSON 对象参数 |
| `timeoutSeconds` | integer | 否 | `10` | 1–30 | 调用超时时间（秒） |

```json
{"name":"ubus_call","arguments":{"object":"system","method":"info","timeoutSeconds":10}}
```

**返回**: `object`、`method`、`reply` 和 `truncated`。

**限制**: 工具被允许后，内置只读方法即可使用：`system board`、`system info`、`service list`、`network.interface dump`、`network.interface.<name> status`、`network.device status`、`network.wireless status`、`dhcp ipv4leases`、`dhcp ipv6leases`、`iwinfo devices/info/assoclist/scan`、`hostapd.<name> get_clients/get_status`、`mwan3 status`、`luci-rpc getBoardJSON/getHostHints/getNetworkDevices/getDHCPLeases`、`lxc list`。其他所有方法都需要 `allow_ubus`。

#### `backup_create`
使用 `sysupgrade -b` 创建配置备份。归档包含密码和密钥，因此仅保存在设备上且只有 root 可读。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: `sysupgrade`

无参数。

```json
{"name":"backup_create","arguments":{}}
```

**返回**: `path`、`sizeBytes`、`sha256`、`createdAt` 和 `warning`。

**限制**: 文件保存在 `/tmp/openwrt-mcp-backup`（重启后会丢失；请使用 `scp -O` 拷走）。

#### `backup_restore`
从同一设备上由 `backup_create` 创建的备份恢复配置文件。绝不会恢复 `openwrt-mcp` 设置、密码、SSH 密钥和脚本。首次调用仅返回文件列表和一次性确认码。之后需要重启。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: `tar`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `path` | string | 是 | — | — | 备份归档的绝对路径。 |
| `sha256` | string | 是 | — | — | 备份归档的预期 SHA-256 十六进制摘要。 |
| `board` | string | 是 | — | — | 创建该备份的设备的主板名称。 |
| `confirm_code` | string | 否 | — | — | 预览响应返回的一次性确认码。 |

```json
{"name":"backup_restore","arguments":{"path":"/tmp/openwrt-mcp-backup/backup-20260101-120000-0123abcd.tar.gz","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","board":"example,router-v1"}}
```

**返回**: 预览时返回 `path`、`board`、`filesToRestore`、`filesToRestoreCount`、`skipped`（`path`、`reason`）、`skippedCount`、`needsReboot`、`applied`（false）、`confirmCode`、`confirmExpiresInSeconds` 和 `nextStep`；应用时返回 `applied`、`restoredCount`、`skippedCount`、`snapshotId`、`needsReboot` 和 `outcome`。恢复失败后，`oldFilesDirectory` 指明保存旧文件的目录。

**限制**: `board` 必须等于 `system_info` 返回的 `boardName`；`path` 和 `sha256` 来自 `backup_create`。

#### `system_reboot`
延迟后重启设备。首次调用仅返回一次性确认码。未确认的配置更改和 `/tmp` 中的文件将会丢失。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `delaySeconds` | integer | 否 | `10` | 5–300 | 重启前的延迟秒数 |
| `confirm_code` | string | 否 | — | — | 预览步骤返回的一次性确认码 |

```json
{"name":"system_reboot","arguments":{"delaySeconds":10}}
```

**返回**: 预览时返回 `delaySeconds`、`uptimeSeconds`、`message`、`applied`（false）、`confirmCode`、`confirmExpiresInSeconds` 和 `nextStep`；应用时返回 `applied`、`delaySeconds` 和 `scheduledAt`。

### 6.7 网络

#### `network_status`
读取网络接口及其状态、地址、路由、DNS 服务器以及设备流量和错误计数器。

**默认**: 只读，默认开启  **依赖**: ubus `network.interface`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `interface` | string | 否 | — | — | 精确匹配的 UCI 接口名称，例如 `"wan"`。 |

```json
{"name":"network_status","arguments":{"interface":"wan"}}
```
**返回**: `interfaces`（包含 `routes` 的接口列表）、`devices`（包含 `statistics` 和 `errors` 的设备列表）、`total`、`truncated`。

#### `client_list`
从 DHCP 租约、邻居表和无线关联中列出本地网络上可见的设备。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `query` | string | 否 | — | — | 在主机名、IP 地址或 MAC 地址中查找的文本（不区分大小写）。 |
| `limit` | integer | 否 | `200` | 1–1000 | 返回的最大客户端数量。 |

```json
{"name":"client_list","arguments":{"query":"192.168.1","limit":50}}
```
**返回**: `clients`（每项包含 `device`、`hostName`、`macAddress`、`addresses`、`leaseExpiresAt`、`leasePermanent`、`neighbourState`、`connection`、`signalDbm`、`sources`）、`total`、`truncated`。

#### `wireless_status`
读取无线接口的信道、信号、速率、加密方式和已连接客户端。

**默认**: 只读，默认开启  **依赖**: ubus 对象 `iwinfo`（软件包 `rpcd-mod-iwinfo`）

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `device` | string | 否 | — | — | 要读取的无线设备名称，例如 `wlan0`。 |

```json
{"name":"wireless_status","arguments":{"device":"wlan0"}}
```
**返回**: `devices`（每项包含 `device`、`hardwareModes`、`qualityPercent`、`signalDbm`、`noiseDbm`、`clientCount`、`clients`（含 `inactiveMs`、`receiveRateKbps`、`transmitRateKbps`），或 `error`）、`total`、`truncated`。

#### `firewall_status`
从 nftables 和 iptables 读取活动防火墙链和规则。不列出集合元素。可使用 `table` 和 `chain` 缩小结果范围。

**默认**: 只读，默认开启  **依赖**: `nft`、`iptables` 或 `ip6tables`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `table` | string | 否 | — | — | 精确匹配的防火墙表名称。 |
| `chain` | string | 否 | — | — | 精确匹配的链名称。 |
| `backend` | string | 否 | `all` | `all`, `nft`, `iptables`, `ip6tables` | 要读取的防火墙后端。 |
| `limit` | integer | 否 | `200` | 1–1000 | 返回的最大规则数量。 |
| `offset` | integer | 否 | `0` | 0–100000 | 跳过的匹配规则数量。 |

```json
{"name":"firewall_status","arguments":{"backend":"nft","limit":100,"offset":0}}
```
**返回**: `backends`、`chains`（每项包含 `backend`、`family`、`table`、`chain`、`definition`、`policy`）、`rules`（每项包含 `rule`、`packets`、`bytes`、`ruleTruncated`）、`chainTotal`、`ruleTotal`、`nextOffset`、`truncated`。

#### `socket_list`
列出正在监听的 TCP 套接字和已绑定的 UDP 套接字，不包含已建立的连接。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `protocol` | string | 否 | — | `tcp`, `udp` | 按协议过滤（tcp 或 udp，包括 IPv6）。 |
| `port` | integer | 否 | — | 1–65535 | 按端口号过滤。 |
| `limit` | integer | 否 | `200` | 1–500 | 返回的最大套接字数量。 |

```json
{"name":"socket_list","arguments":{"protocol":"tcp","limit":100}}
```
**返回**: `sockets`（每项包含 `protocol`、`address`、`port`、`state`、`processId`、`program`）、`totalCount`、`truncated`。

#### `dns_chain`
从起始服务器开始逐跳跟踪 DNS 解析链。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `name` | string | 是 | — | — | 要跟踪的域名 |
| `server` | string | 否 | `127.0.0.1` | — | 起始 DNS 服务器 IP 地址 |
| `port` | integer | 否 | `53` | 1–65535 | 起始 DNS 服务器端口 |
| `type` | string | 否 | `A` | `A`, `AAAA` | 要查询的 DNS 记录类型 |

```json
{"name":"dns_chain","arguments":{"name":"example.com","server":"127.0.0.1","port":53,"type":"A"}}
```
**返回**: `name`、`type`、`hops`（每项包含 `index`、`address`、`port`、`isLocal`、`program`、`processId`、`reply`、`hasReply`、`responseCode`、`responseName`、`elapsedMs`、`usedTcp`、`answers`（含 `value` 和 `timeToLive`）、`error`、`upstreamSource`、`upstreams`、`kind`、`alreadyVisited`）、`truncated`。

**限制**: 会发送 DNS 查询。

#### `network_probe`
向一台主机发送少量 ping、TCP 连接或 DNS 探测。私有地址默认允许；公网目标必须由用户通过 `probe_target` 允许。这不是端口扫描器。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `target` | string | 是 | — | — | 要探测的目标 IP 地址或域名。 |
| `type` | string | 是 | — | `ping`, `tcp`, `dns` | 探测类型。 |
| `port` | integer | 否 | — | 1–65535 | 目标端口（`tcp` 必填，`dns` 可选且默认为 53，`ping` 不允许）。 |
| `query` | string | 否 | — | — | 要查询的域名（仅 `dns` 必填）。 |
| `count` | integer | 否 | `3` | 1–5 | 探测尝试次数。 |
| `timeoutMs` | integer | 否 | `1000` | 100–5000 | 每次尝试的超时时间（毫秒）。 |

```json
{"name":"network_probe","arguments":{"target":"192.168.1.1","type":"ping","count":3,"timeoutMs":1000}}
```
**返回**: `target`、`address`、`type`、`port`、`attempts`（每项包含 `success`、`elapsedUs`、`error`、`responseCode`、`dnsAnswers`（含 `value` 和 `ttl`））、`successCount`、`minimumUs`、`averageUs`、`maximumUs`。

**限制**: 私有地址始终允许；公网目标需要 `probe_target`。

#### `packet_capture`
使用 `tcpdump` 在一个接口上短时间抓包。返回摘要和设备上 pcap 文件的路径；不返回数据包内容。默认仅保存数据包头部。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: `tcpdump`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `interface` | string | 是 | — | — | 网络接口名称 |
| `protocol` | string | 否 | — | `tcp`, `udp`, `icmp`, `icmp6`, `arp`, `ip`, `ip6` | 协议过滤 |
| `host` | string | 否 | — | — | IPv4 或 IPv6 主机地址过滤 |
| `port` | integer | 否 | — | 1–65535 | TCP 或 UDP 端口过滤 |
| `seconds` | integer | 否 | `10` | 1–40 | 抓包持续时间（秒） |
| `packets` | integer | 否 | `1000` | 1–10000 | 最大抓取数据包数量 |
| `snapBytes` | integer | 否 | `96` | 64–1514 | 快照长度（字节） |
| `includeSsh` | boolean | 否 | `false` | — | 包含当前 SSH 连接流量 |

```json
{"name":"packet_capture","arguments":{"interface":"br-lan","protocol":"tcp","seconds":5,"packets":200}}
```
**返回**: `path`、`sizeBytes`、`interface`、`packets`、`bytes`、`firstTime`、`lastTime`、`protocols`（每项包含 `name`、`packets`、`bytes`）、`conversations`（每项包含 `protocol`、`source`、`sourcePort`、`destination`、`destinationPort`、`packets`、`bytes`）、`hasMoreConversations`、`isIncomplete`、`sshExcluded`、`stoppedBy`。

**限制**: 文件保存在 `/tmp/openwrt-mcp-capture`。使用 `scp -O` 将 pcap 文件复制到电脑并在 Wireshark 中打开。

#### `interface_control`
启用、禁用或重启一个逻辑接口。承载当前连接的接口将被拒绝。首次调用仅返回当前状态和一次性确认码。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `interface` | string | 是 | — | — | 逻辑网络接口名称。 |
| `action` | string | 是 | — | `up`, `down`, `restart` | 对接口执行的操作。 |
| `confirm_code` | string | 否 | — | — | 来自预览响应的一次性确认码。 |

```json
{"name":"interface_control","arguments":{"interface":"wan","action":"restart"}}
```
**返回**: `interface`、`action`、`up`、`device`、`isUp`、`applied`、`wasUp`、`outcome`，预览时还包含 `confirmCode`、`confirmExpiresInSeconds` 和 `nextStep`。

#### `network_config`
修改一个逻辑接口或一个 VLAN 的端口，支持预览、确认码和自动回滚。同时支持 DSA 和 swconfig 设备。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `operation` | string | 是 | — | `interface`, `vlan_ports` | 要执行的操作。 |
| `interface` | string | 否 | — | — | 逻辑接口名称。 |
| `proto` | string | 否 | — | `static`, `dhcp`, `dhcpv6`, `pppoe`, `none` | 接口协议。 |
| `ipaddr` | string | 否 | — | — | IPv4 地址或 CIDR 前缀。 |
| `netmask` | string | 否 | — | — | IPv4 子网掩码。 |
| `gateway` | string | 否 | — | — | IPv4 网关。 |
| `dns` | array | 否 | — | 0–4 项 | DNS 服务器地址。 |
| `mtu` | integer | 否 | — | 576–9200 | 接口 MTU。 |
| `username` | string | 否 | — | — | PPPoE 用户名。 |
| `password` | string | 否 | — | — | PPPoE 密码。 |
| `disabled` | boolean | 否 | — | — | 禁用接口。 |
| `vlan` | integer | 否 | — | 1–4094 | VLAN ID。 |
| `ports` | array | 否 | — | 1–16 项 | VLAN 端口。 |
| `rollback_seconds` | integer | 否 | `60` | 30–600 | 自动回滚前的等待秒数。 |
| `confirm_code` | string | 否 | — | — | 来自预览的确认码。 |

```json
{"name":"network_config","arguments":{"operation":"interface","interface":"lan","proto":"static","ipaddr":"192.168.1.1","netmask":"255.255.255.0","rollback_seconds":60}}
```
**返回**: 预览时：`changes`（`config`、`section`、`option`、`old`、`new`）、`changeCount`、`warnings`、`rollbackSeconds`、`confirmCode`、`confirmExpiresInSeconds`、`nextStep`。应用时：`applied`、`handle`、`confirmWithinSeconds`、`snapshot`、`nextStep`。

**限制**: 预览 → 确认码 → 应用 → 在 `rollback_seconds`（默认 60 秒）内使用返回的 `handle` 调用 `uci_confirm`，否则自动回滚。

#### `wireless_config`
修改现有的无线射频（radio）或无线网络的设置，支持预览、确认码和自动回滚。密码可以设置但绝不会返回。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: `/etc/config/wireless`

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `section` | string | 是 | — | — | 现有的 `wifi-device` 或 `wifi-iface` 配置节名称 |
| `rollback_seconds` | integer | 否 | `60` | 30–600 | 未确认时自动回滚前的等待秒数 |
| `confirm_code` | string | 否 | — | — | 来自预览的确认码 |
| `channel` | string | 否 | — | — | 无线信道：`auto` 或 1 到 233 |
| `htmode` | string | 否 | — | `HT20`, `HT40`, `HT40+`, `HT40-`, `VHT20`, `VHT40`, `VHT80`, `VHT160`, `HE20`, `HE40`, `HE80`, `HE160`, `EHT20`, `EHT40`, `EHT80`, `EHT160`, `EHT320` | 信道带宽模式 |
| `country` | string | 否 | — | — | 两位大写国家代码 |
| `txpower` | integer | 否 | — | 0–30 | 发射功率（dBm） |
| `disabled` | boolean | 否 | — | — | 禁用射频或无线网络 |
| `ssid` | string | 否 | — | — | 无线网络 SSID |
| `encryption` | string | 否 | — | `none`, `owe`, `psk2`, `psk2+ccmp`, `psk-mixed`, `sae`, `sae-mixed` | 无线加密模式 |
| `password` | string | 否 | — | — | 无线密码或 64 个十六进制字符的密钥 |
| `hidden` | boolean | 否 | — | — | 隐藏无线网络 SSID |
| `isolate` | boolean | 否 | — | — | 隔离无线客户端之间的通信 |

```json
{"name":"wireless_config","arguments":{"section":"default_radio0","ssid":"OpenWrt","encryption":"psk2","password":"<new-password>","rollback_seconds":60}}
```
**返回**: 预览时：`changes`（`config`、`section`、`option`、`old`、`new`）、`changeCount`、`warnings`、`rollbackSeconds`、`confirmCode`、`confirmExpiresInSeconds`、`nextStep`。应用时：`applied`、`handle`、`confirmWithinSeconds`、`snapshot`、`nextStep`。

**限制**: 预览 → 确认码 → 应用 → 在 `rollback_seconds`（默认 60 秒）内使用返回的 `handle` 调用 `uci_confirm`，否则自动回滚。

#### `dhcp_config`
修改接口的 DHCP 地址池，或添加、修改、删除静态租约，支持预览、确认码和自动回滚。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `operation` | string | 是 | — | `pool`, `lease_set`, `lease_remove` | 要执行的操作。 |
| `interface` | string | 否 | — | — | `pool` 操作对应的接口名称。 |
| `start` | integer | 否 | — | 1–65534 | DHCP 地址池的起始 IP 偏移量。 |
| `limit` | integer | 否 | — | 1–65534 | 分配地址的最大数量。 |
| `leasetime` | string | 否 | — | — | 租约时长，例如 `12h`、`30m`、`7d` 或 `infinite`。 |
| `ignore` | boolean | 否 | — | — | 在此接口上禁用 DHCP 服务器。 |
| `name` | string | 否 | — | — | 静态租约的主机名。 |
| `mac` | string | 否 | — | — | 单播 MAC 地址（`aa:bb:cc:dd:ee:ff`）。 |
| `ip` | string | 否 | — | — | 静态租约的 IPv4 地址。 |
| `rollback_seconds` | integer | 否 | `60` | 30–600 | 自动回滚前的等待秒数。 |
| `confirm_code` | string | 否 | — | — | 来自预览的确认码。 |

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60}}
```
**返回**: 预览时：`changes`（`config`、`section`、`option`、`old`、`new`）、`changeCount`、`warnings`、`rollbackSeconds`、`confirmCode`、`confirmExpiresInSeconds`、`nextStep`。应用时：`applied`、`handle`、`confirmWithinSeconds`、`snapshot`、`nextStep`。

**限制**: 预览 → 确认码 → 应用 → 在 `rollback_seconds`（默认 60 秒）内使用返回的 `handle` 调用 `uci_confirm`，否则自动回滚。

#### `firewall_config`
添加、修改或删除一条防火墙规则或端口转发，支持预览、确认码和自动回滚。向互联网开放端口会单独给出警告。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `operation` | string | 是 | — | `rule_add`, `redirect_add`, `enable`, `disable`, `remove` | 要执行的操作。 |
| `name` | string | 否 | — | — | 规则或端口转发名称。 |
| `src` | string | 否 | — | — | 源区域名称或 `*`。 |
| `dest` | string | 否 | — | — | 目标区域名称或 `*`。 |
| `proto` | string | 否 | — | `tcp`, `udp`, `tcpudp`, `icmp`, `all` | 协议。 |
| `src_ip` | string | 否 | — | — | 源 IP 地址或前缀。 |
| `dest_ip` | string | 否 | — | — | 目标 IP 地址或前缀。 |
| `dest_port` | string | 否 | — | — | 目标端口或范围。 |
| `src_dport` | string | 否 | — | — | 端口转发的外部端口或范围。 |
| `target` | string | 否 | — | `ACCEPT`, `REJECT`, `DROP` | 规则动作。 |
| `family` | string | 否 | — | `ipv4`, `ipv6` | 地址族。 |
| `section` | string | 否 | — | — | 现有规则或转发配置节名称。 |
| `rollback_seconds` | integer | 否 | `60` | 30–600 | 自动回滚前的等待秒数。 |
| `confirm_code` | string | 否 | — | — | 来自预览的确认码。 |

```json
{"name":"firewall_config","arguments":{"operation":"rule_add","name":"allow-lan-http-out","src":"lan","dest":"wan","proto":"tcp","dest_port":"80","target":"ACCEPT","rollback_seconds":60}}
```
**返回**: 预览时：`changes`（`config`、`section`、`option`、`old`、`new`）、`changeCount`、`warnings`、`rollbackSeconds`、`confirmCode`、`confirmExpiresInSeconds`、`nextStep`。应用时：`applied`、`handle`、`confirmWithinSeconds`、`snapshot`、`nextStep`。

**限制**: 预览 → 确认码 → 应用 → 在 `rollback_seconds`（默认 60 秒）内使用返回的 `handle` 调用 `uci_confirm`，否则自动回滚。

### 6.8 插件与代理

#### `plugin_list`
列出已安装的插件及其用途、版本、服务、运行状态和开机自启状态。没有内置描述的服务仅在请求时列出。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `category` | string | 否 | — | `proxy`, `dns`, `adblock`, `qos`, `monitor`, `multiwan`, `vpn`, `tunnel`, `ddns`, `container`, `download`, `share` | 按插件分类过滤 |
| `running` | boolean | 否 | — | — | 按运行状态过滤 |
| `includeUnknown` | boolean | 否 | — | — | 包含没有内置描述的 init.d 服务 |

```json
{"name":"plugin_list","arguments":{"category":"dns","running":true}}
```
**返回**: `total`、`plugins`（每项包含 `id`、`title`、`category`、`described`、`verified`、`package`、`version`、`services`、`configs`、`runState`、`enabled`）、`truncated`。

#### `plugin_inspect`
显示一个插件的服务、进程、内存、监听端口、配置名称和最近日志行。节点、订阅、密码和密钥绝不会返回。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `id` | string | 是 | — | — | 插件 ID 或服务名称 |
| `logLines` | integer | 否 | `30` | 0–200 | 返回的最大日志行数 |

```json
{"name":"plugin_inspect","arguments":{"id":"dnsmasq","logLines":30}}
```
**返回**: `id`、`title`、`category`、`described`、`verified`、`package`、`version`、`services`、`configs`、`runState`、`enabled`、`processes`（包含 `pid`、`name`、`residentBytes`、`cpuTicks`、`threads`）、`residentBytesTotal`、`ports`（包含 `protocol`、`address`、`port`、`purpose`）、`defaultPorts`、`configurations`、`logSources`、`log`、`hiddenLogLines`。

#### `plugin_conflict_check`
检查被多个程序使用的端口、多个 DNS 重定向，以及同时运行的多个代理、广告过滤或流量整形插件。该检查可能会遗漏部分冲突。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"plugin_conflict_check","arguments":{}}
```
**返回**: `checked`、`ports`、`firewall`、`trafficControl`、`installedPluginCount`、`runningPlugins`、`total`、`findings`（每项包含 `type`、`severity`、`message`、`port`、`protocol`、`processes`、`plugins`、`targetPorts`、`rules`、`backend`、`table`、`chain`、`rule`、`device`、`qdisc`）、`truncated`、`limitations`。

#### `proxy_status`
显示哪些代理插件已安装、已开启开关并正在运行，以及它们的模式和核心程序。节点、订阅和服务器地址绝不会返回。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"proxy_status","arguments":{}}
```
**返回**: `plugins`（每项包含 `id`、`title`、`switchedOn`、`mode`、`runState`、`enabledAtBoot`、`canEnable`、`processes`（含 `processId` 和 `name`）、`runningCount`、`notes`）。

#### `proxy_control`
切换到某一个代理插件，或关闭所有代理插件。其他代理插件会先被停止。如果目标插件未能启动，将恢复之前的状态。首次调用仅返回预览和一次性确认码。

**默认**: 默认关闭，需要 `allow_tool` 和一次性确认码  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `target` | string | 是 | — | `passwall`, `passwall2`, `openclash`, `ssr-plus`, `off` | 要启用的代理插件 ID，或 `off` 表示全部禁用 |
| `confirm_code` | string | 否 | — | — | 来自预览响应的一次性确认码 |

```json
{"name":"proxy_control","arguments":{"target":"off"}}
```
**返回**: 预览时：`target`、`toStop`、`toStart`、`before`、`confirmCode`、`confirmExpiresInSeconds`、`nextStep`。切换后：`changed`、`outcome`、`reason`、`target`、`before`、`after`、`snapshotId`。

**说明**: 备份配置、停止旧插件和启动新插件，必须在调用开始后的 40 秒内完成。较慢的路由器可能超时；这时工具会尝试恢复原来的插件，并把 `outcome` 报告为 `restored`，无法确认已恢复时报告 `unknown`。

### 6.9 流量与远程访问

#### `traffic_stats`
读取 `nlbwmon` 记录的当前统计周期内按客户端或按协议统计的流量：下载和上传字节数、数据包数和连接数，按总流量从大到小排序。

**默认**: 只读，默认开启  **依赖**: `nlbw`（软件包 `nlbwmon`，服务正在运行）

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `groupBy` | string | 否 | `ip` | `ip`, `mac`, `protocol` | 流量的分组方式。 |
| `limit` | integer | 否 | `50` | 1–200 | 返回的最大行数。 |

```json
{"name":"traffic_stats","arguments":{"groupBy":"ip","limit":50}}
```
**返回**: `groupBy`、`periodStart`、`rows`（每项包含 `ip`、`mac`、`port`、`connections`、`downloadBytes`、`downloadPackets`、`uploadBytes`、`uploadPackets`）、`totalRows`、`truncated`。

**限制**: 当 `nlbwmon` 服务未运行时会报错失败。

#### `qos_status`
读取活动的 `tc` 队列规则及其计数器，以及 QoS 软件包（`sqm`、`qos`、`qosify`、`nft-qos`、`eqos`）的设置：各自是否启用以及每个接口或客户端的速率限制。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"qos_status","arguments":{}}
```
**返回**: `tcAvailable`、`qdiscSource`、`qdiscs`（每项包含 `root`、`sentBytes`、`sentPackets`、`drops`、`overlimits`、`requeues`、`bandwidthBytesPerSecond`）、`totalQdiscs`、`truncated`。

#### `multiwan_status`
读取 `mwan3` 多 WAN 状态：每个接口的状态和在线时间、被跟踪目标的延迟和丢包率，以及各策略以及每个接口在其中的占比。

**默认**: 只读，默认开启  **依赖**: `mwan3`（及其正在运行的 ubus 对象）

无参数。

```json
{"name":"multiwan_status","arguments":{}}
```
**返回**: `interfaces`（每项包含其状态、在线时间和 `trackTargets`）、`totalInterfaces`、`policiesAvailable`、`policies`（每项包含 `name`、`family` 和 `members`（含 `interface` 和 `percent`））、`totalPolicies`、`truncated`。

**限制**: 当 `mwan3` 未运行时会报错失败。

#### `tunnel_status`
读取 WireGuard、ZeroTier、IPsec、OpenVPN 和 frp 隧道的状态。密钥、令牌和密码绝不会返回。缺少对应程序的隧道类型会以 `installed` 为 `false` 报告。

**默认**: 只读，默认开启  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `type` | string | 否 | — | `wireguard`, `zerotier`, `ipsec`, `openvpn`, `frp` | 仅报告此隧道类型；省略时报告所有类型。 |

```json
{"name":"tunnel_status","arguments":{"type":"wireguard"}}
```
**返回**: `wireguard`、`zerotier`、`ipsec`、`openvpn`、`frp`（包含 `processCount`、`serviceEnabled`、`serviceRunning`、`client`、`serverStatus`）。

#### `port_exposure`
根据监听套接字和防火墙规则推断哪些监听端口和端口转发可能从互联网可达。这是从设备内部进行的推断，而非从外部进行的测试；`unknown` 不代表安全。

**默认**: 只读，默认开启  **依赖**: 无

无参数。

```json
{"name":"port_exposure","arguments":{}}
```
**返回**: `entries`（每项包含 `kind`、`port`、`portEnd`、`protocol`、`address`、`exposure`、`reason`、`name`）、`totalCount`、`truncated`、`listenersRead`、`firewallConfigRead`、`firewallRulesRead`、`limitation`。无法判定的 `exposure` 会报告为 `unknown`。

#### `ddns_status`
读取已配置的动态 DNS 服务及其域名、注册的 IP 地址以及距离上次成功更新的时间。账号名、密码和更新 URL 绝不会返回。

**默认**: 只读，默认开启  **依赖**: `/etc/config/ddns`

无参数。

```json
{"name":"ddns_status","arguments":{}}
```
**返回**: `configReadable`、`services`（每项包含 `name`、`enabled`、`registeredIp`、`secondsSinceUpdate`、`hasErrorOutput`）、`totalCount`、`truncated`。

#### `wake_on_lan`
在本地接口上发送 Wake-on-LAN 魔术包。它仅报告数据包已发送，不代表目标计算机已唤醒。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: 无

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `mac` | string | 否 | — | — | 目标单播 MAC 地址 |
| `host` | string | 否 | — | — | 在 UCI、`/etc/ethers` 或 DHCP 租约中查找的目标主机名 |
| `interface` | string | 否 | `br-lan` | — | 本地广播网络接口名称 |

```json
{"name":"wake_on_lan","arguments":{"mac":"aa:bb:cc:dd:ee:ff","interface":"br-lan"}}
```
**返回**: `mac`、`interface`、`packetsSent`、`message`。

### 6.10 容器与存储

#### `container_list`
列出 Docker 和 LXC 容器及其基本运行时元数据。

**默认**: 只读，默认开启  **依赖**: Docker 套接字或 LXC（`/usr/bin/lxc-start`）

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `includeStopped` | boolean | 否 | `true` | — | 包含已停止的容器 |
| `limit` | integer | 否 | `100` | 1–200 | 返回的最大容器数量 |

```json
{"name":"container_list","arguments":{"includeStopped":true,"limit":100}}
```
**返回**: `containers`（每项包含 `runtime`、`id`、`name`、`image`、`state`、`status`、`createdAt`、`ports`）、`totalCount`、`truncated`、`unavailable`（包含 `source`、`message`）。

#### `container_logs`
读取 Docker 容器最近的标准输出和标准错误日志。

**默认**: 只读，默认开启  **依赖**: Docker

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `container` | string | 是 | — | — | 容器名称或 ID |
| `lines` | integer | 否 | `100` | 1–500 | 要读取的尾部日志行数 |

```json
{"name":"container_logs","arguments":{"container":"app","lines":100}}
```
**返回**: `container`、`text`、`truncated`。

#### `container_control`
启动、停止或重启现有的 Docker 容器。无法创建、删除或进入容器。

**默认**: 默认关闭，需要 `allow_tool`  **依赖**: Docker

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `container` | string | 是 | — | — | 容器名称或 ID 前缀（ID 前缀至少 12 个字符）。 |
| `action` | string | 是 | — | `start`, `stop`, `restart` | 对容器执行的操作。 |

```json
{"name":"container_control","arguments":{"container":"app","action":"restart"}}
```
**返回**: `container`、`id`、`action`、`changed`、`stateBefore`、`stateAfter`、`outcome`。

#### `disk_health`
读取磁盘及其 SMART 健康摘要（需要 `smartctl`；不会唤醒休眠中的磁盘）、软件 RAID 阵列和已挂载的文件系统空间。

**默认**: 只读，默认开启  **依赖**: 仅 SMART 数据需要 `smartctl`（可选）

| 参数 | 类型 | 必填 | 默认值 | 允许的值 | 说明 |
|---|---|---|---|---|---|
| `device` | string | 否 | — | — | `/sys/block` 下的块设备名称，例如 `sda`。省略则读取所有磁盘。 |

```json
{"name":"disk_health","arguments":{"device":"sda"}}
```
**返回**: `smartAvailable`、`disks`（包含 `sizeBytes`、`removable`、`smart`、`state`、`health`）、`totalDisks`、`arrays`（包含 `members`、`failedMembers`、`spareMembers`、`sizeKiB`、`raidDevices`、`workingDevices`、`degraded`、`skipped`）、`totalArrays`、`mounts`（包含 `totalBytes`、`availableBytes`）、`totalMounts`、`truncated`。

<a id="zh-examples"></a>

## 7. 使用场景示例

### 7.1 排查网络不通的原因

1. 检查接口状态、地址、路由、DNS 服务器和错误计数；查找状态为 down 的接口、缺失的默认路由或缺失的 DNS 服务器：

```json
{"name":"network_status","arguments":{}}
```

2. 检查最近的系统日志和内核日志，查找链路、DHCP 或 PPPoE 错误：

```json
{"name":"log_read","arguments":{"source":"system","lines":100}}
```

3. 检查活动的防火墙链和规则，排查拦截或意外丢包：

```json
{"name":"firewall_status","arguments":{"limit":100}}
```

4. 从设备出发逐跳追踪 DNS 解析，查找没有响应的节点：

```json
{"name":"dns_chain","arguments":{"name":"example.com","type":"A"}}
```

5. 如果 `allow_tool` 中允许了 `network_probe`（且 `probe_target` 中允许了公网目标），可通过 ping 或 TCP 连接测试连通性，观察数据包在何处中断：

```json
{"name":"network_probe","arguments":{"target":"192.168.1.1","type":"ping","count":3}}
```

### 7.2 部署、运行并远程调试自己编译的程序

1. 准备设备目录和权限，提交配置并重新连接：

```sh
mkdir -p /opt/dev
uci add_list openwrt-mcp.main.allow_tool='program_deploy'
uci add_list openwrt-mcp.main.allow_tool='program_run'
uci add_list openwrt-mcp.main.allow_tool='debug_server_start'
uci add_list openwrt-mcp.main.allow_tool='debug_server_stop'
uci add_list openwrt-mcp.main.write_path='/opt/dev'
uci add_list openwrt-mcp.main.run_path='/opt/dev'
uci commit openwrt-mcp
```

2. 将电脑上的二进制文件复制到 `/tmp/` 并获取其 SHA-256：

```sh
scp -O myapp root@192.168.1.1:/tmp/myapp
ssh root@192.168.1.1 sha256sum /tmp/myapp
```

3. 在设备上检查已编译的 ELF 二进制文件，验证架构和所需的共享库：

```json
{"name":"elf_inspect","arguments":{"path":"/tmp/myapp"}}
```

4. 使用 `program_deploy` 将二进制文件部署到 `/opt/dev/myapp`：

```json
{"name":"program_deploy","arguments":{"stagedPath":"/tmp/myapp","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","targetPath":"/opt/dev/myapp"}}
```

5. 从 `/opt/dev/myapp` 运行程序：

```json
{"name":"program_run","arguments":{"program":"/opt/dev/myapp","arguments":["--version"],"timeoutSeconds":10}}
```

6. 在 `127.0.0.1` 上为该程序启动 `gdbserver`（需要设备上已安装 `gdbserver`）：

```json
{"name":"debug_server_start","arguments":{"program":"/opt/dev/myapp","port":2345,"lifetimeSeconds":600}}
```

7. 通过 SSH 转发端口 `2345`：

```sh
ssh -L 2345:127.0.0.1:2345 root@192.168.1.1
```

然后使用 `gdb` 连接：

```text
file ./myapp
target remote 127.0.0.1:2345
```

8. 调试完成后，停止调试会话：

```json
{"name":"debug_server_stop","arguments":{"sessionId":"0123456789abcdef"}}
```

### 7.3 使用预览、确认码与 uci_confirm 安全修改配置

1. 读取当前的 UCI 配置：

```json
{"name":"uci_get","arguments":{"config":"dhcp"}}
```

2. 不带 `confirm_code` 调用 `dhcp_config`（或 `uci_apply`、`network_config`、`wireless_config`、`firewall_config`），以预览变更并获取一次性 `confirmCode`：

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60}}
```

3. 使用完全相同的参数加上 `confirm_code` 再次调用同一工具以应用变更：

```json
{"name":"dhcp_config","arguments":{"operation":"lease_set","name":"printer","mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.1.50","rollback_seconds":60,"confirm_code":"<confirmCode>"}}
```

4. 确认设备仍可访问后，在 `rollback_seconds` 到期前使用返回的 `handle` 确认变更（需要在 `allow_tool` 中允许 `uci_confirm`）：

```json
{"name":"uci_confirm","arguments":{"handle":"<handle>","action":"confirm"}}
```

### 7.4 查找插件冲突

1. 列出已安装的插件及其运行状态：

```json
{"name":"plugin_list","arguments":{}}
```

2. 检查端口冲突、多重 DNS 重定向，以及同时运行的多个代理、广告过滤或流量整形插件：

```json
{"name":"plugin_conflict_check","arguments":{}}
```

3. 检查特定插件的进程、监听端口、配置名称和最近日志：

```json
{"name":"plugin_inspect","arguments":{"id":"dnsmasq","logLines":30}}
```

<a id="zh-build"></a>

## 8. 从源码构建

### 8.1 容器构建

在不向仓库写入文件的情况下，基于 Ubuntu 24.04 构建 `openwrt-mcp-build` 镜像：

```sh
docker build -t openwrt-mcp-build - <<'EOF'
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    ca-certificates \
    pkg-config \
    clang \
    clang-tidy \
    libclang-rt-18-dev \
    libjson-c-dev \
    binutils \
    qemu-user-static \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /source
EOF
```

在容器内运行主机端构建与测试：

```sh
docker run --rm -v "$PWD":/source:ro -v "$HOME/openwrt-mcp-build":/build -e OPENWRT_MCP_BUILD_ROOT=/build openwrt-mcp-build bash Scripts/BuildHost.sh Debug
```

`BuildHost.sh` 支持 `Debug`（启用 ASan 和 UBSan）或 `Release`，以及 `--fuzz`（仅限 `Debug`）或 `--build-only`。它会从 GitHub 下载固定提交版本的 `libubox`、`ubus` 和 `uci`，构建项目并运行 `ctest` 与规则检查器。

### 8.2 原生 Linux 构建

在安装了相同软件包的 Ubuntu 24.04 主机上直接运行 `Scripts/BuildHost.sh`。不使用 Docker 时，构建根目录默认为 `$OPENWRT_MCP_BUILD_ROOT` 或 `~/.cache/openwrt-mcp`：

```sh
bash Scripts/BuildHost.sh Release
```

### 8.3 IDE 目标（Windows / macOS）

在 Windows 或 macOS 的 IDE 中，可使用 CMake 目标 `OpenWrtMcpRemoteBuild`（必须显式选择）和 `OpenWrtMcpRemoteTest`。它们通过 SSH（需要密钥登录）将源码复制到 Linux 主机并在 Docker 中执行构建。

请将以下 CMake 缓存变量设置为你自己的 Linux 主机。只有在设置了 `REMOTE_BUILD_HOST` 后才会创建这些目标：

- `REMOTE_BUILD_HOST`：`user@host`
- `REMOTE_BUILD_DIRECTORY`：远程主机上的绝对路径（默认 `/var/tmp/openwrt-mcp-build`）
- `REMOTE_BUILD_IMAGE`：Docker 镜像名称（默认 `openwrt-mcp-build`）

### 8.4 电脑端程序（Windows 和 Linux）

在 Windows 上使用 Visual Studio 2022（C++ 工作负载）和 CMake 3.20 或更高版本构建，无需 Linux 主机、无需 Docker、无需额外库。该程序不需要安装 Visual C++ 运行库。

```powershell
cmake -S Desktop -B cmake-build-desktop -G "Visual Studio 17 2022" -A x64
cmake --build cmake-build-desktop --config Release
ctest --test-dir cmake-build-desktop -C Release --output-on-failure
```

构建结果为 `cmake-build-desktop/Release/openwrt-mcp.exe`。在带有 Visual Studio 工具链的 IDE 中，打开根目录 `CMakeLists.txt` 会提供 `OpenWrtMcpDesktop` 目标。在 Windows 的 IDE 里构建全部目标时，只会编译电脑端程序和它的测试，不会启动远程编译。

在 Linux（x86_64，使用 GCC 或 Clang、CMake 3.20 或更高版本以及静态 C 库）上：

```sh
cmake -S Desktop -B build-desktop -DCMAKE_BUILD_TYPE=Release
cmake --build build-desktop
ctest --test-dir build-desktop --output-on-failure
```

构建结果为单个静态文件 `build-desktop/openwrt-mcp`。运行时只需系统中的 `ssh` 程序；当使用主机名而非 IP 地址时还需要 `getent`。暂不支持 macOS。

### 8.5 单元测试

`BuildHost.sh` 会通过 `ctest` 运行全部单元测试。如需运行单组单元测试，可使用名称子串调用 `OpenWrtMcpTests`：

```sh
docker run --rm -v "$HOME/openwrt-mcp-build":/build openwrt-mcp-build /build/Debug/Tests/OpenWrtMcpTests Json
```

不使用 Docker 时：

```sh
<build root>/Debug/Tests/OpenWrtMcpTests Json
```

### 8.6 为所有架构构建软件包

构建软件包需要 Docker 和 `git`，且每个架构会拉取一个 OpenWrt 25.12.7 SDK 镜像。`--output` 路径必须是绝对路径且位于仓库外部：

```sh
bash Scripts/BuildSdk.sh --arch x86_64 --output /absolute/output
```

省略 `--arch` 将构建全部 35 个架构。可用选项：

- `--arch <arch>`（可重复指定）
- `--format apk|ipk`（`--format ipk` 仅支持与 `--arch x86_64` 搭配使用；其他架构需要手动使用 SDK 构建）
- `--jobs 1-4`（默认 `2`）
- `--keep-images`
- `--tests`（同时构建用于 QEMU 的单元测试二进制文件）

`BuildSdk.sh` 会将软件包输出到 `<output>/<arch>-apk/openwrt-mcp-0.1.0-r1.apk`。

### 8.7 QEMU 测试

使用 `--tests` 运行 `BuildSdk.sh` 后，在 `openwrt-mcp-build` 容器内运行交叉编译的单元测试：

```sh
bash Scripts/RunQemu.sh --input /absolute/output --arch x86_64 --jobs 4
```

省略 `--arch` 将测试所有已构建的架构（`--jobs` 支持 `1-8`）。

### 8.8 容器测试

针对 `x86_64` 的 `.apk` 软件包运行 OpenWrt 容器集成测试：

```sh
bash Scripts/RunIntegration.sh --package /absolute/output/x86_64-apk/openwrt-mcp-0.1.0-r1.apk
```

如需运行单组测试，请传入 `--only <group>`（可选：`InstallCases`、`HttpCases`、`StdioCases`、`ToolCases`、`PolicyCases`、`RollbackCases`、`RouterCases`、`ActionCases`、`ExtraCases`）。

<a id="zh-structure"></a>

## 9. 项目结构与插件描述文件

### 9.1 目录树

```text
Source/Application/   应用入口、CLI 分发与服务端生命周期
Source/Base/          不使用 STL 或 std:: 的核心工具
Source/Json/          JSON 解析器与生成器
Source/Platform/      ubus、UCI、防火墙、软件包、进程、插件及其他 OpenWrt 数据
Source/Policy/        配置、授权列表、确认码、脱敏与审计日志
Source/Protocol/      MCP JSON-RPC 协议处理
Source/System/        文件、时钟、进程启动及其他 Linux 系统调用
Source/Tools/         按类别分组的工具实现
Source/Transport/     SSH stdio 与 HTTP 传输方式
Source/Main.cpp       程序入口点
Tests/Unit/           单元测试套件
Tests/Fuzz/           JSON、HTTP、DNS、ELF 与 pcap 解析的模糊测试目标
Tests/Integration/    OpenWrt 容器集成测试
Tests/Support/        测试辅助代码与夹具
Desktop/Source/       Windows 和 Linux 电脑端程序
Desktop/Tests/        电脑端程序的单元测试与模拟 ssh
Desktop/Catalog/      编入电脑端程序的工具列表（自动生成）
Plugins/              编译进程序的插件描述 JSON 文件
Package/OpenWrtMcp/   OpenWrt 软件包 Makefile、UCI 配置与 init 脚本
Scripts/              主机、SDK、QEMU 与集成构建/测试脚本
Cmake/                CMake 模块及工具链/远程构建目标
ThirdParty/           第三方代码许可证与发布说明
```

### 9.2 如何添加工具

1. 在 `Source/Tools/<folder>/` 下创建一个 `.cpp` 文件。文件名决定 snake_case 风格的 MCP 工具名（例如 `SystemInfo.cpp` 对应 `system_info`）。
2. 遵循项目代码规范：源文件、目录、类型与函数使用 PascalCase；变量使用 `camelCase`；常量使用 `UPPER_CASE`；使用 C++17，不使用 STL、不使用 `std::`、不使用异常、不使用 RTTI。
3. 重新构建并运行 `BuildHost.sh`，以验证编译、单元测试和规则检查器。
4. 在 Linux 上更新编入电脑端程序的工具列表：`bash Scripts/UpdateDeviceTools.sh <build root>/Release`，然后提交 `Desktop/Catalog/DeviceTools.json`。如果该列表未及时更新，测试会失败。

### 9.3 如何添加插件描述

插件描述位于 `Plugins/*.json` 中，并会编译进二进制文件。每个文件顶层为 `{"plugins":[...]}` 对象（最多 15000 个字符）。向 `Plugins/` 中的现有文件追加一个新对象并重新构建即可。

示例：

```json
{
  "plugins": [
    {
      "id": "example-dns",
      "title": "Example DNS",
      "category": "dns",
      "verified": true,
      "services": ["example-dns"],
      "configs": ["example-dns"],
      "packages": ["example-dns"],
      "processes": ["example-dns"],
      "commandMarkers": ["--config"],
      "logFiles": ["/var/log/example-dns.log"],
      "ports": [
        {
          "port": 5353,
          "protocol": "both",
          "purpose": "DNS listener"
        }
      ]
    }
  ]
}
```

| 字段 | 必填 | 类型 | 说明 |
|---|---|---|---|
| `id` | 是 | string | 唯一插件标识符 |
| `title` | 是 | string | 人类可读的插件名称 |
| `category` | 是 | string | 可选值：`proxy`、`dns`、`adblock`、`qos`、`monitor`、`multiwan`、`vpn`、`tunnel`、`ddns`、`container`、`download`、`share` |
| `verified` | 是 | boolean | 该描述是否已验证 |
| `services` | 否 | array of strings | init 脚本 / 服务名称 |
| `configs` | 否 | array of strings | UCI 配置名称 |
| `packages` | 否 | array of strings | 软件包名称 |
| `processes` | 否 | array of strings | 进程名称 |
| `commandMarkers` | 否 | array of strings | 用于匹配的命令行子串 |
| `logFiles` | 否 | array of strings | 日志文件路径 |
| `ports` | 否 | array of objects | 包含 `port`（`1-65535`）、`protocol`（`tcp`、`udp` 或 `both`）和 `purpose` 的对象 |

<a id="zh-faq"></a>

## 10. 常见问题 Q&A

#### Q1. 无法通过 SSH 连接

1. 手动运行 `ssh -T root@192.168.1.1 openwrt-mcp version`；它必须在不提示输入密码或确认主机密钥的情况下输出 `0.1.0`（MCP 客户端无法回答交互式提示）。
2. SSH 用户必须为 `root`。
3. 如果密钥登录失败，运行 `ssh -v root@192.168.1.1 openwrt-mcp version` 查看密钥被拒绝的原因，并检查公钥是否已写入 `/etc/dropbear/authorized_keys`（权限 `600`）。
4. 查看 `openwrt-mcp stdio` 输出的错误信息。确认 `/etc/config/openwrt-mcp` 是属于 `root` 的常规文件，且同组用户和其他用户不可写；否则服务端会拒绝启动。
5. 如果使用了带 `no-port-forwarding` 的受限密钥，`debug_server_start` 的端口转发将被阻止——请为调试使用单独的密钥。

#### Q2. HTTP 无法启动

检查 `logread | grep openwrt-mcp`。未配置令牌时，服务端会拒绝启动（日志中显示 `no access token is configured`）。请在交互式终端中运行 `openwrt-mcp token`（`ssh -t root@192.168.1.1 openwrt-mcp token`），设置 `openwrt-mcp.main.enabled=1`，执行 `uci commit openwrt-mcp` 提交，然后运行 `/etc/init.d/openwrt-mcp restart`。同时确认 `/etc/config/openwrt-mcp` 是属于 `root` 的常规文件，且同组用户和其他用户不可写。

#### Q3. HTTP 返回 401

缺少 `Authorization: Bearer <token>` 请求头，或其值与 `/etc/config/openwrt-mcp` 中保存的 `token_sha256` 不匹配。

#### Q4. HTTP 返回 403

`Host` 请求头必须匹配监听地址或 `allowed_host` 条目，且浏览器的 `Origin` 请求头必须与 `allowed_origin` 中的条目精确匹配。请将预期的 host 或 origin 添加到 `/etc/config/openwrt-mcp`，提交配置并重启 HTTP 服务。

#### Q5. HTTP 返回 429

同一地址在 60 秒内认证失败 10 次后，会被封锁 60 秒并返回 HTTP `429`。失败在连接关闭后才计入，所以封禁可能稍晚一点生效。请等待 60 秒后使用有效令牌重试。

#### Q6. 工具不在列表中

首先，25 个会修改设备或主动探测的工具只有在添加到 `allow_tool`、提交配置（`uci commit openwrt-mcp`）且客户端重新连接（或 HTTP 服务重启）后才会出现在列表中。其次，如果设备上缺少某个工具依赖的程序或服务，该工具会从 `tools/list` 中隐藏。例如，`wireless_status` 依赖 `rpcd-mod-iwinfo`（`iwinfo` ubus 对象），`debug_server_start` 依赖 `gdbserver`，`process_trace` 依赖 `strace`，`packet_capture` 依赖 `tcpdump`，`container_list` 依赖 Docker 或 LXC。

#### Q7. 调用工具返回 "Unknown tool"

未在 `allow_tool` 中允许或在设备上不可用的工具会返回 JSON-RPC 错误 `Unknown tool`。请将工具名添加到 `/etc/config/openwrt-mcp` 的 `allow_tool` 中，运行 `uci commit openwrt-mcp`，并重新连接 SSH 或重启 HTTP 服务。通过电脑端程序调用时，返回信息会改为 `this router does not offer ...`。

#### Q8. 工具已授权但调用被拒绝

请检查 `/etc/config/openwrt-mcp` 中的附加策略列表和路径规则：
- `file_write` 和 `program_deploy` 要求目标目录位于 `write_path` 中（`/` 会被忽略）。
- `program_run` 和 `debug_server_start`（指定 `program` 时）要求可执行文件位于 `run_path` 中。
- `service_control` 要求连接关键型服务（`network`、`firewall`、`dropbear`、`sshd`、`uhttpd`、`nginx`、`wpad`、`netifd`）在 `allow_service` 中列出。
- `ubus_call` 要求非只读方法以 `'object method'` 形式在 `allow_ubus` 中列出。
- `network_probe` 要求公网目标在 `probe_target` 中列出（或使用 `'*'`）。
- 任何工具都不能修改 `openwrt-mcp` 自身、`/etc/passwd`、`/etc/shadow`、`/etc/group`、dropbear/SSH 密钥或 `rpcd` 配置。

#### Q9. 配置自动恢复原状

`uci_apply`、`network_config`、`wireless_config`、`dhcp_config` 和 `firewall_config` 会在 `rollback_seconds`（默认 `60`，范围 `30-600`）到期后自动回滚，除非在此之前使用返回的 `handle` 调用 `uci_confirm`。请确保 `uci_confirm` 也已添加到 `allow_tool`。

#### Q10. 确认码被拒绝

`confirm_code` 与预览调用时的精确参数绑定，仅可使用一次，并在 5 分钟（`300` 秒）后过期。请不带 `confirm_code` 重新调用工具以获取新的预览和确认码，然后使用完全相同的参数加上 `confirm_code` 重试。

#### Q11. 中文文本

工具描述和错误消息为英文。从设备读取的数据可能包含中文文本，会原样返回。在 syslog 审计日志（`logread | grep openwrt-mcp`）中，客户端名称中的非 ASCII 字符会显示为 `?`。

#### Q12. 丢失令牌

配置文件仅保存 `token_sha256`，因此无法恢复原来的 64 个字符的令牌。请在交互式终端中运行 `openwrt-mcp token`（`ssh -t root@192.168.1.1 openwrt-mcp token`）生成新令牌，新令牌会覆盖旧令牌。

#### Q13. 配置文件中的注释消失了

使用 `openwrt-mcp token` 写入令牌（或提交 UCI 变更）会移除 `/etc/config/openwrt-mcp` 中的注释。

#### Q14. 缺少 `wireless_status`

`wireless_status` 依赖 `rpcd-mod-iwinfo` 软件包提供的 `iwinfo` ubus 对象。如果缺少该软件包或 ubus 对象，该工具会从 `tools/list` 中隐藏。

#### Q15. `traffic_stats` 或 `multiwan_status` 返回错误

`traffic_stats` 需要 `nlbwmon` 服务正在运行，`multiwan_status` 需要 `mwan3` 及其 ubus 对象正在运行。当各自的服务未运行时，这两个工具都会返回错误。

#### Q16. 固件使用 `opkg`

现成的 `.ipk` 软件包仅提供 `x86_64` 架构（`openwrt-mcp_0.1.0-r1_x86_64.ipk`）。`BuildSdk.sh` 仅支持 `--format ipk` 与 `--arch x86_64` 搭配使用，其他架构的 `.ipk` 软件包需要手动使用 SDK 构建。

#### Q17. 提示软件包未签名（Untrusted package）

`.apk` 软件包未签名，因此 `apk add` 需要加上 `--allow-untrusted`：

```sh
apk add --allow-untrusted /tmp/openwrt-mcp-0.1.0-r1-<arch>.apk
```

#### Q18. 软件包大小与内存占用

`.apk` 软件包大小随架构不同为 `267-432 KB`，`x86_64` 的 `.ipk` 为 `320 KB`（在 `x86_64` 上安装后约占 `670 KB`）。运行时内存占用尚未测量。

#### Q19. 从公网访问

HTTP 未加密，仅适用于受信任的局域网。切勿将端口 `8765` 转发到公网。如需远程访问，请通过 VPN 或使用 SSH。

#### Q20. `package_install` 返回 `running`

耗时较长的软件包安装会返回 `outcome` = `running`。请仅传入 `package`（不带 `confirm_code`）再次调用 `package_install` 以获取结果。

#### Q21. 如何卸载

运行 `apk del openwrt-mcp` 或 `opkg remove openwrt-mcp`。修改过的 `/etc/config/openwrt-mcp`、`/etc/openwrt-mcp`（快照）、`/tmp/openwrt-mcp-backup` 和 `/tmp/openwrt-mcp-capture` 可能会保留；如不再需要，请手动删除。

#### Q22. 哪些内容未在真实硬件上测试

在一台真实的 `x86_64` 路由器上运行了 34 个只读工具，其中 32 个返回了数据。会修改设备的工具仅在容器中测试（部分使用替代程序）。真实无线硬件（`wireless_status` 数据、`wireless_config` 变更）、真实重启、真实断网、非零 `traffic_stats` 数值、真实 `multiwan_status` 数据，以及除 `x86_64` 以外的任何真实设备均未测试。

#### Q23. 许可证

`GPL-3.0-only`；详见 `LICENSE`。所用第三方库的许可证见 `ThirdParty/NOTICES.md`。如果你向他人分发编译后的程序或软件包，必须同时提供对应源码；详见 `ThirdParty/RELEASING.md`。

#### Q24. 如何允许所有只读工具 / 是否需要手动允许？

所有 35 个只读工具默认开启。你不需要将它们添加到 `allow_tool`。

#### Q25. AI 能否修改服务端自身的权限？

不能。没有任何工具可以修改服务端自身的程序、配置、状态或快照。只有你在设备上才能修改 `/etc/config/openwrt-mcp`。

#### Q26. 设备上已安装同名旧程序

安装时会报错，并将旧程序复制到 `/root/openwrt-mcp.before-package`。请停止旧程序，移走其文件，然后重新安装；参见[安装教程](#zh-install)。

#### Q27. 能否只配一个 MCP 就管理多台路由器？

可以。只需添加一次电脑端程序，然后告诉 AI 每台路由器的地址即可；参见[一个入口连接所有路由器（Windows 和 Linux）](#zh-multi)。

#### Q28. 调用提示无法连接到路由器

- `the device did not answer`：检查地址是否正确、路由器是否开机，以及电脑是否和它在同一个网络。
- `the device answered but refused SSH`：检查路由器的 SSH 服务是否在运行、端口是否正确。其他端口写成 `192.168.1.1:2222`。
- `SSH key login is not set up`：参见[密钥配置](#zh-ssh-key)。
- `the router's identity (SSH host key) is not the one remembered`：重装系统或恢复出厂设置后出现这种情况是正常的。确认确实是你的路由器后，运行提示里给出的 `ssh-keygen -R` 命令删除旧密钥，再重试。
- `openwrt-mcp is not installed on it`：在该路由器上安装软件包。
- `the host name ... was not found`，或者出现你没有输入过的 `198.18` 开头的地址：有些代理软件会给所有主机名返回虚构的地址。请直接使用路由器的 IP 地址。

#### Q29. 调用时提示 `router is required`

告诉 AI 路由器的地址即可。

#### Q30. 调用提示地址不在局域网内

默认只接受私网、链路本地和回环地址。如果你确实需要通过公网管理路由器，请在客户端配置中把 `--allow-public` 加在 `stdio` 之前。

#### Q31. 某个工具在一台上能用，在另一台上不能用

某台路由器提供哪些工具，取决于该路由器上实际安装了什么以及允许了什么。调用返回的结果会说明更可能是其中哪一种原因。

#### Q32. 电脑端程序能在 macOS 或 Linux 上运行吗？

它支持 Windows 和 Linux（x86_64）。暂不支持 macOS；在 macOS 上请为每台路由器添加一个 `ssh` 入口。

<a id="zh-status"></a>

## 11. 测试状态与已知限制

### 11.1 已测试（0.1.0）

- Debug 和 Release 主机构建编译无警告；880 项单元测试全部通过，0 失败。
- 全部 35 个目标架构均已编译；每个架构均运行了单元测试（必要时在 QEMU 用户模式下），0 失败（每个架构有 `2-5` 项测试无法在模拟器中运行，已标记为未测试）。
- 首次在 QEMU 中运行时，`armeb_xscale`、`mips_mips32` 和 `powerpc_464fp` 上各有 1 项测试（`ProxyControlSwitchAndRestore`）失败过一次，重跑后都通过。最可能的原因是编译机磁盘停顿时，测试的时限太短：在 `armeb_xscale` 和 `mips_mips32` 上让测试暂停 17 秒或 25 秒，会出现同样的失败。`powerpc_464fp` 没有单独重现。这项测试的时限已经放宽。
- 在官方 OpenWrt 25.12.7 `x86_64` 容器中通过了 191 项集成测试用例。
- JSON 和 HTTP 解析器的模糊测试各运行 10 分钟，未发生崩溃。
- 在一台真实 `x86_64` 路由器（`opkg`）上运行了 34 个只读工具，其中 32 个返回了数据（`traffic_stats` 和 `multiwan_status` 因 `nlbwmon` 和 `mwan3` 未运行而报错）。
- 电脑端程序在 Windows 和 Linux（`x86_64`）上的 Debug 和 Release 构建均通过。Windows 上 58 项测试、Linux 上 53 项测试全部通过，0 失败；Linux 的 Debug 测试还同时开启了内存和未定义行为检查。其中 14 项使用真实程序对接模拟 `ssh`：错误地址与注入尝试、公网地址、登录失败、主机密钥变化、未安装软件包、无应答与断线、超时、取消、重连、空闲连接，以及同时连接多台路由器。
- Windows 版电脑端程序同时连接两台真实 `x86_64` 路由器（OpenWrt 25.12.7 和 24.10.5），除了调用时给出的地址外没有任何配置，在两种协议版本下运行只读工具：每个版本调用 56 次，其中 51 次返回了数据。另外 5 次：一台没有运行 `nlbwmon` 和 `mwan3`（`traffic_stats`、`multiwan_status`），一台不提供 `traffic_stats`，两台都没有无线硬件（`wireless_status`）。

### 11.2 未测试

- 大多数默认关闭的工具未在真实路由器上运行，仅在容器中测试（部分使用替代程序）。只有 `backup_create`、`file_write` 和 `packet_capture` 在一台真实路由器上成功运行过（OpenWrt 24.10.5，通过 Windows 版电脑端程序）。
- 真实无线硬件（`wireless_status` 数据、`wireless_config` 变更）。
- 真实重启或真实断网。
- 非零 `traffic_stats` 数值与真实 `multiwan_status` 数据。
- 除 `x86_64` 以外的任何真实设备。
- 使用非默认 SSH 端口的真实路由器。
- 用 Linux 版电脑端程序连接真实路由器。
- 在真实设备上使用受限的 SSH `authorized_keys` 行（`command="/usr/sbin/openwrt-mcp stdio",...`）。
- 25.12 之前的 OpenWrt 版本（在一台 24.10.5 路由器上测试过只读工具除外）。
- 运行时内存占用。

### 11.3 已知问题

- `powerpc_464fp` 单元测试在早期构建的 QEMU 中曾崩溃过一次（原因未知；在随后 4 次完整运行中未再出现）。
- 软件包未签名。

<a id="zh-license"></a>

## 12. 许可证

OpenWrt-MCP 是自由软件，依据 GNU 通用公共许可证第 3 版（仅该版本，`GPL-3.0-only`）发布。完整文本见 `LICENSE`。本软件不附带任何担保。

Copyright (C) 2026 KyleCyaN

程序中还包含各自许可证下的第三方代码；详见 `ThirdParty/NOTICES.md`。
