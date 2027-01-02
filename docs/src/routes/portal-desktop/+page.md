---
title: Portal Desktop
description: Manage the tunnels of the Portal agent from a native desktop window.
---

# Portal Desktop

Portal Desktop is a native window for the [Portal agent](/portal-agent). It
shows the tunnels that the agent runs, and it asks the agent to add, change,
and remove them. The agent owns every tunnel. If you close or quit Portal
Desktop, the agent and its tunnels keep running.

Portal Desktop is a separate program, built with
[ggui](https://github.com/ironpark/ggui). The `portal` CLI, the agent, the
SDK, the relay, and the container images do not include it or its GUI
libraries. The CLI and the agent never need a display.

## Install

The installers install the CLI alone by default. To install Portal Desktop
with the CLI, opt in.

On macOS and Linux:

```bash
curl -fsSL https://github.com/gosuda/portal-tunnel/releases/latest/download/install.sh | sh -s -- --with-gui
```

On Windows, in PowerShell run as administrator:

```powershell
$env:PORTAL_WITH_GUI = '1'; irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex
```

`sh -s --` gives `--with-gui` to the piped script. The shell installer also
reads `PORTAL_WITH_GUI=1`. A piped PowerShell script cannot take parameters, so
the PowerShell installer reads only the environment variable.

The installer gets the CLI and Portal Desktop from one release. It compares
each download with its own SHA-256 sidecar file before it installs anything.
If a download or a checksum fails, the installer stops and changes nothing. If
the CLI cannot be installed after Portal Desktop, the installer puts the old
Portal Desktop back.

| OS | Where Portal Desktop goes |
|----|---------------------------|
| macOS | `~/Applications/Portal Desktop.app` |
| Linux | `portal-desktop` in the directory of `portal`, a menu entry in `~/.local/share/applications`, and icons in `~/.local/share/icons` |
| Windows | `portal-desktop.exe` beside `portal.exe` in `%ProgramFiles%\Portal\bin`, and a Start menu shortcut for all users |

On Windows, only administrators can change the files in
`%ProgramFiles%\Portal\bin`, so the installer needs administrator rights. See
[Windows install](/cli-reference#windows-powershell). If an older installer put
Portal Desktop in `%LOCALAPPDATA%\portal\bin`, the official installer installs
Portal Desktop in `%ProgramFiles%\Portal\bin`, also when `PORTAL_WITH_GUI` is
not set. For safety, the elevated installer does not delete user-controlled
legacy files itself; it warns so their owner can remove the old Portal Desktop
and Start menu shortcut after nothing runs from them.

If the release does not have Portal Desktop yet, the installer stops and
changes nothing. A release publishes Portal Desktop shortly after the CLI.

To add Portal Desktop to an installed CLI, run the same command. The installer
gets both from the latest release, so it also replaces an older CLI, and it
says so. Use Portal Desktop with the CLI and the agent of its own release.

The install script of a relay installs only the CLI. If you give `--with-gui`
to the script of a relay, it stops and shows the official command. A relay
distributes only the CLI, and Portal Desktop always comes from the official
release.

## Open Portal Desktop

```bash
portal gui
```

`portal gui` opens the installed Portal Desktop and returns. It does not install
anything, and it does not start, stop, or change the agent. If Portal Desktop is
not installed, `portal gui` shows the install command. On Linux, `portal gui`
stops with an error if neither `DISPLAY` nor `WAYLAND_DISPLAY` is set.

You can also open Portal Desktop from Launchpad, the Start menu, or the
application menu of your Linux desktop. Only one Portal Desktop runs for each
user. If you open it again, the window that is open comes to the front.

If the agent uses a config file at a path that is not the default, give the
path to Portal Desktop:

```bash
portal gui --config ./agent.toml
```

If Portal Desktop is open for another config or another state directory, the
window comes to the front and says that it shows another agent. To open the
other agent, quit Portal Desktop, then open it again with that config or state
directory.

The `portal-desktop` program takes these flags:

| Flag | Meaning |
|------|---------|
| `--config` | The agent config. The default is the default config of the agent. |
| `--state-dir` | The state directory of the agent. The default is the directory that the config names. |
| `--hidden` | Start in the menu bar or the notification area, without the window. Linux has no tray, so it shows the window. |

## Start The Agent

Portal Desktop needs a running Portal agent. If the agent is not running,
Portal Desktop shows "Set up and start". Select it to see what Portal Desktop
will do. Nothing changes until you select "Install and start".

1. If the agent config does not exist, Portal Desktop creates it without
   tunnels. The agent keeps the tunnels that you add in this file.
2. Portal Desktop runs `portal agent run`, the same command that you can run in
   a terminal. The command installs the agent as a service and starts it.

| OS | What `portal agent run` installs |
|----|----------------------------------|
| macOS | A launchd agent of your user in `~/Library/LaunchAgents`, which starts when you log in |
| Linux | A systemd service of your user, which starts when you log in and stops when you log out. As root, a system service. |
| Windows | A Windows service that starts with Windows. It needs administrator rights. |

On Linux, the service of your user stops when the last session of your user
ends. After a restart, it does not start until you log in. On a computer that
nobody logs in to, run `loginctl enable-linger` once as the user of the agent.
The service then starts at boot and keeps running after you log out.

On macOS and Linux, the setup sheet also shows "Open Portal Desktop at login",
which is on. When the agent starts, Portal Desktop turns on
[Open at login](#open-at-login). Turn the switch off first if you do not want
this.

The agent and its tunnels keep running after you quit Portal Desktop.
The window shows the config path reported by the connected agent. To stop
all its tunnels and turn off automatic startup, select "Stop agent" beside
that path, check the service name, then select "Stop and disable". Portal
Desktop runs `portal agent stop` with the selected config and a check for the
service you confirmed. This keeps your config. Use "Set up and start" to
start the same agent again.

"Stop agent" appears only when Portal Desktop finds the CLI and the connected
agent reports the config selected at launch. Portal Desktop and the CLI
recheck the service name, state directory, config path and control address.
If the target changed, check the config against the running service before
trying again. If the CLI is too old to check the target, update the CLI and
Portal Desktop together. If the running agent did not record its service
settings at startup, Portal Desktop leaves it running. Check the service
name in the config and restart the agent with the updated CLI before
using "Stop agent".

On macOS and Linux, Portal Desktop looks for the `portal` CLI in its own
directory, on `PATH`, and in `~/.local/bin` and `~/bin` (and on macOS,
`/opt/homebrew/bin` and `/usr/local/bin`). On Windows, Portal
Desktop runs the CLI with administrator rights, so it uses only
`%ProgramFiles%\Portal\bin\portal.exe`. It does not use a CLI in another
directory, because another program of the user could replace that file. If
Portal Desktop does not find the CLI, it shows the command to run in a
terminal.

Portal Desktop sets up only the agent of its config. If `--state-dir` names a
state directory that the config does not name, Portal Desktop does not offer
"Set up and start". Start that agent in a terminal with its own config.

On Windows, only administrators can connect to an agent that runs as a Windows
service. Run Portal Desktop as an administrator to start the agent and to
manage its tunnels.

## Open At Login

"Open Portal Desktop at login" is a switch in the window, above the tunnel
list. When it is on, the system opens Portal Desktop with `--hidden` each time
you log in. Portal Desktop gets the same `--config` and `--state-dir` as the
window where you turned the switch on, so it shows the same agent. If you turn
it on in a window of another agent, the login item opens that agent instead.
On macOS, Portal Desktop then stays in the menu bar. Linux has no tray, so the
window opens.

The agent service starts every saved tunnel at login, with or without Portal
Desktop. Portal Desktop does not start or stop the agent at login. After "Stop
agent", the agent stays stopped after a restart too, until you select "Set up
and start".

If the agent has not answered one minute after a hidden start, Portal Desktop
sends one notification. If Portal Desktop cannot read the agent config, it
sends the notification at once. Portal Desktop cannot tell an agent that you
stopped from an agent that failed, so after "Stop agent" the notification comes
once at each login.

To stop opening Portal Desktop at login, turn the switch off. This removes only
the login item of Portal Desktop. The agent and its tunnels keep starting at
login.

| OS | Login item |
|----|------------|
| macOS | `~/Library/LaunchAgents/org.gosuda.portal.desktop.plist`. From the next login, System Settings lists it under Login Items. |
| Linux | `org.gosuda.portal.desktop.desktop` in `$XDG_CONFIG_HOME/autostart`, which is `~/.config/autostart` by default |
| Windows | Not offered yet |

Windows does not offer the switch yet. An app that Windows opens at login has
no administrator rights. Portal Desktop could not read the agent service, so it
would show only the message about administrator rights.

## Use Portal Desktop

Portal Desktop reads the agent config to find the state directory of the agent.
It then uses the [local Control API](/portal-agent#local-control-api) with the
token that the agent writes there, as `portal agent dashboard` does. It asks the
agent for its status every two seconds.

To add a tunnel, select "Expose a service". Choose one local service and enter
a port, such as `3000`, or a `host:port`; choose a folder and enter its path;
or choose HTTP routes and enter one `portal expose --http-route` entry per
line. Routed HTTP can also carry the payment wallet, network, asset,
facilitator endpoints, and testnet choice. You can give a name, relay URLs,
relay discovery, and the number of relays that carry the tunnel at the same
time.

Each tunnel shows its state, target or folder, identity address, and errors.
For routed services, it lists each path and upstream, with the methods and
price of paid routes. The card also shows configured payments, sign-in
options, provider checks, overlay, replicas, inspection, and Direct Connect.
It shows whether a client secret or SMTP password is set, without displaying
its value.

"Sign-in" sets the sign-in provider, changes it to another provider, or turns
it off. It edits the shared allowlist and identity-header choice, plus the
OIDC, SAML, or email settings of the selected provider. Client secrets and
SMTP passwords are write-only: leave one empty to keep the stored value, or
use its clear switch. Saving restarts the tunnel and signs visitors out.

"Settings" changes the relay count, description, owner, thumbnail URL, tags,
and whether relay service lists show the tunnel. The owner and thumbnail
are public service metadata. Use a public image URL without credentials.
Portal Desktop sends the relay count only if you change it, and the
count cannot be empty, because the agent cannot go back to its default. "Delete"
asks first, then removes the tunnel.

Each relay shows its version when available. Its state can be `direct`,
`connecting...`, `waiting` for approval, `refused`, `failed`, `legacy TLS`,
or `disconnected`.
"Connect" and "Disconnect" change the relays of a running tunnel, and the agent
config stays as it is. A relay from the config, such as one that you gave in
"Relays" when you exposed the service, stays on the tunnel as `disconnected`, so
you can connect it again. A relay that discovery selected leaves the list when
you disconnect it, and discovery can select it again after about a minute. A
relay that waits for approval or refused the tunnel says so. Relay failures and
certificate errors show the words of the agent.

When a relay carries an HTTP tunnel, Portal Desktop shows its identity URL
and any friendly alias with "Copy" and "Open". You can also copy or open the
local traffic inspector URL. "Open" gives only `http` and `https` URLs to the
browser. Direct Connect destinations and signed statements have "Copy" only.
The signed statement goes to the clipboard without appearing on screen. A TCP
tunnel shows its address with "Copy" only, because a browser cannot open it. If
the relay also gives a TCP tunnel a URL, Portal Desktop shows both.

If the agent stops or cannot be reached, Portal Desktop says why and keeps the
last list that the agent sent. It disables the actions until the agent answers
again. Open forms keep what you typed. If the agent is not running, Portal
Desktop offers to start it. See [Start The Agent](#start-the-agent).

Portal Desktop sends a desktop notification when a tunnel fails or recovers,
when a relay waits for approval or refuses a tunnel, and when the agent stops
answering unexpectedly. Stopping the agent from the window suppresses the
outage notification. A tunnel failure on restart still triggers a notification.

On macOS and Windows, Portal Desktop keeps an icon in the menu bar or the
notification area. Closing the window hides Portal Desktop there, so that
notifications keep coming. "Quit Portal Desktop" in the icon menu quits it.
The agent and its tunnels keep running.

## Update

```bash
portal update
```

If Portal Desktop is installed with the CLI, `portal update` updates it to the
same release. It downloads and checks both before it replaces either. It
replaces Portal Desktop first, and it puts the old Portal Desktop back if it
cannot replace the CLI. An installation without Portal Desktop stays CLI-only.
A Portal Desktop that is open keeps the old version until you open it again.
The agent and its tunnels keep running.

On Windows, run `portal update` in a terminal that runs as administrator. It
updates only the CLI in `%ProgramFiles%\Portal\bin`, and Portal Desktop beside
it.

If `portal update` cannot update Portal Desktop, it changes nothing and says
why. For example, a new release publishes Portal Desktop shortly after the CLI,
and a release older than Portal Desktop does not have it. To update the CLI
alone, add `--cli-only`:

```bash
portal update --cli-only
portal update --cli-only --version v2.1.9
```

Portal Desktop then keeps its release. Use Portal Desktop with the CLI and the
agent of its own release. Later, run `portal update` to move both to one
release.

## Platform Support

| Feature | macOS | Windows | Linux |
|---------|-------|---------|-------|
| System requirement | macOS 13 or later | Direct3D 11 or OpenGL 3.3 | X11 or Wayland, OpenGL 3.3 or OpenGL ES 3.0, glibc |
| Tray icon and close to tray | Yes | Yes | No. Closing the window quits Portal Desktop. |
| Open at login | Yes, in the menu bar | Not yet | Yes, with the window open |
| Notifications | Yes | Yes, as toasts | Yes, through the freedesktop notification service |
| Screen readers | VoiceOver | UI Automation, not yet tested on hardware | No |
| Release package | App bundle, signed ad hoc | Program with icon and manifest, not code signed | Install tree in a tarball |

Know these limits before you install:

- macOS: The release app is signed ad hoc and is not notarized. The installer
  downloads it with `curl`, which does not mark it as quarantined, so macOS
  opens it. If you download the tarball in a browser, allow the app in System
  Settings, Privacy & Security. Notarization needs a Developer ID certificate in
  the release workflow.
- Windows: The program is not code signed, so SmartScreen can warn about it.
  When the agent runs as a Windows service, only administrators can read its
  control endpoint. Run Portal Desktop as an administrator to control that
  agent.
- Linux: Portal Desktop has no tray icon and no screen reader support. In a
  Wayland session, it runs under XWayland if `DISPLAY` is set, and as a native
  Wayland window if it is not. On musl distributions, install `gcompat`.

## Build From Source

Portal Desktop is a Go module of its own in `cmd/portal-desktop`, so its GUI
dependencies stay out of the main module.

```bash
cd cmd/portal-desktop
go run .
```

`make vet`, `make lint`, and `make test-go-unit` include the module. The tests
drive the window without a display through ggui `Probe`, and one of them runs a
real agent.

To build the release packages, install the ggui command, then build. The
packages go to `bin/desktop`.

```bash
make install-ggui
make build-desktop
```
