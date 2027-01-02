# Client distribution plan

Status: the Arch, Debian/Ubuntu and Fedora packages are built and install-tested in containers by `packaging/build-package.sh`, which `.github/workflows/packages.yml` runs on GitHub. The workflow also compiles the unsigned Windows `setup.exe`, without installing it. There is no macOS package yet.

## Shared build and ownership model

`Cargo.toml` supplies the product version. A release build produces the Rust agent executable plus Angular browser assets under the installer's marked build cache. `build-package.sh payload` stages it once with `install.sh` (Debian 12 container, glibc 2.36) and the three recipes consume those files without changing a byte: the Client verifies its check scripts and Servers compare the SHA-256 of the agent. The local Angular viewer remains separate from the background agent.

`product.toml` records target formats, paths, privileges and ownership without duplicating the version. It is planning metadata, not an installer recipe.

| Channel | Planned payload / ownership | Configuration and data | Service / privileges |
|---|---|---|---|
| Source | `bin/baradwatchu-agent`, `bin/baradwatchu-tray` (unless `--without-tray`), `share/applications/baradwatchu-tray.desktop`, `share/baradwatchu-client/web`; source manifest owns only unchanged listed files | Preserve user identities, trust stores, settings, history and `/var/lib/baradwatchu` (service registrations); source installer creates none | System mode (root-owned prefix): systemd unit `baradwatchu-agent.service` always installed/updated by `install.sh` through `packaging/service/install-service.sh` in the sudo step; uninstall removes it. Per-user mode (`--local` or user-writable prefix): no service, no remote communication; local features complete |
| Arch `pacman` | `/usr/bin/baradwatchu-agent`, `/usr/share/baradwatchu-client/web`; PKGBUILD/pacman owns files | `/etc/baradwatchu/client`, `/var/lib/baradwatchu/client`; preserve enrollment identity and audit data | Unit in `/usr/lib/systemd/system`, never enabled by the package; an upgrade restarts it only if it runs, removal stops it |
| Debian/Ubuntu `.deb` | `/usr/bin`, `/usr/share/baradwatchu-client`; dpkg owns files | `/etc` conffiles and `/var/lib`; uninstall preserves device identity and audit history | Unit in `/usr/lib/systemd/system`, never enabled by the package; an upgrade restarts it only if it runs, removal stops it |
| Fedora `.rpm` | `/usr/bin`, `/usr/share/baradwatchu-client`; rpm owns files | `/etc` and `/var/lib`; preserve data on update/erase | Unit in `/usr/lib/systemd/system`, never enabled by the package; an upgrade restarts it only if it runs, removal stops it (Fedora presets apply) |
| Windows `setup.exe` | Planned WiX Burn bundle around a signed client package; Windows Installer owns binaries | `%ProgramData%\BaradWatchU\Client` for machine config/state; preserve on uninstall unless a reviewed decommission flow explicitly removes identity | Administrator approval to register a Windows Service; Authenticode signing required; no arbitrary privileged helper |
| macOS `.dmg` | Planned DMG containing a signed/notarized installer package and local viewer | `/Library/Application Support/BaradWatchU/Client`; preserve identity and audit data on uninstall | Admin-authorized `launchd` LaunchDaemon; Developer ID signing and notarization required; no helper until separately reviewed |

The tray companion is a per-user desktop-session process, never a system service: packages may ship its binary and menu entry, but start at login stays a per-user choice (XDG autostart, `HKCU\…\Run`, per-user LaunchAgent). Its Windows code is compile-checked only; on macOS it was started, refused a second instance and exited on SIGTERM (menu, notifications and consent window not clicked through yet).

Current Windows setup (before the planned WiX bundle): `install.ps1 -Package` compiles `packaging/windows/baradwatchu-client.iss` (Inno Setup 6); all users by default (system mode: administrator, Program Files, Windows service always installed through `packaging/service/install-service.ps1`) or only for me (per-user mode, no service) (stop before files, verified restart, removal on uninstall, data kept). Not compiled or run on Windows yet. macOS source installer: `install-macos.sh` (port of `install.sh`: same options, cache, manifest header `client-macos`, running-instance handling; system mode installs the LaunchDaemon `io.baradwatchu.agent` through `packaging/service/install-service.sh` in the sudo step, per-user mode no service; tray start at login = per-user LaunchAgent `io.baradwatchu.tray`). Verified on macOS 27 Apple silicon in an isolated per-user prefix (build, install, reinstall, tamper refusal, upgrade, uninstall); the root LaunchDaemon path has not been run.

Package-manager installs must refuse source-installer overwrite/uninstall. Source uninstall uses its own hash manifest and leaves config/data. Windows/macOS installers must remove only package-owned files and preserve machine identity by default.

## Deferred release work

Sign the Linux packages and publish them in a repository. Build Windows `setup.exe` only with service registration, signing and isolated install/upgrade/uninstall tests. Build a signed/notarized DMG only with LaunchDaemon lifecycle and data-preservation tests. No channel is considered supported until its actual artifact passes clean-machine validation.
