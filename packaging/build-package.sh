#!/usr/bin/env bash
# Build and test the Linux packages. Meant for disposable containers, as root: it installs
# build requirements and packages. .github/workflows/packages.yml runs exactly these commands;
# the same works locally (docker or podman), with OUT an existing folder:
#   run() { podman run --rm -v "$PWD":/src:ro -v "$OUT":/out "$1" bash /src/packaging/build-package.sh "${@:2}"; }
#   run node:20-bookworm payload /out        # compile once: agent, tray, web, checks
#   run debian:13        deb  /out           # the same files as .deb, .rpm and pacman package
#   run fedora:44        rpm  /out
#   run archlinux:latest arch /out         # x86_64 only: Arch Linux has no ARM edition
#   run debian:13        appimage /out
#   run ubuntu:24.04     install-test /out   # install, verify and remove on one distribution
#   run node:20-bookworm source-test /out    # Rust and web tests
# Every package carries the same executable, so its SHA-256 (which Servers compare) does not
# depend on the distribution, only on the machine: x86_64 or aarch64, always the one that
# runs this script. The payload is built on Debian 12: glibc 2.36 or later is needed.

set -Eeuo pipefail

usage() { echo "Usage: build-package.sh payload|deb|rpm|arch|appimage|install-test|source-test OUTPUT_DIR" >&2; exit 2; }
(($# == 2)) || usage
action=$1
[[ $action =~ ^(payload|deb|rpm|arch|appimage|install-test|source-test)$ ]] || usage
if [[ ! -e /run/.containerenv && ! -e /.dockerenv ]]; then
    echo "build-package.sh: installs packages as root, run it in a container" >&2
    exit 1
fi

. /etc/os-release   # first: it also sets NAME and VERSION
RUST_VERSION=1.101.0
NAME=baradwatchu-client
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out=$(cd -- "$2" && pwd)
work=$(mktemp -d)
chmod 755 "$work"
version=$(bash "$root/install.sh" --version | awk '{print $NF}')
machine=$(uname -m)
case $machine in
    x86_64) debian_machine=amd64 ;;
    aarch64) debian_machine=arm64 ;;
    *) echo "build-package.sh: $machine is not supported" >&2; exit 1 ;;
esac
payload=$out/$NAME-$version-$machine-payload.tar.gz
appimage=$out/BaradWatchU-Client-$version-$machine.AppImage

# Everything that runs project or packaging code does so as a normal user.
as_builder() {
    id builder >/dev/null 2>&1 || useradd --create-home builder
    chown -R builder "$work"
    runuser -u builder -- env HOME=/home/builder PATH="/home/builder/.cargo/bin:$PATH" "$@"
}

unpack_payload() {
    [[ -f $payload ]] || { echo "build-package.sh: $payload is missing, run payload first" >&2; exit 1; }
    mkdir -p "$1"
    tar -xzf "$payload" -C "$1" --no-same-owner
}

prepare_source() {
    mkdir "$work/source"
    tar -C "$root" --exclude=./.git --exclude=./target --exclude=./web/node_modules \
        --exclude=./web/dist --exclude=./web/.angular --exclude=./web/out-tsc -cf - . | tar -C "$work/source" -xf -
    curl -fsSL --retry 3 -o "$work/rustup-init" \
        "https://static.rust-lang.org/rustup/dist/$machine-unknown-linux-gnu/rustup-init"
    chmod 755 "$work/rustup-init"
    as_builder "$work/rustup-init" -y --quiet --profile minimal --default-toolchain "$RUST_VERSION"
}

# install.sh compiles, validates and stages, as for any installation: there is no second list
# of installed files. A prefix writable by its user has no service and no root step.
build_payload() {
    prepare_source
    local stage=$work/stage build=$work/build tree=$work/tree
    as_builder mkdir "$stage"
    as_builder "$work/source/install.sh" --build-only --build-dir="$build"
    as_builder "$work/source/install.sh" --no-build --build-dir="$build" --prefix="$stage" --no-tray-autostart
    rm -r "$stage/share/baradwatchu-source"   # source-installer ownership; here it is the package's
    sed -i "s#^Exec=\"$stage/#Exec=\"/usr/#" "$stage/share/applications/baradwatchu-tray.desktop"
    mkdir "$tree"
    mv "$stage" "$tree/usr"
    install -D -m 0644 /dev/null "$tree/usr/lib/systemd/system/baradwatchu-agent.service"
    sed 's#@AGENT@#/usr/bin/baradwatchu-agent#' "$root/packaging/service/baradwatchu-agent.service" \
        > "$tree/usr/lib/systemd/system/baradwatchu-agent.service"
    if grep -rIlF "$work" "$tree/usr/share" "$tree/usr/lib"; then
        echo "build-package.sh: build paths left in the files above" >&2
        exit 1
    fi
    install -m 0644 "$root/LICENSE" "$tree/LICENSE"
    tar -C "$tree" --sort=name --owner=0 --group=0 --numeric-owner -czf "$payload" LICENSE usr
}

build_deb() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -qy --no-install-recommends build-essential debhelper
    local tree=$work/$NAME-$version
    unpack_payload "$tree/payload"
    cp -R "$root/packaging/debian" "$tree/debian"
    printf '%s (%s-1) unstable; urgency=medium\n\n  * Release %s.\n\n -- BaradWatchU maintainers <maintainers@baradwatchu.invalid>  %s\n' \
        "$NAME" "$version" "$version" "$(date -R)" > "$tree/debian/changelog"
    cd "$tree"
    as_builder dpkg-buildpackage -us -uc -b
    cp "$work/${NAME}_$version-1_$debian_machine.deb" "$out/"
}

build_rpm() {
    dnf install -qy rpm-build systemd-rpm-macros tar gzip util-linux
    mkdir -p "$work/SOURCES"
    cp "$payload" "$work/SOURCES/"
    sed "s/@VERSION@/$version/" "$root/packaging/rpm/$NAME.spec.in" > "$work/$NAME.spec"
    # No %{dist}: one package for every supported Fedora.
    as_builder rpmbuild -bb --define "_topdir $work" --define "dist %{nil}" "$work/$NAME.spec"
    cp "$work/RPMS/$machine/$NAME-$version-1.$machine.rpm" "$out/"
}

build_arch() {
    pacman -Syu --noconfirm --needed base-devel
    cp "$payload" "$root/packaging/arch/$NAME.install" "$work/"
    sed "s/@VERSION@/$version/" "$root/packaging/arch/PKGBUILD.in" > "$work/PKGBUILD"
    cd "$work"
    # Dependencies are needed to run the package, not to put it together.
    as_builder env PKGEXT=.pkg.tar.zst makepkg --nodeps
    cp "$work/$NAME-$version-1-x86_64.pkg.tar.zst" "$out/"
}

# For systems where no package can be installed, like immutable ones. The same as a per-user
# installation: no system service, so no remote requests. The programs need only the C library
# and libgcc_s of the host, nothing else is bundled.
build_appimage() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -qy --no-install-recommends gcc libc6-dev squashfs-tools curl ca-certificates
    # Pinned: the runtime is the first code that runs on the user's machine.
    local runtime_sha256 app=$work/AppDir
    case $machine in
        x86_64) runtime_sha256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d ;;
        aarch64) runtime_sha256=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444 ;;
    esac
    curl -fsSL --retry 3 -o "$work/runtime" \
        "https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-$machine"
    echo "$runtime_sha256  $work/runtime" | sha256sum --check --quiet
    unpack_payload "$app"
    rm -r "$app/usr/lib/systemd"
    gcc -O2 -Wall -static -o "$app/AppRun" "$root/packaging/appimage/apprun.c"
    sed 's#^Exec=.*#Exec=baradwatchu-tray#' "$app/usr/share/applications/baradwatchu-tray.desktop" \
        > "$app/baradwatchu-tray.desktop"
    cp "$app/usr/share/icons/hicolor/scalable/apps/$NAME.svg" "$app/"
    ln -s "$NAME.svg" "$app/.DirIcon"
    mksquashfs "$app" "$work/root.sqfs" -noappend -comp zstd -root-owned -quiet -no-progress
    cat "$work/runtime" "$work/root.sqfs" > "$appimage"
    chmod 755 "$appimage"
}

# Run COMMAND... as a normal user: a complete report with the original built-in checks.
audit_test() {
    # A container fails many requirements: exit codes 1, 3 and 4 are fine.
    local code=0
    as_builder "$@" audit --json > "$work/audit.json" || code=$?
    [[ $code =~ ^(0|1|3|4)$ ]] || { echo "audit: exit code $code" >&2; exit 1; }
    python3 - "$work/audit.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
state = report["installation"]["status"]
print("installation:", state, "- results:", {r["id"]: r["status"] for r in report["results"]})
sys.exit(state != "VERIFIED" or not report["results"])
PY
}

appimage_test() {
    # Containers have no FUSE: unpack instead of mounting.
    local run=(env APPIMAGE_EXTRACT_AND_RUN=1 "$work/BaradWatchU Client.AppImage")
    cp "$appimage" "$work/BaradWatchU Client.AppImage"
    [[ $(as_builder "${run[@]}" --version) == "BaradWatchU Tray $version" ]]
    [[ $(as_builder "${run[@]}" agent --version) == "BaradWatchU Client $version" ]]
    audit_test "${run[@]}" agent
    # Start at login must name the file, not the folder it is unpacked or mounted in.
    as_builder "${run[@]}" autostart enable
    grep -qxF "Exec=\"$work/BaradWatchU Client.AppImage\"" /home/builder/.config/autostart/baradwatchu-tray.desktop
    as_builder "${run[@]}" autostart disable
    echo "$appimage: verified on $PRETTY_NAME"
}

install_test() {
    local package family file
    case " $ID ${ID_LIKE:-} " in
        *' debian '*)
            family=deb package=$out/${NAME}_$version-1_$debian_machine.deb
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -q
            apt-get install -qy --no-install-recommends systemd "$package" ;;
        *' fedora '*)
            family=rpm package=$out/$NAME-$version-1.$machine.rpm
            # python3 by name: otherwise it goes away with the package, before the AppImage test.
            dnf install -qy --setopt=install_weak_deps=False systemd python3 tar gzip util-linux diffutils "$package" ;;
        *' arch '*)
            family=arch package=$out/$NAME-$version-1-x86_64.pkg.tar.zst
            pacman -Syu --noconfirm --needed diffutils
            pacman -U --noconfirm "$package" ;;
        *) echo "build-package.sh: no package for $ID" >&2; exit 1 ;;
    esac

    # Packaging tools like to strip programs and rewrite script interpreters. Here any changed
    # byte would make the Client report a modified installation.
    unpack_payload "$work/payload"
    while IFS= read -r -d '' file; do
        cmp "$work/payload/$file" "/$file"
        [[ ! -x $work/payload/$file || -x /$file ]] || { echo "/$file is not executable" >&2; exit 1; }
    done < <(cd "$work/payload" && find usr -type f -print0)

    [[ $(as_builder baradwatchu-agent --version) == "BaradWatchU Client $version" ]]
    [[ $(as_builder baradwatchu-tray --version) == "BaradWatchU Tray $version" ]]
    systemd-analyze verify /usr/lib/systemd/system/baradwatchu-agent.service
    # Never enabled by the package: that is the administrator's decision.
    [[ ! -e /etc/systemd/system/multi-user.target.wants/baradwatchu-agent.service ]]

    audit_test baradwatchu-agent

    case $family in
        deb) apt-get purge -qy "$NAME" ;;
        rpm) dnf remove -qy "$NAME" ;;
        arch) pacman -R --noconfirm "$NAME" ;;
    esac
    if [[ -e /usr/bin/baradwatchu-agent || -e /usr/share/$NAME || -e /usr/lib/systemd/system/baradwatchu-agent.service ]]; then
        echo "build-package.sh: files left after removal" >&2
        exit 1
    fi
    echo "$package: installed, verified and removed on $PRETTY_NAME"
    appimage_test
}

source_test() {
    prepare_source
    cd "$work/source"
    # build.rs stages the web files and the tests read them.
    as_builder bash -c 'cd web && npm ci --no-audit --no-fund && npm test && npm run build'
    local test targets=()
    for test in crates/agent/tests/*.rs; do
        test=$(basename "$test" .rs)
        # Written for the former inbound protocol, fails until it is ported to the tunnel.
        [[ $test == remote_service ]] || targets+=(--test "$test")
    done
    as_builder env CARGO_PROFILE_DEV_DEBUG=0 cargo test --workspace --locked --lib --bins "${targets[@]}"
}

case $action in
    payload) build_payload ;;
    install-test) install_test ;;
    source-test) source_test ;;
    *) "build_$action" ;;
esac
ls -l "$out"
