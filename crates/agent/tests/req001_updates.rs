// REQ-001 on Linux: distribution selection and the pacman/dnf/apt/sysupdate scripts, with fake tools.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

const SCRIPTS: [(&str, &str); 5] = [
    (
        "check.sh",
        include_str!("../../../catalog/checks/REQ-001/check.sh"),
    ),
    (
        "pacman.sh",
        include_str!("../../../catalog/checks/REQ-001/pacman.sh"),
    ),
    (
        "dnf.sh",
        include_str!("../../../catalog/checks/REQ-001/dnf.sh"),
    ),
    (
        "apt.sh",
        include_str!("../../../catalog/checks/REQ-001/apt.sh"),
    ),
    (
        "sysupdate.sh",
        include_str!("../../../catalog/checks/REQ-001/sysupdate.sh"),
    ),
];
const FEDORA: &str = "NAME=\"Fedora Linux\"\nID=fedora\n";
const ARCH: &str = "NAME=\"Arch Linux\"\nID=arch\n";
const UPDATES: &str = "Upgrades\\n7zip.x86_64  26.06-1.fc45  updates\\nzvbi.x86_64  0.2.46-1.fc45  updates\\n\\nObsoleting packages\\nmod_http2.x86_64  2.4.72-3.fc45  updates\\n    mod_http2.x86_64  2.0.39-4.fc45  0732\\n";

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str, os_release: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bwu-req001-{}-{name}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("os-release"), os_release).unwrap();
        let fixture = Self(root);
        for (script, source) in SCRIPTS {
            let mut text = source.to_owned();
            for (from, to) in [
                ("/etc/os-release", "os-release"),
                ("/run/ostree-booted", "ostree-booted"),
                ("/usr/bin/dnf", "dnf"),
                ("/usr/bin/apt-get", "apt-get"),
                ("/usr/bin/busctl", "busctl"),
                ("/usr/bin/flatpak", "flatpak"),
                ("/var/lib/apt/lists", "system-lists"),
                ("/var/tmp/", ""),
                ("/usr/bin/checkupdates", "checkupdates"),
                ("/var/log/pacman.log", "pacman.log"),
            ] {
                text = text.replace(from, fixture.0.join(to).to_str().unwrap());
            }
            fixture.tool(script, &text);
        }
        fixture
    }

    fn tool(&self, name: &str, text: &str) {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn fake(&self, name: &str, output: &str, code: i32) {
        self.tool(
            name,
            &format!("#!/usr/bin/bash\nprintf '{output}'\nexit {code}\n"),
        );
    }

    fn run(&self) -> (String, String) {
        let output = Command::new(self.0.join("check.sh"))
            .env_clear()
            .env("PATH", "/usr/bin")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        (value["status"].as_str().unwrap().to_owned(), text)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_no_arch_hints(text: &str) {
    for word in ["pacman", "checkupdates", "AUR"] {
        assert!(!text.contains(word), "{word}: {text}");
    }
}

#[test]
fn fedora_reports_dnf_results_without_arch_hints() {
    let fixture = Fixture::new("fedora", FEDORA);
    let (status, text) = fixture.run();
    assert_eq!(status, "WARN", "dnf missing");
    assert_no_arch_hints(&text);

    for (output, code, expected) in [(UPDATES, 100, "FAIL"), ("", 0, "PASS"), ("", 1, "WARN")] {
        fixture.fake("dnf", output, code);
        let (status, text) = fixture.run();
        assert_eq!(status, expected, "exit {code}");
        assert_no_arch_hints(&text);
        if code == 100 {
            assert!(text.contains("Sono disponibili 2 aggiornamenti"), "{text}");
        }
    }
}

#[test]
fn image_based_fedora_is_not_judged_by_dnf() {
    let fixture = Fixture::new("ostree", FEDORA);
    fixture.fake("dnf", "", 0);
    fs::write(fixture.0.join("ostree-booted"), "").unwrap();
    let (status, text) = fixture.run();
    assert_eq!(status, "WARN");
    assert!(text.contains("rpm-ostree"), "{text}");
}

#[test]
fn derivatives_follow_id_like_and_unknown_distributions_warn() {
    let rhel = Fixture::new("rhel", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n");
    rhel.fake("dnf", "", 0);
    assert_eq!(rhel.run().0, "PASS");

    let suse = Fixture::new("suse", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n");
    let (status, text) = suse.run();
    assert_eq!(status, "WARN");
    assert!(
        text.contains("Distribuzione rilevata: opensuse-leap"),
        "{text}"
    );
    assert_no_arch_hints(&text);
}

#[test]
fn debian_family_reports_apt_results_and_leaves_no_files() {
    const PLAN: &str = "Inst libibus-1.0-5 [1.5.34-1ubuntu3] (1.5.34-1ubuntu3.1 Ubuntu:26.10/stonking-updates [amd64])\\nInst linux-image-new (7.0 Ubuntu:26.10/stonking-updates [amd64])\\nConf libibus-1.0-5 (1.5.34-1ubuntu3.1 Ubuntu:26.10/stonking-updates [amd64])\\n";
    for (name, os_release) in [
        ("debian", "ID=debian\n"),
        ("ubuntu", "ID=ubuntu\nID_LIKE=debian\n"),
        ("mint", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"),
    ] {
        let fixture = Fixture::new(name, os_release);
        let (status, text) = fixture.run();
        assert_eq!(status, "WARN", "apt-get missing");
        assert!(text.contains("apt-get"), "{text}");

        // Pending updates are certain even when a mirror fails; their absence is not.
        for (update, plan, simulate, expected) in [
            (0, PLAN, 0, "FAIL"),
            (100, PLAN, 0, "FAIL"),
            (0, "", 0, "PASS"),
            (100, "", 0, "WARN"),
            (0, "", 100, "WARN"),
        ] {
            fixture.tool("apt-get", &format!("#!/usr/bin/bash\nif [[ ${{!#}} == update ]]; then exit {update}; fi\nprintf '{plan}'\nexit {simulate}\n"));
            let (status, text) = fixture.run();
            assert_eq!(status, expected, "update {update}, simulation {simulate}");
            assert_no_arch_hints(&text);
            if expected == "FAIL" {
                assert!(text.contains("Sono disponibili 1 aggiornamenti"), "{text}");
            }
        }
        let leftovers = fs::read_dir(&fixture.0)
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().path().is_dir())
            .count();
        assert_eq!(leftovers, 0, "temporary directory not removed");
    }
}

#[test]
fn kde_linux_checks_image_components_restart_and_flatpak() {
    const TARGETS: &str = r#"{"type":"a(sso)","data":[[["component","tokamak","/t/component"],["host","host","/t/host"],["machine","box","/t/machine"]]]}"#;
    let fixture = Fixture::new("kde-linux", "ID=kde-linux\nIMAGE_VERSION=\"10\"\n");
    let (status, text) = fixture.run();
    assert_eq!(status, "WARN", "busctl missing: {text}");

    // (host offer, component offer, installed image, Flatpak output and exit code, expected)
    // An offer of "!" is a failed check.
    for (host, component, installed, flatpak, code, expected, evidence) in [
        ("", "", "10", "", 0, "PASS", "sono aggiornati"),
        (
            "11",
            "",
            "10",
            "",
            0,
            "FAIL",
            "immagine di sistema: 10 -> 11",
        ),
        ("", "12", "10", "", 0, "FAIL", "tokamak: 10 -> 12"),
        ("", "", "11", "", 0, "FAIL", "serve un riavvio"),
        ("", "", "10", "org.a\\norg.b\\n", 0, "FAIL", "Flatpak: 2"),
        (
            "!",
            "",
            "10",
            "",
            0,
            "WARN",
            "immagine di sistema: verifica",
        ),
        ("", "", "10", "", 1, "WARN", "Flatpak: verifica"),
        ("!", "", "10", "org.a\\n", 0, "FAIL", "Flatpak: 1"),
    ] {
        fixture.tool(
            "busctl",
            &format!(
                r#"#!/usr/bin/bash
offer() {{ [[ $1 != '!' ]] || exit 1; printf 's "%s"\n' "$1"; }}
case "$*" in
  *ListTargets) printf '%s\n' '{TARGETS}';;
  */t/machine*) printf 's "99"\n';;
  *GetVersion) printf 's "{installed}"\n';;
  */t/host*CheckNew) offer '{host}';;
  */t/component*CheckNew) offer '{component}';;
  *) exit 1;;
esac
"#
            ),
        );
        fixture.fake("flatpak", flatpak, code);
        let (status, text) = fixture.run();
        assert_eq!(status, expected, "{text}");
        assert!(text.contains(evidence), "{evidence}: {text}");
        assert!(!text.contains("99"), "containers are not covered: {text}");
        assert_no_arch_hints(&text);
    }
}

#[test]
fn arch_keeps_checkupdates() {
    let fixture = Fixture::new("arch", ARCH);
    assert!(fixture.run().1.contains("pacman-contrib"));
    for (output, code, expected) in [
        ("linux 1 -> 2\\n", 0, "FAIL"),
        ("", 2, "PASS"),
        ("", 1, "WARN"),
    ] {
        fixture.fake("checkupdates", output, code);
        assert_eq!(fixture.run().0, expected, "exit {code}");
    }
}
