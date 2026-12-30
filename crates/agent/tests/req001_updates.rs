// REQ-001 on Linux: distribution selection and the pacman/dnf scripts, with fake tools.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

const SCRIPTS: [(&str, &str); 3] = [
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

    let debian = Fixture::new("debian", "ID=debian\n");
    let (status, text) = debian.run();
    assert_eq!(status, "WARN");
    assert!(text.contains("Distribuzione rilevata: debian"), "{text}");
    assert_no_arch_hints(&text);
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
