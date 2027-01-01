// Exercises the Linux built-in scripts (catalog/checks, /usr/bin/bash).
#![cfg(target_os = "linux")]
//! Fixture tests for the built-in Linux checks whose PASS criteria follow the workstation
//! audit baseline (REQUIREMENTS §5 SEC-003/006/007/008-010, skill audit-postazione R1-R5).
//! Absolute system paths in each script are rewritten to fixture files and stub commands.

use serde_json::Value;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture {
    root: PathBuf,
}

/// Tests run in parallel threads: a process forked while another thread still has a script
/// open for writing inherits that descriptor, and exec of the script then fails with ETXTBSY
/// ("Text file busy"). Writing executables and spawning share this lock, so no fork happens
/// while an executable is being written.
static EXEC_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Fixture {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "baradwatchu-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("check")).unwrap();
        Self { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn write(&self, relative: &str, content: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn executable(&self, relative: &str, content: &str) {
        let _guard = EXEC_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.write(relative, content);
        fs::set_permissions(self.path(relative), fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// Install `scripts` (name, source) into check/ with every `from` path replaced.
    fn install(&self, scripts: &[(&str, &str)], replacements: &[(&str, PathBuf)]) {
        for (name, source) in scripts {
            let mut script = (*source).to_owned();
            for (from, to) in replacements {
                script = script.replace(from, &to.to_string_lossy());
            }
            self.executable(&format!("check/{name}"), &script);
        }
    }

    fn run(&self, env: &[(&str, &str)], parameters: Option<Value>) -> Value {
        let mut command = Command::new(self.path("check/check.sh"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = {
            let _guard = EXEC_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            command.spawn().unwrap()
        };
        let mut stdin = child.stdin.take().unwrap();
        if let Some(parameters) = parameters {
            let input = serde_json::json!({"requirementId": "REQ", "parameters": parameters});
            stdin.write_all(input.to_string().as_bytes()).unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "exit={:?} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&output.stdout)))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn summary(value: &Value) -> &str {
    value["summary"].as_str().unwrap()
}

fn bin(fixture: &Fixture, name: &str) -> (String, PathBuf) {
    (
        format!("/usr/bin/{name}"),
        fixture.path(&format!("bin/{name}")),
    )
}

// ---------------------------------------------------------------- REQ-007 screen lock

fn screen_lock_fixture() -> Fixture {
    let fixture = Fixture::new("req007");
    let replacements = [
        bin(&fixture, "kreadconfig6"),
        bin(&fixture, "pgrep"),
        bin(&fixture, "gsettings"),
        bin(&fixture, "pacman"),
        bin(&fixture, "dnf"),
    ];
    let replacements: Vec<(&str, PathBuf)> = replacements
        .iter()
        .map(|(a, b)| (a.as_str(), b.clone()))
        .collect();
    fixture.install(
        &[
            (
                "check.sh",
                include_str!("../../../catalog/checks/REQ-007/check.sh"),
            ),
            (
                "gnome.sh",
                include_str!("../../../catalog/checks/REQ-007/gnome.sh"),
            ),
            (
                "cinnamon.sh",
                include_str!("../../../catalog/checks/REQ-007/cinnamon.sh"),
            ),
            (
                "cutefish.sh",
                include_str!("../../../catalog/checks/REQ-007/cutefish.sh"),
            ),
        ],
        &replacements,
    );
    // Each key comes from KS_<Key>; unset keys return the --default value like kreadconfig6.
    fixture.executable(
        "bin/kreadconfig6",
        "#!/usr/bin/bash\nwhile (($#)); do case $1 in --key) key=$2; shift;; --default) def=$2; shift;; esac; shift; done\nvar=KS_$key\nprintf '%s\\n' \"${!var:-$def}\"\n",
    );
    // RUNNING is the only process found; GSettings keys come from GS_<key>, "-" as "_".
    fixture.executable(
        "bin/pgrep",
        "#!/usr/bin/bash\n[[ ${!#} == \"${RUNNING:-}\" ]]\n",
    );
    fixture.executable(
        "bin/gsettings",
        "#!/usr/bin/bash\nvar=GS_${3//-/_}\n[[ -n ${!var:-} ]] || exit 1\nprintf '%s\\n' \"${!var}\"\n",
    );
    fixture
}

const PLASMA: [(&str, &str); 3] = [
    ("XDG_CURRENT_DESKTOP", "KDE"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("WAYLAND_DISPLAY", "wayland-0"),
];

fn with_plasma<'a>(extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    PLASMA
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect()
}

#[test]
fn screen_lock_requires_five_minutes_and_immediate_password() {
    let fixture = screen_lock_fixture();
    let compliant = fixture.run(&with_plasma(&[("KS_LockGrace", "0")]), None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");

    // Plasma's default grace period (5 s) does not ask for the password immediately.
    let default_grace = fixture.run(&with_plasma(&[]), None);
    assert_eq!(default_grace["status"], "FAIL");
    assert!(summary(&default_grace).contains("grazia"));

    let long_timeout = fixture.run(
        &with_plasma(&[("KS_LockGrace", "0"), ("KS_Timeout", "15")]),
        None,
    );
    assert_eq!(long_timeout["status"], "FAIL");
    assert!(summary(&long_timeout).contains("15 minuti"));

    let disabled = fixture.run(
        &with_plasma(&[
            ("KS_Autolock", "false"),
            ("KS_Timeout", "0"),
            ("KS_LockGrace", "0"),
        ]),
        None,
    );
    assert_eq!(disabled["status"], "FAIL");
    assert!(summary(&disabled).contains("disattivato"));

    let no_resume = fixture.run(
        &with_plasma(&[("KS_LockGrace", "0"), ("KS_LockOnResume", "false")]),
        None,
    );
    assert_eq!(no_resume["status"], "FAIL");

    // Thresholds are parameters, not constants.
    let relaxed = fixture.run(
        &with_plasma(&[("KS_Timeout", "10")]),
        Some(serde_json::json!({"maxTimeoutMinutes": 10, "maxLockGraceSeconds": 5})),
    );
    assert_eq!(relaxed["status"], "PASS", "{relaxed}");
    let invalid = fixture.run(
        &with_plasma(&[]),
        Some(serde_json::json!({"maxTimeoutMinutes": 0})),
    );
    assert_eq!(invalid["status"], "ERROR");

    let x11 = fixture.run(&[("XDG_SESSION_TYPE", "x11")], None);
    assert_eq!(x11["status"], "NOT_APPLICABLE");
}

#[test]
fn gnome_screen_lock_follows_the_same_thresholds() {
    let fixture = screen_lock_fixture();
    let run = |changes: &[(&str, &str)], parameters: Option<Value>| {
        let mut env = vec![
            ("XDG_CURRENT_DESKTOP", "GNOME"),
            ("RUNNING", "gnome-shell"),
            ("GS_idle_delay", "uint32 300"),
            ("GS_lock_enabled", "true"),
            ("GS_lock_delay", "uint32 0"),
            ("GS_disable_lock_screen", "false"),
        ];
        env.extend_from_slice(changes);
        fixture.run(&env, parameters)
    };
    let compliant = run(&[], None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");
    // GNOME locks on X11 too; the scheduled audit has no desktop variables.
    assert_eq!(run(&[("XDG_SESSION_TYPE", "x11")], None)["status"], "PASS");
    assert_eq!(run(&[("XDG_CURRENT_DESKTOP", "")], None)["status"], "PASS");

    for (key, value, expected) in [
        ("GS_idle_delay", "uint32 0", "Mai"),
        ("GS_idle_delay", "uint32 900", "900 secondi"),
        ("GS_lock_enabled", "false", "disattivato"),
        ("GS_lock_delay", "uint32 30", "30 secondi"),
        ("GS_disable_lock_screen", "true", "vietato"),
        ("GS_ubuntu_lock_on_suspend", "false", "sospensione"),
    ] {
        let result = run(&[(key, value)], None);
        assert_eq!(result["status"], "FAIL", "{key}={value}: {result}");
        assert!(summary(&result).contains(expected), "{result}");
    }
    assert_eq!(run(&[("GS_idle_delay", "")], None)["status"], "WARN");
    let relaxed = run(
        &[
            ("GS_idle_delay", "uint32 600"),
            ("GS_lock_delay", "uint32 5"),
        ],
        Some(serde_json::json!({"maxTimeoutMinutes": 10, "maxLockGraceSeconds": 5})),
    );
    assert_eq!(relaxed["status"], "PASS", "{relaxed}");

    fs::remove_file(fixture.path("bin/gsettings")).unwrap();
    assert_eq!(run(&[], None)["status"], "WARN");
}

#[test]
fn cinnamon_screen_lock_follows_the_same_thresholds() {
    let fixture = screen_lock_fixture();
    // Answers only for org.cinnamon schemas: the org.gnome ones must not be read.
    fixture.executable(
        "bin/gsettings",
        "#!/usr/bin/bash\n[[ $2 == org.cinnamon.* ]] || exit 1\nvar=GS_${3//-/_}\n[[ -n ${!var:-} ]] || exit 1\nprintf '%s\\n' \"${!var}\"\n",
    );
    let run = |changes: &[(&str, &str)], parameters: Option<Value>| {
        let mut env = vec![
            ("XDG_CURRENT_DESKTOP", "X-Cinnamon"),
            ("XDG_SESSION_TYPE", "x11"),
            ("RUNNING", "cinnamon"),
            ("GS_idle_delay", "uint32 300"),
            ("GS_lock_enabled", "true"),
            ("GS_lock_delay", "uint32 0"),
            ("GS_lock_on_suspend", "true"),
            ("GS_disable_lock_screen", "false"),
            ("GS_custom_screensaver_command", "''"),
        ];
        env.extend_from_slice(changes);
        fixture.run(&env, parameters)
    };
    let compliant = run(&[], None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");
    // The scheduled audit has no desktop variables.
    let scheduled = run(
        &[("XDG_CURRENT_DESKTOP", ""), ("XDG_SESSION_TYPE", "")],
        None,
    );
    assert_eq!(scheduled["status"], "PASS", "{scheduled}");

    for (key, value, expected) in [
        ("GS_idle_delay", "uint32 0", "Mai"),
        ("GS_idle_delay", "uint32 900", "900 secondi"),
        ("GS_lock_enabled", "false", "disattivato"),
        ("GS_lock_delay", "uint32 30", "30 secondi"),
        ("GS_disable_lock_screen", "true", "vietato"),
        ("GS_lock_on_suspend", "false", "sospensione"),
    ] {
        let result = run(&[(key, value)], None);
        assert_eq!(result["status"], "FAIL", "{key}={value}: {result}");
        assert!(summary(&result).contains(expected), "{result}");
    }
    assert_eq!(run(&[("GS_idle_delay", "")], None)["status"], "WARN");
    assert_eq!(run(&[("GS_lock_on_suspend", "")], None)["status"], "WARN");
    // Only X11 honours an external locker.
    let custom = ("GS_custom_screensaver_command", "'xsecurelock'");
    assert_eq!(run(&[custom], None)["status"], "WARN");
    let wayland = run(&[custom, ("XDG_SESSION_TYPE", "wayland")], None);
    assert_eq!(wayland["status"], "PASS", "{wayland}");
    let relaxed = run(
        &[
            ("GS_idle_delay", "uint32 600"),
            ("GS_lock_delay", "uint32 5"),
        ],
        Some(serde_json::json!({"maxTimeoutMinutes": 10, "maxLockGraceSeconds": 5})),
    );
    assert_eq!(relaxed["status"], "PASS", "{relaxed}");

    fs::remove_file(fixture.path("bin/gsettings")).unwrap();
    assert_eq!(run(&[], None)["status"], "WARN");
}

#[test]
fn cutefish_screen_lock_follows_the_same_thresholds() {
    let fixture = screen_lock_fixture();
    let home = fixture.path("home");
    let config = home.join(".config/cutefish/services.conf");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    let run = |content: &str, parameters: Option<Value>| {
        fs::write(&config, content).unwrap();
        let env = [
            ("HOME", home.to_str().unwrap()),
            ("XDG_CURRENT_DESKTOP", "Cutefish"),
            ("XDG_SESSION_TYPE", "wayland"),
            ("RUNNING", "cutefish-compos"),
        ];
        fixture.run(&env, parameters)
    };
    let compliant = run("[Power]\nACScreenOff=300\nBatteryScreenOff=120\n", None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");

    for (content, expected) in [
        ("[Power]\nACScreenOff=-1\nBatteryScreenOff=120\n", "Mai"),
        (
            "[Power]\nACScreenOff=300\nBatteryScreenOff=1200\n",
            "batteria: inattività di 1200 secondi",
        ),
        // Cutefish defaults (AC 1200 s, battery 300 s); other groups are not read.
        ("", "rete elettrica: inattività di 1200 secondi"),
        ("[Other]\nACScreenOff=60\n", "1200 secondi"),
    ] {
        let result = run(content, None);
        assert_eq!(result["status"], "FAIL", "{content}: {result}");
        assert!(summary(&result).contains(expected), "{result}");
    }
    let unreadable = run("[Power]\nACScreenOff=a\"b\\\n", None);
    assert_eq!(unreadable["status"], "WARN", "{unreadable}");
    let relaxed = run(
        "[Power]\nACScreenOff=600\n",
        Some(serde_json::json!({"maxTimeoutMinutes": 10, "maxLockGraceSeconds": 0})),
    );
    assert_eq!(relaxed["status"], "PASS", "{relaxed}");

    // No file at all: Cutefish uses its defaults. The scheduled audit has no desktop variables.
    fs::remove_file(&config).unwrap();
    let scheduled = fixture.run(
        &[
            ("HOME", home.to_str().unwrap()),
            ("RUNNING", "cutefish-compos"),
        ],
        None,
    );
    assert_eq!(scheduled["status"], "FAIL", "{scheduled}");
}

#[test]
fn install_hints_match_the_package_manager() {
    let fixture = screen_lock_fixture();
    fs::remove_file(fixture.path("bin/kreadconfig6")).unwrap();
    let details = || fixture.run(&with_plasma(&[]), None)["details"].to_string();
    assert!(!details().contains("sudo"));
    fixture.executable("bin/dnf", "#!/usr/bin/bash\n");
    assert!(details().contains("dnf install kf6-kconfig"));
    fixture.executable("bin/pacman", "#!/usr/bin/bash\n");
    assert!(details().contains("pacman -S --needed kconfig"));

    let fixture = password_fixture();
    fs::remove_file(fixture.path("bin/chage")).unwrap();
    let details = || fixture.run(&[("USER", "alice")], None)["details"].to_string();
    assert!(!details().contains("sudo"));
    fixture.executable("bin/dnf", "#!/usr/bin/bash\n");
    assert!(details().contains("dnf install shadow-utils"));
    fixture.executable("bin/pacman", "#!/usr/bin/bash\n");
    assert!(details().contains("pacman -S --needed shadow"));
}

// ---------------------------------------------------------------- REQ-008 passwords

fn password_fixture() -> Fixture {
    let fixture = Fixture::new("req008");
    let chage = bin(&fixture, "chage");
    let pacman = bin(&fixture, "pacman");
    let dnf = bin(&fixture, "dnf");
    let replacements = vec![
        (chage.0.as_str(), chage.1.clone()),
        (pacman.0.as_str(), pacman.1.clone()),
        (dnf.0.as_str(), dnf.1.clone()),
        ("/etc/login.defs", fixture.path("login.defs")),
        (
            "/etc/security/pwquality.conf",
            fixture.path("pwquality.conf"),
        ),
        ("/etc/pam.d", fixture.path("pam.d")),
    ];
    fixture.install(
        &[(
            "check.sh",
            include_str!("../../../catalog/checks/REQ-008/check.sh"),
        )],
        &replacements,
    );
    fixture.executable(
        "bin/chage",
        "#!/usr/bin/bash\ncat <<OUT\nLast password change\t\t\t\t\t: Oct 01, 2026\nPassword expires\t\t\t\t\t: ${EXPIRES:-Nov 30, 2026}\nPassword inactive\t\t\t\t\t: never\nAccount expires\t\t\t\t\t\t: never\nMinimum number of days between password change\t\t: 1\nMaximum number of days between password change\t\t: ${MAX_DAYS:-60}\nNumber of days of warning before password expires\t: ${WARN_DAYS:-10}\nOUT\n",
    );
    fixture.write(
        "login.defs",
        "PASS_MAX_DAYS\t60\nPASS_MIN_DAYS\t1\nPASS_WARN_AGE\t10\n",
    );
    fixture.write(
        "pwquality.conf",
        "# comment\nminlen = 14\nminclass = 4\nucredit = -1\nlcredit = -1\ndcredit = -1\nocredit = -1\n",
    );
    fixture.write(
        "pam.d/system-auth",
        "password required pam_pwquality.so retry=3\npassword required pam_unix.so\n",
    );
    fixture
}

#[test]
fn password_policy_follows_age_warning_length_classes_and_credits() {
    let fixture = password_fixture();
    let user = [("USER", "alice")];
    let compliant = fixture.run(&user, None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");

    let never = fixture.run(
        &[
            ("USER", "alice"),
            ("MAX_DAYS", "99999"),
            ("EXPIRES", "never"),
        ],
        None,
    );
    assert_eq!(never["status"], "FAIL");
    assert!(summary(&never).contains("scadenza"));

    let short_warning = fixture.run(&[("USER", "alice"), ("WARN_DAYS", "7")], None);
    assert_eq!(short_warning["status"], "FAIL");
    assert!(summary(&short_warning).contains("preavviso"));

    fixture.write(
        "pwquality.conf",
        "minlen = 14\nminclass = 4\nucredit = 0\nlcredit = -1\ndcredit = -1\nocredit = -1\n",
    );
    let weak_credit = fixture.run(&user, None);
    assert_eq!(weak_credit["status"], "FAIL");
    assert!(summary(&weak_credit).contains("ucredit=0"));
    let credits_off = fixture.run(
        &user,
        Some(serde_json::json!({"requireCharacterCredits": false})),
    );
    assert_eq!(credits_off["status"], "PASS", "{credits_off}");

    fixture.write("pwquality.conf", "minlen = 8\n");
    let short = fixture.run(&user, None);
    assert_eq!(short["status"], "FAIL");
    assert!(summary(&short).contains("minlen=8"));

    fixture.write(
        "pwquality.conf",
        "minlen = 14\nminclass = 4\nucredit = -1\nlcredit = -1\ndcredit = -1\nocredit = -1\n",
    );
    fixture.write("login.defs", "PASS_MAX_DAYS\t99999\n");
    let defs = fixture.run(&user, None);
    assert_eq!(defs["status"], "FAIL");
    assert!(summary(&defs).contains("PASS_MAX_DAYS=99999"));

    fixture.write("login.defs", "PASS_MAX_DAYS\t60\n");
    fixture.write(
        "pam.d/system-auth",
        "#password required pam_pwquality.so\npassword required pam_unix.so\n",
    );
    let no_pam = fixture.run(&user, None);
    assert_eq!(
        no_pam["status"], "WARN",
        "commented PAM line must not count: {no_pam}"
    );

    let invalid = fixture.run(&user, Some(serde_json::json!({"minimumLength": -3})));
    assert_eq!(invalid["status"], "ERROR");
    let anonymous = fixture.run(&[], None);
    assert_eq!(anonymous["status"], "WARN");
}

// ---------------------------------------------------------------- REQ-002 antivirus

fn antivirus_fixture() -> Fixture {
    let fixture = Fixture::new("req002");
    let clamd = bin(&fixture, "clamd");
    let clamscan = bin(&fixture, "clamscan");
    let systemctl = bin(&fixture, "systemctl");
    let replacements = vec![
        (clamd.0.as_str(), clamd.1.clone()),
        ("/usr/sbin/clamd", fixture.path("missing-sbin-clamd")),
        (clamscan.0.as_str(), clamscan.1.clone()),
        (systemctl.0.as_str(), systemctl.1.clone()),
        ("/etc/clamav/clamd.conf", fixture.path("clamd.conf")),
        ("/etc/clamd.d/scan.conf", fixture.path("missing-scan.conf")),
        ("/etc/clamd.conf", fixture.path("missing-clamd.conf")),
        ("/var/lib/clamav", fixture.path("clamav")),
    ];
    fixture.install(
        &[(
            "check.sh",
            include_str!("../../../catalog/checks/REQ-002/providers/clamav.sh"),
        )],
        &replacements,
    );
    fixture.executable("bin/clamd", "#!/usr/bin/bash\n");
    // INACTIVE lists units reported inactive; "unknown" simulates an unreachable systemd.
    fixture.executable(
        "bin/systemctl",
        "#!/usr/bin/bash\nif [[ ${SYSTEMD:-ok} == unknown ]]; then echo 'Failed to connect to bus'; exit 1; fi\ncase \" ${INACTIVE:-} \" in *\" $2 \"*) echo inactive; exit 3;; esac\ncase \" ${ACTIVE:-} \" in *\" $2 \"*) echo active; exit 0;; esac\ncase $2 in clamav-daemon.service|clamav-freshclam.service|clamav-clamonacc.service) echo active; exit 0;; esac\necho inactive; exit 3\n",
    );
    fixture.write(
        "clamd.conf",
        "OnAccessPrevention yes\nOnAccessIncludePath /home\n",
    );
    fixture.write("clamav/daily.cld", "signatures");
    fixture
}

#[test]
fn antivirus_requires_all_services_prevention_and_fresh_signatures() {
    let fixture = antivirus_fixture();
    let compliant = fixture.run(&[], None);
    assert_eq!(compliant["status"], "PASS", "{compliant}");

    let no_onaccess = fixture.run(
        &[("INACTIVE", "clamav-clamonacc.service clamonacc.service")],
        None,
    );
    assert_eq!(no_onaccess["status"], "FAIL", "{no_onaccess}");
    assert!(summary(&no_onaccess).contains("clamonacc"));

    let no_updater = fixture.run(
        &[("INACTIVE", "clamav-freshclam.service freshclam.service")],
        None,
    );
    assert_eq!(no_updater["status"], "FAIL");

    // Fedora unit names, with the signature update run by a timer.
    let fedora = fixture.run(
        &[
            ("INACTIVE", "clamav-daemon.service clamav-freshclam.service"),
            ("ACTIVE", "clamd@scan.service clamav-freshclam-once.timer"),
        ],
        None,
    );
    assert_eq!(fedora["status"], "PASS", "{fedora}");

    let unknown = fixture.run(&[("SYSTEMD", "unknown")], None);
    assert_eq!(unknown["status"], "WARN");

    fixture.write(
        "clamd.conf",
        "OnAccessPrevention no\nOnAccessIncludePath /home\n",
    );
    let no_prevention = fixture.run(&[], None);
    assert_eq!(no_prevention["status"], "FAIL");
    assert!(summary(&no_prevention).contains("OnAccessPrevention=no"));

    fixture.write(
        "clamd.conf",
        "OnAccessPrevention yes\nOnAccessIncludePath /home\n",
    );
    let old = SystemTime::now() - std::time::Duration::from_secs(10 * 86400);
    let file = fs::File::options()
        .write(true)
        .open(fixture.path("clamav/daily.cld"))
        .unwrap();
    file.set_modified(old).unwrap();
    let stale = fixture.run(&[], None);
    assert_eq!(stale["status"], "FAIL");
    assert!(summary(&stale).contains("10 giorni"));

    fs::remove_file(fixture.path("bin/clamd")).unwrap();
    let missing = fixture.run(&[], None);
    assert_eq!(missing["status"], "FAIL");
    assert!(summary(&missing).contains("non risulta installato"));
    // Fedora: the clamav package has the command-line scanner only.
    fixture.executable("bin/clamscan", "#!/usr/bin/bash\n");
    let no_engine = fixture.run(&[], None);
    assert_eq!(no_engine["status"], "FAIL");
    assert!(summary(&no_engine).contains("senza il motore clamd"));
}

// ---------------------------------------------------------------- REQ-006 encryption

/// One REQ-006 provider with stub tools. Like the real findmnt, the stub exits 1 without output
/// when no mount matches; FINDMNT=error simulates a real failure.
fn encryption_fixture(provider: &str) -> Fixture {
    let fixture = Fixture::new(&format!("req006-{provider}"));
    let source = match provider {
        "luks" => include_str!("../../../catalog/checks/REQ-006/providers/luks.sh"),
        "ecryptfs" => include_str!("../../../catalog/checks/REQ-006/providers/ecryptfs.sh"),
        _ => include_str!("../../../catalog/checks/REQ-006/providers/cryfs.sh"),
    };
    let tools = ["lsblk", "findmnt", "cryfs"].map(|name| bin(&fixture, name));
    let replacements: Vec<(&str, PathBuf)> = tools
        .iter()
        .map(|(from, to)| (from.as_str(), to.clone()))
        .collect();
    fixture.install(&[("check.sh", source)], &replacements);
    fixture.executable(
        "bin/lsblk",
        "#!/usr/bin/bash\nprintf '%b' \"${LSBLK_TYPES:-disk\\npart\\n}\"\n",
    );
    fixture.executable(
        "bin/findmnt",
        "#!/usr/bin/bash\nif [[ ${FINDMNT:-} == error ]]; then echo 'findmnt: cannot read' >&2; exit 1; fi\ncase \"$*\" in *'-t ecryptfs'*) out=${ECRYPTFS:-};; *'-t fuse.cryfs'*) out=${CRYFS:-};; esac\n[[ -n ${out:-} ]] || exit 1\nprintf '%b' \"$out\"\n",
    );
    fixture
}

#[test]
fn encryption_luks_provider_needs_an_active_crypt_device() {
    let fixture = encryption_fixture("luks");
    let active = fixture.run(&[("LSBLK_TYPES", "disk\\npart\\ncrypt\\n")], None);
    assert_eq!(active["status"], "PASS", "{active}");
    assert_eq!(fixture.run(&[], None)["status"], "FAIL");
    fs::remove_file(fixture.path("bin/lsblk")).unwrap();
    assert_eq!(fixture.run(&[], None)["status"], "WARN");
}

#[test]
fn encryption_mount_providers_tell_no_mount_from_an_unreadable_state() {
    for (provider, variable) in [("ecryptfs", "ECRYPTFS"), ("cryfs", "CRYFS")] {
        let fixture = encryption_fixture(provider);
        let mounted = fixture.run(&[(variable, "/home/alice\\n")], None);
        assert_eq!(mounted["status"], "PASS", "{mounted}");
        let none = fixture.run(&[], None);
        assert_eq!(none["status"], "FAIL", "{none}");
        let broken = fixture.run(&[("FINDMNT", "error")], None);
        assert_eq!(broken["status"], "WARN", "{broken}");
        fs::remove_file(fixture.path("bin/findmnt")).unwrap();
        assert_eq!(fixture.run(&[], None)["status"], "WARN");
    }
}

#[test]
fn encryption_ecryptfs_provider_reports_whether_the_home_is_covered() {
    let fixture = encryption_fixture("ecryptfs");
    for (mount, expected) in [
        ("/home/alice\\n", "Home utente cifrata=yes"),
        ("/srv/data\\n", "Home utente cifrata=no"),
    ] {
        let result = fixture.run(&[("HOME", "/home/alice"), ("ECRYPTFS", mount)], None);
        assert_eq!(result["details"][1], expected, "{result}");
    }
}

// ------------------------------------------- REQ-002 provider Bitdefender GravityZone (Linux)

/// GravityZone provider with stub `systemctl` and a fake BEST install. Stub knobs: UNITS
/// ("unit:state" list), ACTIVE / FAILED unit lists, SYSTEMD=unknown, AM (on-access value),
/// AGE (days since last update), BDOUT=garbage (unrecognised output).
fn gravityzone_fixture() -> Fixture {
    let fixture = Fixture::new("req002-gz");
    let systemctl = bin(&fixture, "systemctl");
    fixture.install(
        &[(
            "check.sh",
            include_str!("../../../catalog/checks/REQ-002/providers/bitdefender-gravityzone.sh"),
        )],
        &[
            (systemctl.0.as_str(), systemctl.1.clone()),
            (
                "/opt/BitDefender/bin/bduitool",
                fixture.path("missing/bduitool"),
            ),
        ],
    );
    fixture.executable(
        "bin/systemctl",
        r#"#!/usr/bin/bash
case $1 in
  list-unit-files)
    if [[ ${SYSTEMD:-ok} == unknown ]]; then echo 'Failed to connect to bus'; exit 1; fi
    for unit in ${UNITS-bdsec.service:enabled bdsec-daemon.service:enabled bdsec-minidump.service:static}; do
      echo "${unit%%:*} ${unit##*:} enabled"
    done ;;
  is-active)
    case " ${ACTIVE-bdsec.service bdsec-daemon.service} " in *" $2 "*) echo active; exit 0;; esac
    case " ${FAILED:-} " in *" $2 "*) echo failed; exit 3;; esac
    echo inactive; exit 3 ;;
esac
"#,
    );
    fixture.executable(
        "gz/bin/bduitool",
        r#"#!/usr/bin/bash
[[ $1 == get && $2 == ps ]] || exit 2
if [[ ${BDOUT:-} == garbage ]]; then echo 'unexpected output'; exit 0; fi
echo "Product version: 7.9.1"
echo "Antimalware status: ${AM:-On}"
echo "Last update: $(/usr/bin/date -d "-${AGE:-0} days" '+%Y-%m-%d %H:%M:%S')"
echo "Company: abc123"
"#,
    );
    fs::create_dir_all(fixture.path("gz/var/log")).unwrap();
    fixture.write("gz/etc/manifest.json", r#"{"version":"7.9.1"}"#);
    fixture
}

fn gz_parameters(fixture: &Fixture, extra: Value) -> Option<Value> {
    let mut parameters = serde_json::json!({
        "installDir": fixture.path("gz").to_string_lossy(),
        "maxSignatureAgeDays": 3,
        "expectedCompanyId": ""
    });
    for (key, value) in extra.as_object().unwrap() {
        parameters[key] = value.clone();
    }
    Some(parameters)
}

#[test]
fn gravityzone_provider_requires_services_on_access_and_fresh_signatures() {
    let fixture = gravityzone_fixture();
    let run = |env: &[(&str, &str)], extra: Value| fixture.run(env, gz_parameters(&fixture, extra));
    let none = serde_json::json!({});

    let compliant = run(&[], none.clone());
    assert_eq!(compliant["status"], "PASS", "{compliant}");
    assert!(compliant["details"].to_string().contains("7.9.1"));

    let absent = fixture.run(
        &[],
        Some(serde_json::json!({"installDir": "/nonexistent-bitdefender"})),
    );
    assert_eq!(absent["status"], "FAIL", "{absent}");
    assert!(summary(&absent).contains("non risulta installato"));

    let main_off = run(&[("ACTIVE", "bdsec-daemon.service")], none.clone());
    assert_eq!(main_off["status"], "FAIL", "{main_off}");
    assert!(summary(&main_off).contains("bdsec.service"));

    let disabled = run(&[("UNITS", "bdsec.service:disabled")], none.clone());
    assert_eq!(disabled["status"], "FAIL", "{disabled}");

    let all_off = run(&[("ACTIVE", "")], none.clone());
    assert_eq!(all_off["status"], "FAIL");
    assert!(summary(&all_off).contains("nessun servizio bdsec* attivo"));

    let no_units = run(&[("UNITS", "")], none.clone());
    assert_eq!(no_units["status"], "FAIL");

    let crashed = run(
        &[
            ("FAILED", "bdsec-epagng.service"),
            (
                "UNITS",
                "bdsec.service:enabled bdsec-epagng.service:enabled",
            ),
        ],
        none.clone(),
    );
    assert_eq!(crashed["status"], "FAIL", "{crashed}");
    assert!(summary(&crashed).contains("in errore"));

    let on_access_off = run(&[("AM", "Off")], none.clone());
    assert_eq!(on_access_off["status"], "FAIL");
    assert!(summary(&on_access_off).contains("on-access"));

    let stale = run(&[("AGE", "10")], none.clone());
    assert_eq!(stale["status"], "FAIL");
    assert!(summary(&stale).contains("10 giorni"));
    assert_eq!(
        run(
            &[("AGE", "10")],
            serde_json::json!({"maxSignatureAgeDays": 30})
        )["status"],
        "PASS"
    );
}

#[test]
fn gravityzone_provider_never_passes_what_it_cannot_observe() {
    let fixture = gravityzone_fixture();
    let run = |env: &[(&str, &str)], extra: Value| fixture.run(env, gz_parameters(&fixture, extra));
    let none = serde_json::json!({});

    let systemd = run(&[("SYSTEMD", "unknown")], none.clone());
    assert_eq!(systemd["status"], "WARN", "{systemd}");

    let garbage = run(&[("BDOUT", "garbage")], none.clone());
    assert_eq!(garbage["status"], "WARN", "{garbage}");

    // Matching company found in the product status; an unknown one is not verifiable.
    assert_eq!(
        run(&[], serde_json::json!({"expectedCompanyId": "abc123"}))["status"],
        "PASS"
    );
    let other = run(&[], serde_json::json!({"expectedCompanyId": "zzz999"}));
    assert_eq!(other["status"], "WARN");
    assert!(summary(&other).contains("zzz999"));

    let invalid = run(&[], serde_json::json!({"maxSignatureAgeDays": -1}));
    assert_eq!(invalid["status"], "ERROR");

    // bduitool needs root (it writes its own log): without a writable log folder the product
    // status is not read and the result is at most WARN.
    fs::remove_dir_all(fixture.path("gz/var/log")).unwrap();
    let unprivileged = run(&[], none.clone());
    assert_eq!(unprivileged["status"], "WARN", "{unprivileged}");
    assert!(summary(&unprivileged).contains("root"));
    let unprivileged_off = run(&[("ACTIVE", "")], none);
    assert_eq!(unprivileged_off["status"], "FAIL");
}

// ---------------------------------------------------------------- REQ-009 secure boot

#[test]
fn secure_boot_absent_is_a_failure_and_unreadable_is_a_warning() {
    const GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
    let fixture = Fixture::new("secure-boot");
    fixture.executable(
        "bin/systemd-analyze",
        "#!/usr/bin/bash\nprintf 'partial\\n-firmware\\n-driver\\n+system\\n'\nexit 19\n",
    );
    let (analyze, analyze_stub) = bin(&fixture, "systemd-analyze");
    fixture.install(
        &[(
            "check.sh",
            include_str!("../../../catalog/checks/REQ-009/check.sh"),
        )],
        &[
            ("/sys/firmware", fixture.path("firmware")),
            (&analyze, analyze_stub),
        ],
    );
    let variable = |name: &str, value: u8| {
        fs::write(
            fixture.path(&format!("firmware/efi/efivars/{name}-{GUID}")),
            [6, 0, 0, 0, value],
        )
        .unwrap();
    };

    // No firmware information at all: unknown.
    assert_eq!(fixture.run(&[], None)["status"], "WARN");

    // Legacy BIOS boot: the kernel exposes no efi directory.
    fs::create_dir_all(fixture.path("firmware")).unwrap();
    let legacy = fixture.run(&[], None);
    assert_eq!(legacy["status"], "FAIL", "{legacy}");
    assert!(summary(&legacy).contains("BIOS legacy"));
    assert!(legacy["details"]
        .to_string()
        .contains("TPM2: non utilizzabile"));

    // UEFI boot with efivars not mounted: unknown.
    fs::create_dir_all(fixture.path("firmware/efi/efivars")).unwrap();
    assert_eq!(fixture.run(&[], None)["status"], "WARN");

    // UEFI firmware that lists variables but has no SecureBoot one.
    variable("BootOrder", 0);
    let unsupported = fixture.run(&[], None);
    assert_eq!(unsupported["status"], "FAIL", "{unsupported}");

    variable("SecureBoot", 0);
    variable("SetupMode", 0);
    assert_eq!(fixture.run(&[], None)["status"], "FAIL");
    variable("SecureBoot", 1);
    assert_eq!(fixture.run(&[], None)["status"], "PASS");
    variable("SetupMode", 1);
    assert_eq!(fixture.run(&[], None)["status"], "FAIL");
}
