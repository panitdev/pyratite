//! The mode of the files a SQLite build creates. A umask belongs to the whole
//! process, so each case runs in a child process started under its own.
#![cfg(all(feature = "sqlite", unix))]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pyratite_engine::{Engine, EngineConfig, PepperConfig};

const CHILD_DB: &str = "PYRATITE_TEST_FILE_MODE_DB";

/// The database file and the `-wal` and `-shm` files beside it.
fn files(db: &Path) -> [PathBuf; 3] {
    ["", "-wal", "-shm"].map(|suffix| {
        let mut file = db.as_os_str().to_owned();
        file.push(suffix);
        file.into()
    })
}

/// Opens the database in a child process under `umask` and returns the modes
/// of the three files while it is open.
fn modes_under(umask: &str, db: &Path) -> String {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "umask {umask} && exec \"$0\" --exact child_reports_modes --ignored --nocapture"
        ))
        .arg(std::env::current_exe().unwrap())
        .env(CHILD_DB, db)
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    let (_, modes) = stdout.split_once("modes: ").expect("the child ran");
    modes.lines().next().unwrap().to_owned()
}

/// Not a test of its own: [`modes_under`] runs it, with [`CHILD_DB`] set.
#[tokio::test]
#[ignore = "run by the other tests in a child process"]
async fn child_reports_modes() {
    let Some(db) = std::env::var_os(CHILD_DB).map(PathBuf::from) else {
        return;
    };
    let database_url = match db.to_str() {
        Some(path) => format!("sqlite://{path}"),
        None => {
            use std::os::unix::ffi::OsStrExt;
            std::env::set_current_dir(db.parent().unwrap()).unwrap();
            let name = db.file_name().unwrap().as_bytes();
            let encoded = percent_encoding::percent_encode(name, percent_encoding::NON_ALPHANUMERIC);
            format!("sqlite:file:{encoded}")
        }
    };
    let engine = Engine::new(EngineConfig {
        database_url: database_url.into(),
        pepper: PepperConfig {
            current_version: 1,
            peppers: [(1, "file-mode-test-pepper".to_owned().into())].into(),
        },
        session_ttl: Duration::from_secs(3600),
    })
    .await
    .unwrap();
    engine.run_migrations().await.unwrap();
    // A pooled connection, held by the pool, keeps the companions in place.
    engine.list_directories().await.unwrap();
    let modes = files(&db)
        .map(|file| format!("{:o}", file.metadata().unwrap().permissions().mode() & 0o777));
    println!("modes: {}", modes.join(" "));
}

fn temp_db() -> PathBuf {
    std::env::temp_dir().join(format!("pyratite-mode-{}.db", uuid::Uuid::new_v4().simple()))
}

fn remove(db: &Path) {
    for file in files(db) {
        let _ = std::fs::remove_file(file);
    }
}

#[test]
fn new_database_files_belong_to_their_owner_only() {
    for umask in ["000", "022", "077"] {
        let db = temp_db();
        assert_eq!(modes_under(umask, &db), "600 600 600", "umask {umask}");
        remove(&db);
    }
}

#[test]
fn an_existing_database_keeps_its_mode() {
    let db = temp_db();
    std::fs::write(&db, []).unwrap();
    std::fs::set_permissions(&db, PermissionsExt::from_mode(0o640)).unwrap();
    assert_eq!(modes_under("022", &db), "640 640 640");
    remove(&db);
}

#[cfg(target_os = "linux")]
#[test]
fn uri_preserves_non_utf8_filename_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let dir = temp_db();
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join(std::ffi::OsStr::from_bytes(b"test\xff.db"));
    assert_eq!(modes_under("022", &db), "600 600 600");
    remove(&db);
    // No stray file with a Unicode replacement character.
    std::fs::remove_dir(dir).unwrap();
}
