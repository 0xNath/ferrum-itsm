#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn migration_filenames(dir: &Path) -> BTreeSet<String> {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read migrations directory {}: {e}", dir.display()));
    let mut names = BTreeSet::new();
    for entry in entries {
        let entry = entry.expect("failed to read directory entry");
        let path = entry.path();
        assert!(
            path.is_file(),
            "unexpected non-file entry in migrations dir: {}",
            path.display()
        );
        let name = entry
            .file_name()
            .into_string()
            .expect("migration filename must be valid UTF-8");
        assert!(
            name.ends_with(".sql"),
            "unexpected non-SQL migration file: {name}"
        );
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        assert!(
            !content.trim().is_empty(),
            "migration file must not be empty: {}",
            path.display()
        );
        assert!(
            names.insert(name.clone()),
            "duplicate migration filename: {name}"
        );
    }
    names
}

#[test]
fn sqlite_and_postgres_migrations_have_exact_filename_parity() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sqlite_dir = manifest_dir.join("migrations/sqlite");
    let postgres_dir = manifest_dir.join("migrations/postgres");

    let sqlite_files = migration_filenames(&sqlite_dir);
    let postgres_files = migration_filenames(&postgres_dir);

    assert!(
        !sqlite_files.is_empty(),
        "expected at least one SQLite migration"
    );

    let only_in_sqlite: Vec<_> = sqlite_files.difference(&postgres_files).collect();
    let only_in_postgres: Vec<_> = postgres_files.difference(&sqlite_files).collect();

    assert!(
        only_in_sqlite.is_empty() && only_in_postgres.is_empty(),
        "SQLite and PostgreSQL migrations diverged!\nOnly in sqlite: {only_in_sqlite:?}\nOnly in postgres: {only_in_postgres:?}"
    );

    // Ensure sequential 4-digit prefix numbering starting at 0001.
    for (idx, name) in sqlite_files.iter().enumerate() {
        let expected_prefix = format!("{:04}_", idx + 1);
        assert!(
            name.starts_with(&expected_prefix),
            "expected migration {} to start with {expected_prefix}",
            name
        );
    }
}
