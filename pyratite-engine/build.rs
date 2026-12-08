fn main() {
    // embed_migrations! cannot tell Cargo about SQL added or changed on disk.
    println!("cargo:rerun-if-changed=migrations/postgres");
    println!("cargo:rerun-if-changed=migrations/sqlite");
}
