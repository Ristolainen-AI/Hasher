//! The man pages in `crates/hasher-cli/man/`, generated from the clap
//! definitions with `clap_mangen`, a dev-dependency: `man_pages_are_current`
//! checks the committed files and `regenerate_man_pages` rewrites them.

use crate::cli::Cli;
use clap::CommandFactory;
use std::{fs, path::PathBuf};

/// The command that rewrites the pages.
const REGENERATE: &str = "cargo test --locked -p hasher-cli regenerate_man_pages -- --ignored";

/// The directory that holds the committed pages.
fn man_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("man")
}

/// Renders `hasher.1` and one page per visible subcommand, as
/// `clap_mangen::generate_to` would name them, without a date, so the files
/// are reproducible; the header carries the crate version.
fn render_pages() -> Vec<(String, Vec<u8>)> {
    fn render(command: clap::Command, pages: &mut Vec<(String, Vec<u8>)>) {
        let source = format!("hasher {}", env!("CARGO_PKG_VERSION"));
        let man = clap_mangen::Man::new(command.clone()).source(source.clone());
        let mut bytes = Vec::new();
        man.render(&mut bytes).expect("rendering to a Vec");
        // clap_mangen writes the empty date as nothing, so `man` would read
        // the source as the date; write it as an empty quoted argument.
        let text = String::from_utf8(bytes).expect("roff output is UTF-8");
        let unquoted = format!(" 1  \"{source}\" \n");
        assert_eq!(text.matches(&unquoted).count(), 1, "{text}");
        let text = text.replacen(&unquoted, &format!(" 1 \"\" \"{source}\"\n"), 1);
        pages.push((man.get_filename(), text.into_bytes()));
        for subcommand in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            render(subcommand.clone(), pages);
        }
    }
    let mut command = Cli::command().disable_help_subcommand(true);
    command.build();
    let mut pages = Vec::new();
    render(command, &mut pages);
    pages
}

/// The `.1` files in the man directory, sorted.
fn committed_pages() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(man_dir())
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".1"))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[test]
fn man_pages_are_current() {
    let pages = render_pages();
    let mut expected: Vec<String> = pages.iter().map(|(name, _)| name.clone()).collect();
    expected.sort();
    for name in committed_pages() {
        assert!(
            expected.contains(&name),
            "man/{name} is not generated from the clap definitions; delete it and run {REGENERATE}"
        );
    }
    for (name, bytes) in &pages {
        let committed = fs::read(man_dir().join(name)).unwrap_or_default();
        assert!(
            committed == *bytes,
            "man/{name} is missing or out of date; run {REGENERATE}"
        );
    }
}

#[test]
#[ignore = "writes crates/hasher-cli/man/; run it to regenerate the man pages"]
fn regenerate_man_pages() {
    let dir = man_dir();
    fs::create_dir_all(&dir).unwrap();
    for name in committed_pages() {
        fs::remove_file(dir.join(name)).unwrap();
    }
    for (name, bytes) in render_pages() {
        fs::write(dir.join(name), bytes).unwrap();
    }
}
