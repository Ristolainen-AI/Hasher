# hasher-cli

## Overview

The `hasher-cli` crate builds the `hasher` binary. It depends on the sibling `hasher` library crate, on `clap` for command-line parsing, and on `rayon` for the thread pool behind `--jobs`.

## Subdirectories & Boundaries

- src: [./src/README.md](./src/README.md) - Command-line grammar, output and error line formats, and exit statuses of the `hasher` binary.
- tests: integration tests only (`cli.rs`); no contract file.
