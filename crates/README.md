# crates

## Overview

The two members of the Cargo workspace. `hasher-cli` depends on `hasher`, `clap` and `rayon`; `hasher` depends on nothing.

## Subdirectories & Boundaries

- hasher: [./hasher/README.md](./hasher/README.md) - Library crate with the hashing API and algorithm implementations.
- hasher-cli: [./hasher-cli/README.md](./hasher-cli/README.md) - Binary crate that builds the `hasher` command-line tool on top of the library.
