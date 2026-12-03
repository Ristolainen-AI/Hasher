# Publishing

How Hasher can reach users beyond the GitHub release: crates.io, Homebrew, winget, Scoop, the Linux package formats and the distribution repositories. This is a research document, checked on 2026-12-02. Set up so far: the first row of the table below, crates.io (both crates are published), and the Homebrew tap (configured in `dist-workspace.toml`; the first formula is pushed by release 0.4.1). Statements that could not be confirmed from a primary source are listed under [Not verified](#not-verified), and each of them should be tested before it is relied on.

## Where things stand

A version tag runs `.github/workflows/release.yml`, which dist 0.34.0 generates from `dist-workspace.toml`. It builds six targets and creates a GitHub release with `hasher-cli-<target>.tar.xz` or `.zip`, a `.sha256` beside each archive, and the shell and PowerShell installers. No job publishes anywhere else.

Both crates are at 0.4.1 under the MIT licence. Their manifests have what crates.io requires: `description`, `license` and `repository`, and `hasher-cli` declares its dependency as `hasher = { package = "hasher-lib", path = "../hasher", version = "0.4.1", ... }`, the form crates.io needs (a dependency with only a `path` is refused). `cargo package -p hasher-lib` succeeds today: 75 files, 206 KiB compressed, well under the 10 MB limit, and the packaged crate compiles.

## Summary

| Channel | What the user types | Set-up | Per release | Verdict |
|---|---|---|---|---|
| GitHub release, installers | `curl ... \| sh`, `irm ... \| iex` | done | automatic | in place |
| crates.io | `cargo install hasher-cli` | one manual publish | automatic after that | first: library and CLI |
| cargo-binstall | `cargo binstall hasher-cli` | none after crates.io, perhaps one metadata table | none | free with crates.io |
| Homebrew tap | `brew install ristolainen-ai/tap/hasher` | a tap repository, a token, three config lines | automatic (dist) | second: CLI |
| homebrew-core | `brew install hasher` | pull request | pull request or bot | not eligible yet |
| winget | `winget install RistolainenAI.Hasher` | one manual pull request | automatable | after the three priorities |
| Scoop, own bucket | `scoop install <bucket>/hasher` | a bucket repository | automatic (checkver) | cheap, optional |
| `.deb` and `.rpm` of the CLI on the release | `sudo apt install ./hasher_…deb` | metadata and a CI job | automatic | third: CLI |
| Library packages for Debian and Fedora | `apt install librust-hasher-lib-dev` | `debcargo`, `rust2rpm`, somewhere to host them | per release | third: library |
| apt and dnf repositories | `apt install hasher` | hosting, a signing key | automatic | later, if asked for |
| AUR | `yay -S hasher-bin` | an AUR account, a PKGBUILD | automatable | third: CLI, cheap |
| nixpkgs | `nix-shell -p hasher` | pull request | bot | optional |
| Debian, Fedora, Alpine official | `apt install hasher` | months, per-crate packaging | distro maintainers | wait for a packager |
| Chocolatey, Snap, Flatpak, npm | | | | not recommended |

## Every published binary has every feature

The rule: a binary we publish, whether in a release archive, a Homebrew formula, a winget or Scoop manifest or a Linux package, is built with every Cargo feature. Today that means all 51 algorithms and the `simd` back ends.

- **The release archives.** `dist-workspace.toml` sets `all-features = true`, so dist runs `cargo build --profile dist --target <target> --all-features --workspace`. The defaults would give the same binary today (`hasher-cli` depends on the library with `features = ["all"]` and has `simd` in its own default features), but the setting keeps the rule true when a feature is added that is not a default. `release-smoke.yml` runs every archive with `hash --simd`, which is a usage error in a build without `simd`.
- **Packages made from those archives** (the Homebrew tap formula, winget, Scoop, `hasher-bin` on the AUR) inherit this and need nothing.
- **Packages built by their own cargo command** (the `.deb` and `.rpm` jobs, a homebrew-core formula, an AUR source package, Nix) must pass `--all-features` themselves. The recipes below do.

## Two naming problems to settle first

**The crate name `hasher` is taken on crates.io.** An unrelated crate ("Package hasher provides a Hasher trait", version 0.1.4, last updated 2021-12-06, about 536,000 downloads, 4 reverse dependencies) owns it. `hasher-cli` is free. Since `hasher-cli` cannot be published until its dependency is on crates.io, the library needed another package name. This is decided: the library package is `hasher-lib`, which was free on 2026-12-02.

The rename leaves the code alone, because a Cargo package name and its library name are separate. The manifests now say:

```toml
# crates/hasher/Cargo.toml
[package]
name = "hasher-lib"         # the name on crates.io and docs.rs

[lib]
name = "hasher"             # `use hasher::...` stays as it is

# crates/hasher-cli/Cargo.toml
[dependencies]
hasher = { package = "hasher-lib", path = "../hasher", version = "0.4.1", features = ["all"] }
```

The CLI's `simd = ["hasher/simd"]` keeps working, because it names the dependency key. Every cargo package selector for the library in `AGENTS.md`, `ci.yml`, the scripts and the guides was changed to `-p hasher-lib`, and the `cargo tree` check in CI was changed to expect `hasher-lib`.

**The package name `hasher` is taken in some shared repositories.** Repology lists an unrelated `hasher` in Scoop's Extras bucket (4.2), Chocolatey's community repository (1.0), ALT Linux and BlackArch. It lists none in Debian, Ubuntu, Fedora, Arch's official repositories, nixpkgs or Homebrew, and the AUR has no `hasher`, `hasher-bin` or `hasher-git`. Namespaced channels are unaffected: a Homebrew tap, a winget identifier (`Publisher.Package`) and a Scoop bucket of our own all carry the owner's name.

## crates.io

### Before the first publish

- Both manifests set `readme = "README.md"`, five `keywords` and `categories` from the crates.io list. The library has the keywords `hash`, `checksum`, `crc`, `sha2` and `blake3` and the categories `algorithms` and `cryptography`; `hasher-cli` has `hash`, `checksum`, `cli`, `sha256` and `crc32` and the categories `command-line-utilities` and `cryptography`. `homepage` is left out, because it would repeat `repository`, and Cargo's manifest reference says to omit it in that case.
- Cargo packages only files inside the crate directory, so each of `crates/hasher/` and `crates/hasher-cli/` holds a copy of the root `LICENSE` (a real copy, not a symlink, because CI also checks the repository out on Windows), and both tarballs include it. The CI step "Check the crate licence copies" fails if a copy differs from the root file.
- Decide what `hasher-cli` ships. It has no `exclude`, so `tests/cli.rs` is packaged; the library has `exclude = ["tests/"]`, which is why `cargo package` warns that each `[[test]]` target is ignored.
- Know what the published library cannot do: its unit tests read vector files with `include_str!("../../../tests/vectors/...")`, which are outside the crate and so not in the tarball. The crate builds, because those lines are test-only, but `cargo test` does not work from the crates.io tarball. That is the reason distribution packages should build from the GitHub tag, not from the `.crate` file.
- docs.rs builds the documentation on publish with no further step, using the existing `[package.metadata.docs.rs]` table (`all-features = true`).

### The procedure

```sh
cargo package -p hasher-lib --list           # what goes into the tarball
cargo publish -p hasher-lib --dry-run
cargo login                                  # a crates.io API token, scoped to publish-new
cargo publish -p hasher-lib --locked         # the library first
cargo publish -p hasher-cli --locked
```

Since Rust 1.90, `cargo publish --workspace` publishes all members in one command; later Cargo releases fixed the cases where it waited wrongly for the registry, so use it with the pinned 1.100.0 toolchain, not an older one.

A publish is permanent: "The version can never be overwritten, and the code cannot be deleted." `cargo yank --version 0.4.1 hasher-cli` only stops new resolutions from selecting a version; existing lock files and direct downloads still get it. So a broken release is fixed by a new patch version, and the version in the tag, in `Cargo.toml` and on crates.io must agree before the publish runs.

### Automating it: Trusted Publishing

crates.io accepts short-lived tokens from GitHub Actions through OIDC, so no long-lived token has to be stored as a secret. The first release of each crate must still be published by hand; after that, the crate's settings page on crates.io gets a trusted publisher: the repository owner, the repository, the workflow file name and optionally an environment.

dist does not publish to crates.io. It runs custom jobs: `publish-jobs = ["./publish-crates"]` in `dist-workspace.toml` makes it call `.github/workflows/publish-crates.yml`, which must declare `on: workflow_call` with a string input `plan`.

```yaml
# .github/workflows/publish-crates.yml
on:
  workflow_call:
    inputs:
      plan:
        required: true
        type: string
jobs:
  publish:
    runs-on: <an Avrea runner label>
    permissions:
      contents: read
      id-token: write          # required for the OIDC token exchange
    steps:
      - uses: actions/checkout@<sha>
      - uses: rust-lang/crates-io-auth-action@v1   # latest tag v1.0.6; pin the SHA as the other actions are
        id: auth
      - run: cargo publish --workspace --locked
        env:
          CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}
```

Publish jobs run after the GitHub release has been created, and a crates.io publish cannot be undone, so it belongs last: everything before it (CI, the release gate, the smoke test of every archive) has already passed. Which file name to register as the trusted workflow when the publishing job is a reusable workflow called from `release.yml` is not confirmed; see [Not verified](#not-verified).

### cargo-binstall

`cargo binstall hasher-cli` reads the repository from the crates.io metadata and looks for a release asset. Its default patterns include the version-less `{ name }-{ target }{ archive-suffix }`, which is what dist produces, under a tag `v{ version }`. If the lookup does not find the archive or the binary inside it, state it explicitly:

```toml
# crates/hasher-cli/Cargo.toml
[package.metadata.binstall]
pkg-url = "{ repo }/releases/download/v{ version }/hasher-cli-{ target }{ archive-suffix }"
pkg-fmt = "txz"

[package.metadata.binstall.overrides.x86_64-pc-windows-msvc]
pkg-fmt = "zip"

[package.metadata.binstall.overrides.aarch64-pc-windows-msvc]
pkg-fmt = "zip"
```

Without a matching archive it falls back to QuickInstall and then to compiling.

## Homebrew

### A tap, generated by dist

A tap is a GitHub repository named `homebrew-<name>`; `Ristolainen-AI/homebrew-tap` is installed from as `brew install ristolainen-ai/tap/hasher`. dist writes the formula and pushes it on each release:

```toml
# dist-workspace.toml, [dist]
installers = ["shell", "powershell", "homebrew"]
tap = "Ristolainen-AI/homebrew-tap"
publish-jobs = ["homebrew"]            # together with "./publish-crates" if both are used

# crates/hasher-cli/Cargo.toml
[package.metadata.dist]
formula = "hasher"                     # otherwise the formula is named hasher-cli
```

Then run `dist generate` to regenerate `release.yml`; do not edit it by hand. The tap repository must exist first, and the job needs a secret `HOMEBREW_TAP_TOKEN`: a personal access token that can push to the tap (dist's guide says the `repo` scope; a fine-grained token limited to the tap repository with contents write is the narrower choice and should be tried first).

The formula installs the prebuilt archives; it does not compile. It covers Linux as well, because Homebrew on Linux uses the same formula mechanism, and the four macOS and Linux archives are exactly the ones dist already builds.

### homebrew-core

Not available yet. The acceptance policy requires, for a project submitted by its own author, at least 90 forks, 90 watchers or 225 stars (30, 30 or 75 when someone else submits it), and a repository younger than 30 days is normally not eligible. Formulae there must build from source from a stable tag, so the formula would be:

```ruby
depends_on "rust" => :build

def install
  system "cargo", "install", "--all-features", *std_cargo_args(path: "crates/hasher-cli")
  man1.install Dir["crates/hasher-cli/man/*.1"]
end
```

Homebrew's CI builds the bottles. There is no `hasher` formula or cask today (both formulae.brew.sh pages return 404). Homebrew builds with its own Rust, not the 1.100.0 that `rust-toolchain.toml` pins, so the declared `rust-version = "1.87"` is the real floor there.

## Windows

The README says the Windows ARM64 binary is cross-compiled and has never been run. Every channel below can carry an ARM64 entry; listing one hands that untested binary to users as a first-class install, so either leave ARM64 out at first or get it run once on real hardware.

### winget

The community repository `microsoft/winget-pkgs` takes a pull request with three YAML files in `manifests/r/RistolainenAI/Hasher/0.4.1/`. The current manifest schema is 1.12.0. A zip that contains a bare executable is a supported shape: installer type `zip` with a nested `portable` installer. `ajeetdsouza.zoxide` and `sharkdp.fd` ship this way from the same kind of Rust release archive.

```yaml
# RistolainenAI.Hasher.installer.yaml
PackageIdentifier: RistolainenAI.Hasher
PackageVersion: 0.4.1
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: hasher.exe
    PortableCommandAlias: hasher
Installers:
  - Architecture: x64
    InstallerUrl: https://github.com/Ristolainen-AI/Hasher/releases/download/v0.4.1/hasher-cli-x86_64-pc-windows-msvc.zip
    InstallerSha256: <SHA-256 of the zip, upper-case hex>
ManifestType: installer
ManifestVersion: 1.12.0
```

```yaml
# RistolainenAI.Hasher.locale.en-US.yaml
PackageIdentifier: RistolainenAI.Hasher
PackageVersion: 0.4.1
PackageLocale: en-US
Publisher: Ristolainen AI
PackageName: Hasher
License: MIT
ShortDescription: Compute file and stream digests from the command line
ManifestType: defaultLocale
ManifestVersion: 1.12.0
```

```yaml
# RistolainenAI.Hasher.yaml
PackageIdentifier: RistolainenAI.Hasher
PackageVersion: 0.4.1
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.12.0
```

These three files are written from the 1.12.0 JSON schema, not copied from an accepted manifest, so generate the real ones with a tool and compare. `RelativeFilePath` is `hasher.exe` because the zip is flat: `release-smoke.yml` runs `unpacked/hasher.exe` straight after `unzip`.

- The first submission is manual: `wingetcreate new <url>` or `komac new` asks for the fields, writes the files and opens the pull request. Check locally with `winget validate <folder>` and `winget install --manifest <folder>`, or the repository's `Tools/SandboxTest.ps1`.
- The pull request goes through automatic validation (it installs the package and scans it) and then a moderator's review. The installer URL must come from the publisher directly; a GitHub release asset qualifies, a redirector does not. Microsoft's pages state no code-signing requirement.
- Later versions: `komac update RistolainenAI.Hasher --version 0.4.1 --urls <zip url> --submit`, or `wingetcreate update RistolainenAI.Hasher -v 0.4.1 -u <zip url> -t <token> --submit`, or the action `vedantmgoyal9/winget-releaser` on a published release. The action needs a classic token with `public_repo` and `workflow` (fine-grained tokens are not supported), a fork of `winget-pkgs` under the same account, and at least one version already accepted. Its default `installers-regex` matches `.exe`, `.msi`, `.msix` and `.appx`, so it must be set to match the `.zip`.

dist can also build an MSI (`installers = [..., "msi"]`, set up through `dist init`, which writes `wix/main.wxs` and the upgrade GUIDs; it requires WiX v3), and winget accepts one. For a single executable the zip route needs nothing new.

### Scoop

A bucket is a Git repository of JSON manifests. `hasher` in the Extras bucket is another program, and the Main bucket asks for at least 500 stars and 150 forks, so the route is a bucket of our own, created from `ScoopInstaller/BucketTemplate` (its workflows run `checkver` and `autoupdate` on a schedule, so a new GitHub release is picked up without a step in our release):

```json
{
    "version": "0.4.1",
    "description": "Compute file and stream digests from the command line",
    "homepage": "https://github.com/Ristolainen-AI/Hasher",
    "license": "MIT",
    "architecture": {
        "64bit": {
            "url": "https://github.com/Ristolainen-AI/Hasher/releases/download/v0.4.1/hasher-cli-x86_64-pc-windows-msvc.zip",
            "hash": "<sha256>"
        }
    },
    "bin": "hasher.exe",
    "checkver": "github",
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/Ristolainen-AI/Hasher/releases/download/v$version/hasher-cli-x86_64-pc-windows-msvc.zip"
            }
        }
    }
}
```

Users run `scoop bucket add ristolainen https://github.com/Ristolainen-AI/scoop-bucket` and `scoop install ristolainen/hasher`.

### Chocolatey

Not recommended. The id `hasher` is taken in the community repository, every version is reviewed by a person (a package waiting on its maintainer is rejected after 35 days), and a package that embeds the binary must carry `VERIFICATION.txt` and `LICENSE.txt`. winget and Scoop reach the same users with less work.

## Linux

### `.deb` and `.rpm` files on the GitHub release

dist builds neither. Two cargo subcommands make them from the release binary, each configured in `crates/hasher-cli/Cargo.toml`. Both default the package name to the crate name, so set it to `hasher`.

```toml
[package.metadata.deb]
name = "hasher"
maintainer = "<name> <address>"
copyright = "<year>, <holder>"
license-file = ["../../LICENSE", "0"]
extended-description = "Hashes and checksums for files and streams: 51 algorithms."
section = "utils"
priority = "optional"
depends = "$auto"
assets = [
    ["target/release/hasher", "usr/bin/", "755"],
    ["../../README.md", "usr/share/doc/hasher/README.md", "644"],
    ["man/*.1", "usr/share/man/man1/", "644"],
]

[package.metadata.generate-rpm]
name = "hasher"
assets = [
    { source = "target/release/hasher", dest = "/usr/bin/hasher", mode = "755" },
    { source = "../../LICENSE", dest = "/usr/share/licenses/hasher/LICENSE", mode = "644" },
    { source = "man/*.1", dest = "/usr/share/man/man1/", mode = "644" },
]
```

```sh
cargo deb -p hasher-cli -- --all-features    # target/debian/hasher_0.4.1-1_amd64.deb
cargo build --release --locked --all-features -p hasher-cli
cargo generate-rpm -p crates/hasher-cli      # target/generate-rpm/hasher-0.4.1-1.x86_64.rpm
```

Check the exact flags and asset paths against each tool's README when wiring this up; the tables above follow the documented keys but have not been run here. Three points decide how good the packages are:

- **glibc.** `depends = "$auto"` records the C library the binary was linked against, so a package built on a new distribution does not install on an older one. Build on the oldest release to be supported, or build `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` statically and package those, which removes the dependency.
- **Both architectures.** Avrea has x86-64 and ARM64 Linux runners, so each package can be built natively; no cross toolchain is needed.
- **Where it runs.** A custom dist job (`post-announce-jobs = ["./linux-packages"]`, the same `workflow_call` shape as above) can build the packages and attach them with `gh release upload`, with a `.sha256` beside each, as the archives have.

Users then run `sudo apt install ./hasher_0.4.1-1_amd64.deb` or `sudo dnf install ./hasher-0.4.1-1.x86_64.rpm`. There are no automatic updates this way.

nFPM builds deb, rpm, apk and Arch packages from one YAML file and is the alternative if Alpine or Arch binary packages are wanted from the same job. Distribution users expect man pages and shell completions. The man pages exist: `crates/hasher-cli/man/` holds `hasher.1` and one page per subcommand, generated from the clap definitions with `clap_mangen`, a dev-dependency only, so the binary still depends on `hasher`, `clap` and `rayon` alone; they are committed and in the crates.io package, so packagers copy them without running anything (the asset lines above). Shell completions do not exist yet; `clap_complete` would generate them, as a decision of its own. Whether the release archives should carry the man pages is open: `dist-workspace.toml` does not include them today.

### Package repositories of our own

For `apt install hasher` with updates, the packages have to sit in a signed repository: a static one on GitHub Pages built with `reprepro` or `aptly` (apt) and `createrepo_c` (dnf), or a hosted service, or the build services that compile from source: Fedora COPR, the openSUSE Build Service and a Launchpad PPA (Launchpad takes a signed source upload and builds the binaries itself). All of them mean owning a signing key and its rotation. None of the hosted options' terms were checked. This is worth doing only when users ask for it.

### Arch Linux: the AUR

Anyone with an AUR account and an SSH key can publish a package by pushing a `PKGBUILD` and its `.SRCINFO` (`makepkg --printsrcinfo > .SRCINFO`) to `ssh://aur@aur.archlinux.org/<pkgname>.git`. The names `hasher` and `hasher-bin` are free. `hasher-bin`, which repackages the release archive, is the least work:

```bash
pkgname=hasher-bin
pkgver=0.4.1
pkgrel=1
pkgdesc='Compute file and stream digests from the command line'
url='https://github.com/Ristolainen-AI/Hasher'
license=('MIT')
arch=('x86_64' 'aarch64')
depends=('glibc' 'gcc-libs')
provides=('hasher')
conflicts=('hasher')
source_x86_64=("$url/releases/download/v$pkgver/hasher-cli-x86_64-unknown-linux-gnu.tar.xz")
source_aarch64=("$url/releases/download/v$pkgver/hasher-cli-aarch64-unknown-linux-gnu.tar.xz")
sha256sums_x86_64=('<from the .sha256 file>')
sha256sums_aarch64=('<from the .sha256 file>')

package() {
    cd "hasher-cli-$CARCH-unknown-linux-gnu"
    install -Dm0755 -t "$pkgdir/usr/bin/" hasher
    install -Dm0644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
```

The release archive does not contain the man pages yet, so `hasher-bin` cannot install them until it does.

A source package named `hasher` follows Arch's Rust guidelines: `makedepends=(cargo)`, the GitHub tag tarball as the source, `cargo fetch --locked --target host-tuple` in `prepare()`, `cargo build --frozen --release --all-features -p hasher-cli` in `build()`, `cargo test --frozen --workspace` in `check()`, and in `package()`, besides the binary, `install -Dm0644 -t "$pkgdir/usr/share/man/man1/" crates/hasher-cli/man/*.1`. The guidelines' `RUSTUP_TOOLCHAIN=stable` is not needed because the repository has a `rust-toolchain.toml`; the consequence is that a user who builds with rustup downloads Rust 1.100.0, while Arch's own `rust` package ignores the file.

The action `KSXGitHub/github-actions-deploy-aur` pushes an updated PKGBUILD from a release job (inputs `pkgname`, `pkgbuild`, `commit_username`, `commit_email`, `ssh_private_key`, optional `updpkgsums`).

### Nix

Either a pull request to `NixOS/nixpkgs` adding `pkgs/by-name/ha/hasher/package.nix`, after which the `r-ryantm` bot proposes updates, or a `flake.nix` in this repository. The derivation is short:

```nix
{ lib, rustPlatform, fetchFromGitHub }:

rustPlatform.buildRustPackage (finalAttrs: {
  pname = "hasher";
  version = "0.4.1";

  src = fetchFromGitHub {
    owner = "Ristolainen-AI";
    repo = "Hasher";
    tag = "v${finalAttrs.version}";
    hash = lib.fakeHash;          # replace with the hash nix reports
  };

  cargoHash = lib.fakeHash;       # likewise
  cargoBuildFlags = [ "-p" "hasher-cli" "--all-features" ];
  cargoTestFlags = [ "-p" "hasher-cli" ];

  meta = {
    description = "Compute file and stream digests from the command line";
    homepage = "https://github.com/Ristolainen-AI/Hasher";
    license = lib.licenses.mit;
    mainProgram = "hasher";
  };
})
```

Whether nixpkgs already has a `hasher` attribute was not confirmed directly; Repology, which tracks nixpkgs, lists none.

### Library packages

A Rust library is not shipped to Linux users as a compiled shared object. Debian and Fedora package a crate as its source, installed into a system-wide Cargo registry so that other distribution packages can build against it offline; Arch, Homebrew and nixpkgs package no library crates at all. So "the library for Linux" means two packages, both generated from the crate on crates.io:

- **Debian and Ubuntu: `librust-hasher-lib-dev`.** `debcargo package hasher-lib` writes the Debian source package from the published crate, and `dh-cargo` builds it. The official route is a merge request to the Rust team's `debcargo-conf` repository with a sponsor.
- **Fedora: `rust-hasher-lib-devel`.** `rust2rpm hasher-lib` writes the spec file. The official route is a package review; the self-service one is a COPR project, which builds from the spec.

Three properties of this crate matter to those tools:

- **Features.** Both tools turn each Cargo feature into its own virtual package (`librust-hasher-lib+sha256-dev`, `rust-hasher-lib+sha256-devel`). The library has 51 algorithm features plus `all`, `default` and `simd`. Debian's `collapse_features = true` in `debcargo.toml` folds them into the one package, which then offers every feature; that is the form to use, and it is how the all-features rule applies to a source package: nothing is compiled, and every feature is available to whoever builds against it.
- **Tests.** Both tools run `cargo test` on the crate as published, and this crate's unit tests read vector files that are not in the crate tarball. Until that is solved the packages have to mark the tests as not runnable (`test_is_broken = true` for debcargo, `%bcond check 0` in the spec). The alternatives are to ship the vectors the unit tests need inside the crate, or to move those tests out of `src/`.
- **Dependencies.** The library has none, so it can be packaged on its own. The CLI as an official Debian or Fedora package additionally needs `clap`, `rayon` and their trees in the distribution at compatible versions.

This subsection is written from knowledge of the two tools, not from their current documentation; see [Not verified](#not-verified).

### Debian, Ubuntu, Fedora, Alpine

The official repositories are not something the project publishes to; a distribution maintainer packages it. Debian's Rust team and Fedora both package every crate dependency as its own source package, so `hasher-cli` needs `clap`, `rayon` and their dependency trees to be present at compatible versions, plus the library crate itself, a sponsor, and review. Alpine takes a merge request against `aports` that adds an `APKBUILD` under `testing/`. The realistic position is to make packaging easy (tagged releases, a committed `Cargo.lock`, tests that pass offline from the tag tarball, a licence file) and wait for someone to ask.

### Snap and Flatpak

Neither fits. A strictly confined snap reads only the home directory and removable media through the `home` and `removable-media` plugs, which is wrong for a tool whose purpose is to hash arbitrary files; classic confinement lifts that but needs manual approval from the store. Flathub is for user-facing applications and reviews command-line tools case by case.

## Other channels

- **mise.** The `github:` backend installs from GitHub releases and picks the asset by file name; `mise use -g github:Ristolainen-AI/Hasher` may work unchanged. The `ubi:` backend has been removed from mise.
- **npm.** dist's `npm` installer publishes a package that downloads the prebuilt archive (`npm-scope`, `npm-package`, an `NPM_TOKEN` secret, `publish-jobs = ["npm"]`). It makes sense for tools that JavaScript projects depend on, which Hasher is not.

## Code signing

No channel above requires a signature: Homebrew does not ask for one, and Microsoft's winget pages state no such requirement. The binaries are unsigned today.

- **Windows.** An unsigned executable can trip SmartScreen for users who download the zip directly. Microsoft's Artifact Signing (formerly Trusted Signing) costs $9.99 a month for 5,000 signatures. The SignPath Foundation signs open-source projects free of charge and verifies that the binary was built from the public repository.
- **macOS.** Signing with a Developer ID and notarization needs the Apple Developer Program (99 USD a year). The release smoke test already runs both macOS binaries, so they execute as built; what is untested is the first run on a Mac after a browser download, which is where Gatekeeper's quarantine applies.

## Order of work

The order is decided: crates.io for the library and the CLI, then Homebrew for the CLI, then Linux distribution packages for both. Everything else comes after those three.

1. **crates.io, `hasher-lib` and `hasher-cli`.** The package name, the manifest fields and the licence files are done. What remains: publish both crates by hand once (the library first), configure a trusted publisher for each on crates.io, and add the `publish-crates` job. The Linux library packages in step 3 are generated from the published crate, so they depend on this step.
2. **Homebrew, the CLI.** Done except for the token: `Ristolainen-AI/homebrew-tap` exists and the dist settings are in place. The secret `HOMEBREW_TAP_TOKEN` is set, and release 0.4.1 is the first to push the formula. A library has no place in Homebrew: Rust libraries are compiled into their users, and Homebrew ships none.
3. **Linux distribution packages, the library and the CLI.**
   1. The CLI as `.deb` and `.rpm` on the GitHub release, after deciding between glibc and static musl.
   2. The library as `librust-hasher-lib-dev` and `rust-hasher-lib-devel`, as described under [Library packages](#library-packages).
   3. `hasher-bin` on the AUR. Arch packages no library crates.
   4. Repositories of our own (apt, dnf or COPR) once there are packages worth updating automatically.
4. **Later:** winget, a Scoop bucket, nixpkgs.

As each channel goes live, update the README's install section and `crates/hasher-cli/src/README.md`, and extend `release-smoke.yml` to install from each new artefact (the `.deb` in a container, the formula with `brew install`), as it does for the archives.

Each of these changes `dist-workspace.toml`, the manifests or the workflows, so by the commit rules in `AGENTS.md` it is folded into the most recent algorithm commit.

## Not verified

The research could not reach some primary pages. Before relying on any of these, test it or read the source:

- **Trusted Publishing details.** Whether crates.io matches the calling workflow (`release.yml`) or the called one (`publish-crates.yml`) when the job is a reusable workflow; whether `pull_request_target` and `workflow_run` triggers are refused; whether a crate can be set to refuse API tokens altogether. The crates.io documentation page did not load.
- **crates.io policy.** The self-service deletion rules, the name-transfer policy, and the rule that `-` and `_` count as the same name (long-standing behaviour, not re-read). The owner of the existing `hasher` crate was not retrieved.
- **`cargo publish --workspace`.** That it publishes in dependency order and waits for the index is implied by the Cargo changelog's fixes, not quoted from documentation.
- **cargo-binstall.** Whether the default lookup finds `hasher-cli-<target>.tar.xz` and the `hasher` binary inside it without the metadata table.
- **winget.** The three manifests above are derived from the JSON schema, not from an accepted package. How a portable package reaches `PATH` (a link in WinGet's `Links` directory, or a `PATH` entry when links cannot be created) was not read from Microsoft's documentation. Review turnaround is not published.
- **macOS.** That Homebrew does not quarantine formula downloads (casks are the ones it quarantines), that the Rust linker ad-hoc signs ARM64 binaries, and that a bare binary can be notarized inside a zip but not stapled. The Apple and Homebrew pages returned errors.
- **Homebrew token scope.** dist documents the classic `repo` scope; the fine-grained alternative is untested.
- **Library packages.** The `debcargo` and `rust2rpm` commands, the package names they generate, `collapse_features`, `test_is_broken` and the spec's `%bcond check` were not read from current documentation.
- **Linux tooling.** That `cargo deb` passes the arguments after `--` on to `cargo build`; current versions of cargo-deb and cargo-generate-rpm, the exact command lines for a workspace member, the glibc behaviour of `$auto`, the terms of the hosted repository services, COPR's build triggers, Debian's ITP process, and the snapcraft `rust` plugin.
- **Scoop.** The `arm64` key in `autoupdate` and the Extras bucket's criteria.
- **Signing services.** Eligibility of an individual for Artifact Signing, and SignPath's conditions.

## Sources

- Cargo: [publishing](https://doc.rust-lang.org/cargo/reference/publishing.html), [`cargo publish`](https://doc.rust-lang.org/cargo/commands/cargo-publish.html), [`cargo yank`](https://doc.rust-lang.org/cargo/commands/cargo-yank.html), [specifying dependencies](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html), [Rust 1.90.0 release notes](https://blog.rust-lang.org/2025/09/18/Rust-1.90.0/)
- crates.io: [Trusted Publishing RFC 3691](https://rust-lang.github.io/rfcs/3691-trusted-publishing-cratesio.html), [development update, July 2025](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/), [`crates-io-auth-action`](https://github.com/rust-lang/crates-io-auth-action), the registry API for the name checks, [docs.rs metadata](https://docs.rs/about/metadata)
- dist: [configuration reference](https://axodotdev.github.io/cargo-dist/book/reference/config.html), [Homebrew installer](https://axodotdev.github.io/cargo-dist/book/installers/homebrew.html), [MSI installer](https://axodotdev.github.io/cargo-dist/book/installers/msi.html), [npm installer](https://axodotdev.github.io/cargo-dist/book/installers/npm.html), [custom jobs](https://axodotdev.github.io/cargo-dist/book/ci/customizing.html)
- [cargo-binstall support notes](https://github.com/cargo-bins/cargo-binstall/blob/main/SUPPORT.md)
- Homebrew: [Acceptable Formulae](https://docs.brew.sh/Acceptable-Formulae), [Package Acceptance Policy](https://docs.brew.sh/Package-Acceptance-Policy), [Homebrew on Linux](https://docs.brew.sh/Homebrew-on-Linux)
- winget: [manifest](https://learn.microsoft.com/en-us/windows/package-manager/package/manifest), [submitting to the repository](https://learn.microsoft.com/en-us/windows/package-manager/package/repository), [installer schema 1.12.0](https://raw.githubusercontent.com/microsoft/winget-cli/master/schemas/JSON/manifests/v1.12.0/manifest.installer.1.12.0.json), [winget-create](https://github.com/microsoft/winget-create), [Komac](https://github.com/russellbanks/Komac), [winget-releaser](https://github.com/vedantmgoyal9/winget-releaser)
- Scoop: [app manifests](https://github.com/ScoopInstaller/Scoop/wiki/App-Manifests), [autoupdate](https://github.com/ScoopInstaller/Scoop/wiki/App-Manifest-Autoupdate), [buckets](https://github.com/ScoopInstaller/Scoop/wiki/Buckets), [Main bucket criteria](https://github.com/ScoopInstaller/Scoop/wiki/Criteria-for-including-apps-in-the-main-bucket)
- Chocolatey: [creating packages](https://docs.chocolatey.org/en-us/create/create-packages/), [moderation](https://docs.chocolatey.org/en-us/community-repository/moderation/)
- Linux: [cargo-deb](https://github.com/kornelski/cargo-deb), [cargo-generate-rpm](https://github.com/cat-in-136/cargo-generate-rpm), [nFPM](https://nfpm.goreleaser.com/docs/configuration/), [Arch Rust package guidelines](https://wiki.archlinux.org/title/Rust_package_guidelines), [AUR search](https://aur.archlinux.org/packages?K=hasher&SeB=n), [github-actions-deploy-aur](https://github.com/KSXGitHub/github-actions-deploy-aur), [Debian Rust packaging policy](https://wiki.debian.org/Teams/RustPackaging/Policy), [Repology: hasher](https://repology.org/project/hasher/versions)
- Signing: [Artifact Signing](https://azure.microsoft.com/en-us/products/artifact-signing), [SignPath Foundation](https://signpath.org/)
- [mise backends](https://mise.jdx.dev/dev-tools/backends/)
