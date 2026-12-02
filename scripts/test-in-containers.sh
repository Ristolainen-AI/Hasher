#!/usr/bin/env bash
# Runs the Hasher test suite in Linux containers, one platform after another,
# and prints one summary table. See docs/containers.md.
#
# Only Linux platforms can run: Docker has no Windows or macOS containers for
# this host, so Windows and macOS are not covered by this script.

set -euo pipefail

# Platform, word size, endianness. The order is the run order: the native and
# fast platforms first, then the slow emulated ones.
PLATFORMS=(
	"linux/arm64 64 little"
	"linux/amd64 64 little"
	"linux/386 32 little"
	"linux/arm/v7 32 little"
	"linux/s390x 64 big"
	"linux/ppc64le 64 little"
	"linux/riscv64 64 little"
)

REGISTRY_VOLUME=hasher-cargo-registry
TARGET_VOLUME_PREFIX=hasher-target-
DERIVED_IMAGE=hasher-test

usage() {
	cat <<'EOF'
Usage: scripts/test-in-containers.sh [OPTIONS]

Runs the Hasher test suite inside Linux containers, one platform at a time,
and prints a summary table. Exits 0 only if every selected platform passed,
1 if any failed or was skipped, and 2 for a usage error or when Docker is not
available. Windows and macOS cannot run in containers and are not covered.

Options:
  --platform P       Run only platform P (repeatable), for example linux/s390x
                     or s390x. Default: every supported platform.
  --level L          quick, standard (default) or full.
                       quick     library tests, default features
                       standard  quick, plus the library with --features simd
                                 and with no features, the CLI tests with and
                                 without default features, `hasher algorithms`
                                 and `hasher benchmark --size 1 --min-time 0`
                       full      standard, plus cargo fmt --check, workspace
                                 clippy and every library feature alone and with
                                 simd (clippy and tests); native and Rosetta
                                 platforms only, QEMU platforms run standard
  --opt-level N      Optimisation level of the dev and test profiles: 0 to 3,
                     or auto (default): 0 on native and Rosetta platforms, 1
                     under QEMU. Debug assertions and overflow checks stay on.
  --time-limit MIN   Stop a platform after MIN minutes and report it as
                     SKIPPED (time limit). Default 40; 0 means no limit.
  --keep-going       Run every step and platform after a failure (default).
  --fail-fast        Stop at the first failing step.
  --logs DIR         Directory for the per-platform logs. Default: a new
                     directory under the system temp directory.
  --image IMAGE      Base image. Default: rust:<version>-slim, with <version>
                     read from rust-toolchain.toml.
  --list             Print the supported platforms and exit.
  -h, --help         Print this help and exit.

Docker resources (all named hasher-*):
  images   hasher-test:<platform>--<base>--<n>   base image + pinned toolchain
  volumes  hasher-cargo-registry                 shared cargo registry
           hasher-target-<platform>              per-platform CARGO_TARGET_DIR
The repository is mounted read-only; nothing in it is written.
EOF
}

die_usage() {
	printf 'test-in-containers: %s\n' "$1" >&2
	printf "Try 'scripts/test-in-containers.sh --help'.\n" >&2
	exit 2
}

# linux/arm/v7 -> linux-arm-v7
slug() { printf '%s' "${1//\//-}"; }

repo_root() {
	local here
	here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
	cd "$here/.." && pwd
}

ROOT=$(repo_root)

toolchain_version() {
	sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/rust-toolchain.toml" | head -n 1
}

# The library features listed in `all`, one per line.
library_features() {
	sed -n 's/^all[[:space:]]*=[[:space:]]*\[\(.*\)\].*/\1/p' "$ROOT/crates/hasher/Cargo.toml" |
		tr ',' '\n' | tr -d ' "' | sed '/^$/d'
}

docker_arch() {
	docker version --format '{{.Server.Arch}}' 2>/dev/null
}

# The Docker server architecture as a platform architecture name.
host_platform_arch() {
	case "$1" in
	x86_64 | amd64) printf 'amd64' ;;
	aarch64 | arm64) printf 'arm64' ;;
	*) printf '%s' "$1" ;;
	esac
}

# native or emulated, from the platform and the server architecture alone.
static_mode() {
	local platform=$1 host=$2 arch
	arch=${platform#linux/}
	arch=${arch%%/*}
	if [[ $arch == "$host" ]] || [[ $host == amd64 && $arch == 386 ]]; then
		printf 'native'
	else
		printf 'emulated'
	fi
}

LEVEL=standard
OPT_LEVEL=auto
TIME_LIMIT=40
FAIL_FAST=0
LOGS=""
IMAGE=""
LIST=0
SELECTED=()

while (($#)); do
	case "$1" in
	-h | --help)
		usage
		exit 0
		;;
	--list) LIST=1 ;;
	--keep-going) FAIL_FAST=0 ;;
	--fail-fast) FAIL_FAST=1 ;;
	--platform | --level | --opt-level | --time-limit | --logs | --image)
		(($# >= 2)) || die_usage "$1 needs a value"
		case "$1" in
		--platform) SELECTED+=("$2") ;;
		--level) LEVEL=$2 ;;
		--opt-level) OPT_LEVEL=$2 ;;
		--time-limit) TIME_LIMIT=$2 ;;
		--logs) LOGS=$2 ;;
		--image) IMAGE=$2 ;;
		esac
		shift
		;;
	*) die_usage "unknown argument: $1" ;;
	esac
	shift
done

case "$LEVEL" in quick | standard | full) ;; *) die_usage "--level must be quick, standard or full" ;; esac
case "$OPT_LEVEL" in auto | 0 | 1 | 2 | 3) ;; *) die_usage "--opt-level must be 0, 1, 2, 3 or auto" ;; esac
[[ $TIME_LIMIT =~ ^[0-9]+$ ]] || die_usage "--time-limit must be a whole number of minutes"

# Resolve the selected platforms against the table, accepting s390x for
# linux/s390x and arm/v7 for linux/arm/v7.
RUN=()
if ((${#SELECTED[@]} == 0)); then
	for row in "${PLATFORMS[@]}"; do RUN+=("$row"); done
else
	for want in "${SELECTED[@]}"; do
		found=""
		for row in "${PLATFORMS[@]}"; do
			p=${row%% *}
			if [[ $want == "$p" || "linux/$want" == "$p" ]]; then found=$row; fi
		done
		[[ -n $found ]] || die_usage "unsupported platform: $want (see --list)"
		RUN+=("$found")
	done
fi

if ! command -v docker >/dev/null 2>&1; then
	printf 'test-in-containers: docker is not installed or not on PATH\n' >&2
	exit 2
fi
if ! SERVER_ARCH=$(docker_arch) || [[ -z $SERVER_ARCH ]]; then
	printf 'test-in-containers: cannot reach the Docker daemon (is it running?)\n' >&2
	exit 2
fi
HOST_ARCH=$(host_platform_arch "$SERVER_ARCH")

if ((LIST)); then
	printf '%-15s %-5s %-7s %s\n' PLATFORM BITS ENDIAN "ON THIS HOST (linux/$HOST_ARCH)"
	for row in "${PLATFORMS[@]}"; do
		read -r p bits endian <<<"$row"
		mode=$(static_mode "$p" "$HOST_ARCH")
		if [[ $mode == emulated && $HOST_ARCH == arm64 && $p == linux/amd64 ]]; then
			mode="emulated (Rosetta if the Docker VM enables it, else QEMU)"
		elif [[ $mode == emulated ]]; then
			mode="emulated (QEMU)"
		fi
		printf '%-15s %-5s %-7s %s\n' "$p" "$bits" "$endian" "$mode"
	done
	printf '\nNot covered: Windows and macOS, which have no containers on this host.\n'
	exit 0
fi

VERSION=$(toolchain_version)
[[ -n $VERSION ]] || die_usage "cannot read the channel from rust-toolchain.toml"
[[ -n $IMAGE ]] || IMAGE="rust:${VERSION}-slim"

if [[ -z $LOGS ]]; then
	LOGS="${TMPDIR:-/tmp}"
	LOGS="${LOGS%/}/hasher-containers-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$LOGS"
LOGS=$(cd "$LOGS" && pwd)

FEATURES=()
while IFS= read -r f; do FEATURES+=("$f"); done < <(library_features)

# The derived image tag encodes the base image and the toolchain file, so a
# change to either makes a new image.
TOOLCHAIN_HASH=$(cksum <"$ROOT/rust-toolchain.toml" | cut -d ' ' -f 1)

now() { date +%s; }

fmt_duration() {
	local s=$1
	if ((s >= 3600)); then
		printf '%dh%02dm%02ds' $((s / 3600)) $((s % 3600 / 60)) $((s % 60))
	elif ((s >= 60)); then
		printf '%dm%02ds' $((s / 60)) $((s % 60))
	else
		printf '%ds' "$s"
	fi
}

# Per-platform state, set by run_platform.
P="" P_SLUG="" P_LOG="" P_TAG="" P_MODE="" P_OPT="" P_DEADLINE=0
P_FAILED=() P_TIMED_OUT=0 P_ACCEL="-" P_STEPS=0
STOP_ALL=0

# docker run with the repository read-only and the cargo volumes attached.
in_container() {
	local script=$1
	docker run --rm --init --platform "$P" \
		-v "$ROOT:/src:ro" \
		-v "$REGISTRY_VOLUME:/usr/local/cargo/registry" \
		-v "$TARGET_VOLUME_PREFIX$P_SLUG:/target" \
		-e CARGO_TARGET_DIR=/target \
		-e CARGO_TERM_COLOR=never \
		-e CARGO_PROFILE_DEV_OPT_LEVEL="$P_OPT" \
		-e CARGO_PROFILE_TEST_OPT_LEVEL="$P_OPT" \
		-w /src \
		"$P_TAG" bash -c "$script"
}

# step NAME SCRIPT: runs SCRIPT in the container under the platform deadline,
# appends its output to the log and prints one progress line.
step() {
	local name=$1 script=$2 start end rc=0 remaining out status
	if ((P_TIMED_OUT || STOP_ALL)); then return 0; fi
	script="set -euo pipefail; $script"
	if ((P_DEADLINE > 0)); then
		remaining=$((P_DEADLINE - $(now)))
		if ((remaining <= 0)); then
			P_TIMED_OUT=1
			printf '  %-52s %s\n' "$name" "not run (time limit)"
			return 0
		fi
		# coreutils timeout exits 124 on the deadline (137 if it had to KILL).
		script="timeout -k 30 ${remaining}s bash -c $(printf '%q' "$script")"
	fi
	P_STEPS=$((P_STEPS + 1))
	out="$LOGS/.$P_SLUG.step"
	start=$(now)
	{
		printf '\n===== step: %s\n' "$name"
		printf '===== started: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
	} >>"$P_LOG"
	in_container "$script" >"$out" 2>&1 || rc=$?
	end=$(now)
	cat "$out" >>"$P_LOG"
	printf '===== exit status %d after %s\n' "$rc" "$(fmt_duration $((end - start)))" >>"$P_LOG"
	if ((rc == 0)); then
		status=ok
	elif ((P_DEADLINE > 0)) && ((rc == 124 || rc == 137)) && (($(now) >= P_DEADLINE - 5)); then
		status="stopped (time limit)"
		P_TIMED_OUT=1
	else
		status="FAILED (exit $rc)"
		P_FAILED+=("$name")
		# The failing tests and panic messages, for the terminal.
		grep -E '^test .* FAILED$|panicked at|^error(\[|:)|^---- ' "$out" | head -n 12 | sed 's/^/      | /' || true
		((FAIL_FAST)) && STOP_ALL=1
	fi
	printf '  %-52s %-22s %s\n' "$name" "$status" "$(fmt_duration $((end - start)))"
	if [[ $name == "hasher algorithms" && $rc == 0 ]]; then
		P_ACCEL=$(awk 'NR > 1 && $NF == "yes" { n++ } END { print n + 0 }' "$out")
	fi
	rm -f "$out"
}

SUMMARY=()
OVERALL=0

run_platform() {
	local row=$1 bits endian start end result probe kind detail
	read -r P bits endian <<<"$row"
	P_SLUG=$(slug "$P")
	P_LOG="$LOGS/$P_SLUG.log"
	P_TAG="$DERIVED_IMAGE:$P_SLUG--$(printf '%s' "$IMAGE" | tr '/:@' '---')--$TOOLCHAIN_HASH"
	P_FAILED=()
	P_TIMED_OUT=0
	P_ACCEL="-"
	P_STEPS=0
	: >"$P_LOG"
	start=$(now)
	if ((TIME_LIMIT > 0)); then P_DEADLINE=$((start + TIME_LIMIT * 60)); else P_DEADLINE=0; fi

	printf '\n%s (%s-bit, %s-endian), log %s\n' "$P" "$bits" "$endian" "$P_LOG"

	# The derived image: the base image plus the pinned toolchain and its
	# components, installed once so test runs download nothing from rustup.
	local t0 rc=0 cid
	t0=$(now)
	if docker image inspect "$P_TAG" >/dev/null 2>&1; then
		printf '===== image: %s (exists)\n' "$P_TAG" >>"$P_LOG"
	else
		cid="hasher-prepare-$P_SLUG-$$"
		{
			printf '===== image: %s from %s\n' "$P_TAG" "$IMAGE"
			docker pull --platform "$P" "$IMAGE" &&
				docker run --platform "$P" --name "$cid" \
					-v "$ROOT/rust-toolchain.toml:/opt/hasher-toolchain/rust-toolchain.toml:ro" \
					-w /opt/hasher-toolchain "$IMAGE" \
					sh -c 'rustup toolchain install && rustc -vV && cargo clippy --version' &&
				docker commit --change "WORKDIR /" "$cid" "$P_TAG"
		} >>"$P_LOG" 2>&1 || rc=$?
		docker rm -f "$cid" >/dev/null 2>&1 || true
	fi
	if ((rc != 0)); then
		printf '  %-52s %-22s %s\n' "prepare image" "FAILED (exit $rc)" "$(fmt_duration $(($(now) - t0)))"
		result="SKIPPED (no image: see log)"
		finish_platform "$bits" "$endian" "-" "$result" "$start"
		return 0
	fi
	printf '  %-52s %-22s %s\n' "prepare image" ok "$(fmt_duration $(($(now) - t0)))"

	# Detect how the platform runs: native, Rosetta or QEMU.
	P_OPT=0
	probe=$(in_container 'uname -m; grep -m1 "^model name" /proc/cpuinfo || true' 2>&1) || {
		printf '  %-52s %s\n' "start container" "FAILED"
		printf '%s\n' "$probe" >>"$P_LOG"
		finish_platform "$bits" "$endian" "-" "SKIPPED (cannot start a container)" "$start"
		return 0
	}
	if [[ $(static_mode "$P" "$HOST_ARCH") == native ]]; then
		kind=native
	elif [[ $probe == *VirtualApple* ]]; then
		kind=rosetta
	else
		kind=qemu
	fi
	P_MODE=$kind
	if [[ $OPT_LEVEL == auto ]]; then
		if [[ $kind == qemu ]]; then P_OPT=1; else P_OPT=0; fi
	else
		P_OPT=$OPT_LEVEL
	fi
	printf '===== mode: %s, opt-level %s, level %s\n' "$kind" "$P_OPT" "$LEVEL" >>"$P_LOG"

	# The $(nproc) in this script expands in the container, not here.
	# shellcheck disable=SC2016
	step "environment (uname, cpuinfo, rustc -vV)" '
		uname -a
		printf "cpu: "; grep -m1 -E "^(model name|cpu)[[:space:]]*:" /proc/cpuinfo | sed "s/^[^:]*:[[:space:]]*//" || echo unknown
		printf "cpu features: "; grep -m1 -iE "^(flags|features|isa)[[:space:]]*:" /proc/cpuinfo | sed "s/^[^:]*:[[:space:]]*//" | tr -s " " || echo "(none listed)"
		echo "logical cpus: $(nproc)"
		rustc -vV
		cargo -V'

	local lib="cargo test --locked --no-fail-fast -p hasher-lib"
	step "library tests (default features)" "$lib"
	if [[ $LEVEL != quick ]]; then
		step "library tests (--features simd)" "$lib --features simd"
		step "library tests (--no-default-features)" "$lib --no-default-features"
		# The CLI tests start the hasher binary from many test threads at once.
		# On the emulated x86 guests (Rosetta and qemu-i386) the test program
		# then sometimes stops collecting its exited children and never
		# finishes, so there they run on one test thread (docs/containers.md).
		local cli="cargo test --locked --no-fail-fast -p hasher-cli"
		if [[ $kind != native && ($P == linux/amd64 || $P == linux/386) ]]; then
			cli="RUST_TEST_THREADS=1 $cli"
			printf '===== cli tests on one test thread (emulated x86)\n' >>"$P_LOG"
		fi
		step "cli tests (default features)" "$cli"
		step "cli tests (--no-default-features)" "$cli --no-default-features"
		step "build hasher" "cargo build --locked -p hasher-cli"
		step "hasher algorithms" "/target/debug/hasher algorithms"
		step "hasher benchmark --size 1 --min-time 0" "/target/debug/hasher benchmark --size 1 --min-time 0"
	fi
	detail=$LEVEL
	if [[ $LEVEL == full ]]; then
		if [[ $kind == qemu ]]; then
			detail="standard (full refused under QEMU)"
			printf '  %s\n' "full-only steps not run: this platform runs under QEMU"
		else
			step "cargo fmt --check" "cargo fmt --all -- --check"
			step "clippy (workspace, all targets)" "cargo clippy --workspace --all-targets --locked -- -D warnings"
			step "clippy (library, no features)" "cargo clippy --locked -p hasher-lib --no-default-features --all-targets -- -D warnings"
			local f
			for f in "${FEATURES[@]}"; do
				local c="cargo clippy --locked -p hasher-lib --no-default-features --all-targets"
				local t="cargo test --locked --no-fail-fast -p hasher-lib --no-default-features"
				step "feature $f (clippy, test; alone and with simd)" "
					$c --features $f -- -D warnings
					$t --features $f
					$c --features $f,simd -- -D warnings
					$t --features $f,simd"
			done
		fi
	fi

	if ((${#P_FAILED[@]})); then
		result="FAIL (${#P_FAILED[@]} of $P_STEPS steps)"
	elif ((P_TIMED_OUT)); then
		result="SKIPPED (time limit ${TIME_LIMIT}m)"
	elif ((STOP_ALL)); then
		result="SKIPPED (fail-fast)"
	else
		result=PASS
	fi
	finish_platform "$bits" "$endian" "$detail" "$result" "$start"
}

finish_platform() {
	local bits=$1 endian=$2 detail=$3 result=$4 start=$5
	[[ $detail == "-" ]] && detail=$LEVEL
	[[ $result == PASS ]] || OVERALL=1
	SUMMARY+=("$P|$bits|$endian|${P_MODE:--}|$detail|$result|$(fmt_duration $(($(now) - start)))|$P_ACCEL")
	{
		printf '\n===== result: %s\n' "$result"
		if ((${#P_FAILED[@]})); then printf '===== failed step: %s\n' "${P_FAILED[@]}"; fi
	} >>"$P_LOG"
}

printf 'Hasher container tests: level %s, image %s, Docker host linux/%s\n' "$LEVEL" "$IMAGE" "$HOST_ARCH"
printf 'Logs: %s\n' "$LOGS"
printf 'Not covered: Windows and macOS (no containers on this host).\n'

TOTAL_START=$(now)
for row in "${RUN[@]}"; do
	if ((STOP_ALL)); then
		read -r P bits endian <<<"$row"
		P_MODE="-" P_ACCEL="-" P_FAILED=()
		P_LOG=/dev/null
		finish_platform "$bits" "$endian" "-" "SKIPPED (fail-fast)" "$(now)"
		continue
	fi
	P_MODE="-"
	run_platform "$row"
done

printf '\nSummary (level %s, image %s, total %s)\n' "$LEVEL" "$IMAGE" "$(fmt_duration $(($(now) - TOTAL_START)))"
{
	printf 'PLATFORM|BITS|ENDIAN|MODE|LEVEL|RESULT|DURATION|ACCELERATED\n'
	printf '%s\n' "${SUMMARY[@]}"
} | column -t -s '|'
printf 'ACCELERATED: algorithms whose SIMD column in "hasher algorithms" reads yes (- when not run).\n'
exit "$OVERALL"
