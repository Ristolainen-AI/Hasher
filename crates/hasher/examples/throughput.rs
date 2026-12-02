//! In-memory throughput of every algorithm compiled into the library.
//!
//! For each algorithm, and each input size, this hashes a deterministic
//! in-memory buffer (byte `i` is `i % 251`) with `Hasher::new`, then
//! `Hasher::update` in fixed-size pieces, then `Hasher::finalize`. A
//! measurement repeats the hash enough times to run for at least the minimum
//! time; the best of several measurements is reported, as seconds per hash and
//! MiB/s. No I/O is timed.
//!
//! Run from the repository root:
//!
//! ```sh
//! cargo run --release --locked -p hasher --example throughput
//! cargo run --release --locked -p hasher --example throughput -- sha256 xxh3-64
//! cargo run --release --locked -p hasher --example throughput -- --sizes 4096,1048576
//! ```
//!
//! Options: `--sizes N,N,...` input sizes in bytes (default 64, 4096,
//! 1048576 and 67108864), `--piece N` bytes per `update` call (default 65536),
//! `--best-of N` measurements per size (default 5), `--min-time S` seconds per
//! measurement (default 0.2), `--simd` to build every hasher with
//! `Execution::new().simd(true)`, which uses an accelerated back end where the
//! library's `simd` feature compiled one in and the CPU supports it. Other
//! arguments are algorithm names, as printed by `hasher list`; none means every
//! algorithm compiled in.
//!
//! ```sh
//! cargo run --release --locked -p hasher --features simd --example throughput -- --simd sha256
//! ```
//!
//! The output is tab-separated with a header line:
//! `algorithm`, `bytes`, `seconds` (best seconds per hash) and `mib_per_s`.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use hasher::{Algorithm, Execution, Hasher, Params};

const DEFAULT_SIZES: [usize; 4] = [64, 4 * 1024, 1024 * 1024, 64 * 1024 * 1024];
const DEFAULT_PIECE: usize = 64 * 1024;
const DEFAULT_BEST_OF: u32 = 5;
const DEFAULT_MIN_TIME: f64 = 0.2;

struct Options {
    algorithms: Vec<Algorithm>,
    sizes: Vec<usize>,
    piece: usize,
    best_of: u32,
    min_time: Duration,
    execution: Execution,
}

fn parse_number<T: std::str::FromStr>(option: &str, value: Option<String>) -> Result<T, String> {
    let value = value.ok_or_else(|| format!("{option} needs a value"))?;
    value
        .parse()
        .map_err(|_| format!("{option}: invalid value {value:?}"))
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options {
        algorithms: Vec::new(),
        sizes: DEFAULT_SIZES.to_vec(),
        piece: DEFAULT_PIECE,
        best_of: DEFAULT_BEST_OF,
        min_time: Duration::from_secs_f64(DEFAULT_MIN_TIME),
        execution: Execution::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--sizes" => {
                let value = args.next().ok_or("--sizes needs a value")?;
                options.sizes = value
                    .split(',')
                    .map(|size| {
                        size.trim()
                            .parse()
                            .map_err(|_| format!("--sizes: invalid size {size:?}"))
                    })
                    .collect::<Result<_, _>>()?;
            }
            "--simd" => {
                if !hasher::simd_compiled() {
                    eprintln!(
                        "throughput: the library was built without the simd feature, \
                         so --simd runs the portable code; add --features simd"
                    );
                }
                options.execution = Execution::new().simd(true);
            }
            "--piece" => options.piece = parse_number("--piece", args.next())?,
            "--best-of" => options.best_of = parse_number("--best-of", args.next())?,
            "--min-time" => {
                let seconds: f64 = parse_number("--min-time", args.next())?;
                if !(seconds.is_finite() && seconds >= 0.0) {
                    return Err(format!("--min-time: invalid value {seconds}"));
                }
                options.min_time = Duration::from_secs_f64(seconds);
            }
            name => {
                let algorithm = Algorithm::all()
                    .iter()
                    .copied()
                    .find(|algorithm| algorithm.name() == name)
                    .ok_or_else(|| format!("unknown or disabled algorithm {name:?}"))?;
                options.algorithms.push(algorithm);
            }
        }
    }
    if options.piece == 0 || options.best_of == 0 {
        return Err("--piece and --best-of must be at least 1".to_string());
    }
    if options.algorithms.is_empty() {
        options.algorithms = Algorithm::all().to_vec();
    }
    Ok(options)
}

/// Hashes `input` `reps` times and returns the elapsed time.
fn run(
    algorithm: Algorithm,
    execution: &Execution,
    input: &[u8],
    piece: usize,
    reps: u64,
) -> Duration {
    let start = Instant::now();
    for _ in 0..reps {
        // Without `--simd` this is `Hasher::new`, as documented above, so the
        // small sizes time the constructor callers normally use.
        let mut hasher = if execution.get_simd() {
            Hasher::with_execution(algorithm, &Params::new(), execution)
                .expect("no parameter is set")
        } else {
            Hasher::new(algorithm)
        };
        for chunk in black_box(input).chunks(piece) {
            hasher
                .update(chunk)
                .expect("benchmark input fits every algorithm");
        }
        black_box(hasher.finalize());
    }
    start.elapsed()
}

/// Best seconds per hash over `best_of` measurements of at least `min_time`.
fn measure(algorithm: Algorithm, input: &[u8], options: &Options) -> f64 {
    let mut reps = 1;
    loop {
        let elapsed = run(algorithm, &options.execution, input, options.piece, reps);
        if elapsed >= options.min_time || reps >= 1 << 40 {
            break;
        }
        reps *= 2;
    }
    (0..options.best_of)
        .map(|_| {
            run(algorithm, &options.execution, input, options.piece, reps).as_secs_f64()
                / reps as f64
        })
        .fold(f64::INFINITY, f64::min)
}

fn main() -> ExitCode {
    let options = match parse_args() {
        Ok(options) => options,
        Err(message) => {
            eprintln!("throughput: {message}");
            return ExitCode::from(2);
        }
    };
    let largest = options.sizes.iter().copied().max().unwrap_or(0);
    let input: Vec<u8> = (0..largest).map(|i| (i % 251) as u8).collect();
    println!("algorithm\tbytes\tseconds\tmib_per_s");
    for &algorithm in &options.algorithms {
        for &size in &options.sizes {
            let seconds = measure(algorithm, &input[..size], &options);
            let mib_per_s = size as f64 / seconds / (1024.0 * 1024.0);
            println!(
                "{}\t{size}\t{seconds:.4e}\t{mib_per_s:.1}",
                algorithm.name()
            );
        }
    }
    ExitCode::SUCCESS
}
