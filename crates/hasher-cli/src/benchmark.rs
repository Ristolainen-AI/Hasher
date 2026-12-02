//! `hasher benchmark`: in-memory throughput of the algorithms on this machine.
//!
//! Every measurement hashes one deterministic buffer (byte `i` is `i % 251`)
//! with default parameters, repeats whole hashes until the minimum time has
//! passed, does that [`ROUNDS`] times and keeps the best rate and the worst,
//! whose distance is the spread. No file is read or written.

use crate::{
    Align,
    cli::{self, AlgorithmName},
    schedule, table_line,
};
use clap::{Args, ValueEnum};
use hasher::{Algorithm, Digest, Execution, Hasher, Params};
use std::{
    fmt::Write as _,
    hint::black_box,
    io::{self, Write},
    time::{Duration, Instant},
};

/// Measurements per cell; the best is reported.
pub(crate) const ROUNDS: usize = 3;

/// The input of the `SMALL` column, in bytes.
pub(crate) const SMALL_BYTES: usize = 64;

/// The bytes passed to each `update` call for the large input.
const PIECE: usize = 64 * 1024;

const MIB: usize = 1024 * 1024;

/// The narrowest a rate column is: 999999 MiB/s fits.
const RATE_WIDTH: usize = 6;

/// A spread above this many percent, after rounding to a whole percent, is
/// printed after the rate in the table.
pub(crate) const SPREAD_SHOWN_ABOVE: f64 = 5.0;

/// The most spread the table shows; a larger one is printed as this.
const SPREAD_SHOWN_MAX: f64 = 99.0;

/// The slot after every rate for the spread suffix, ` ±99%` at the widest.
const SUFFIX_WIDTH: usize = 5;

/// The version of the `--json` document's shape.
const JSON_VERSION: u32 = 1;

#[derive(Debug, Args)]
pub(crate) struct BenchmarkArgs {
    /// Algorithm to measure; repeat the option for several [default: every algorithm]
    #[arg(short, long, value_name = "NAME", hide_possible_values = true)]
    pub(crate) algorithm: Vec<AlgorithmName>,

    /// Threads for the JOBS and SIMD+JOBS columns: an unsigned decimal integer from 1 to 32; repeat the option or separate values with commas to measure several counts [default: the logical CPUs, at most 32]
    ///
    /// With several counts, such as `-j 2,4,8` or `-j 2 -j 8`, every count
    /// gets its own pair of columns, headed `JOBS=N` and `SIMD+JOBS=N`, in
    /// ascending order; a count given twice is measured once.
    #[arg(
        short,
        long,
        value_name = "N",
        value_delimiter = ',',
        value_parser = schedule::parse_jobs,
        help_heading = crate::cli::PERFORMANCE
    )]
    pub(crate) jobs: Vec<u8>,

    /// Size of the large input in MiB: an integer from 1 to 1024
    #[arg(long, value_name = "MIB", default_value = "64", value_parser = parse_size)]
    pub(crate) size: usize,

    /// Minimum time per measurement in milliseconds: an integer from 0 to 10000; 0 times a single pass
    #[arg(long, value_name = "MS", default_value = "200", value_parser = parse_min_time)]
    pub(crate) min_time: u64,

    /// Print the results as one JSON document instead of the header and table
    #[arg(long)]
    pub(crate) json: bool,
}

/// Parses unsigned decimal digits (leading zeros allowed, no sign or space)
/// for an integer from `min` to `max`.
fn parse_bounded(text: &str, min: u64, max: u64) -> Result<u64, String> {
    let error = || format!("expected an integer from {min} to {max}");
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error());
    }
    let digits = text.trim_start_matches('0');
    let value = if digits.is_empty() {
        0
    } else {
        digits.parse::<u64>().map_err(|_| error())?
    };
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(error())
    }
}

/// Parses a `--size` value in MiB, 1 to 1024.
fn parse_size(text: &str) -> Result<usize, String> {
    parse_bounded(text, 1, 1024).map(|size| usize::try_from(size).expect("at most 1024"))
}

/// Parses a `--min-time` value in milliseconds, 0 to 10000.
fn parse_min_time(text: &str) -> Result<u64, String> {
    parse_bounded(text, 0, 10_000)
}

/// The thread counts to measure: those given, ascending and without
/// duplicates, or the default `--jobs` value when none is.
pub(crate) fn job_counts(given: &[u8]) -> Vec<usize> {
    if given.is_empty() {
        return vec![cli::jobs(None)];
    }
    let mut counts = given
        .iter()
        .map(|&jobs| usize::from(jobs))
        .collect::<Vec<_>>();
    counts.sort_unstable();
    counts.dedup();
    counts
}

/// A source of elapsed time, so tests can drive [`best_rate`] without waiting.
pub(crate) trait Clock {
    /// The time since some fixed start; never decreases.
    fn now(&mut self) -> Duration;
}

/// The monotonic system clock.
struct SystemClock(Instant);

impl Clock for SystemClock {
    fn now(&mut self) -> Duration {
        self.0.elapsed()
    }
}

/// The best and the worst rate in MiB/s of the rounds of one measurement.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Rate {
    pub(crate) best: f64,
    pub(crate) worst: f64,
}

impl Rate {
    /// How far the worst round fell below the best, in percent of the best.
    pub(crate) fn spread_percent(self) -> f64 {
        if self.best > 0.0 {
            (self.best - self.worst) / self.best * 100.0
        } else {
            0.0
        }
    }

    /// The table's suffix for the spread: ` ±N%` when the spread, rounded to
    /// a whole percent, is above [`SPREAD_SHOWN_ABOVE`], otherwise empty; `N`
    /// is at most [`SPREAD_SHOWN_MAX`].
    fn spread_suffix(self) -> String {
        let percent = self.spread_percent().round().min(SPREAD_SHOWN_MAX);
        if percent > SPREAD_SHOWN_ABOVE {
            format!(" ±{percent:.0}%")
        } else {
            String::new()
        }
    }
}

/// The best and worst rate in MiB/s of [`ROUNDS`] rounds. A round calls
/// `pass`, which hashes `bytes` bytes once, until at least `min_time` has
/// passed on `clock` and the clock has advanced at all, so it runs at least
/// one pass, and exactly one when `min_time` is zero and the clock moves.
/// Passes run in batches that double in size but are cut to the estimated
/// remaining time, so the clock is read rarely for small inputs. The first
/// error of `pass` ends the measurement.
pub(crate) fn best_rate<E>(
    clock: &mut impl Clock,
    min_time: Duration,
    bytes: usize,
    mut pass: impl FnMut() -> Result<(), E>,
) -> Result<Rate, E> {
    let mut best = 0.0_f64;
    let mut worst = f64::INFINITY;
    for _ in 0..ROUNDS {
        let start = clock.now();
        let mut passes: u64 = 0;
        let mut batch: u64 = 1;
        let elapsed = loop {
            for _ in 0..batch {
                pass()?;
            }
            passes += batch;
            let elapsed = clock.now().saturating_sub(start);
            if elapsed >= min_time && !elapsed.is_zero() {
                break elapsed;
            }
            batch = passes;
            if !elapsed.is_zero() {
                let per_pass = elapsed.as_secs_f64() / passes as f64;
                let remaining = (min_time - elapsed).as_secs_f64();
                batch = batch.min(((remaining / per_pass).ceil() as u64).max(1));
            }
        };
        let rate = (bytes as f64 * passes as f64) / elapsed.as_secs_f64() / MIB as f64;
        best = best.max(rate);
        worst = worst.min(rate);
    }
    Ok(Rate { best, worst })
}

/// One cell of a result row.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Cell {
    /// A measured rate in MiB/s.
    Rate(Rate),
    /// The measurement does not apply to this algorithm or `--jobs` value: `-`.
    Skipped,
    /// The binary was built without the `simd` feature: `n/a`.
    NotBuilt,
}

impl Cell {
    /// The cell's text in the table, split into the value and the spread
    /// suffix (empty unless the spread is shown).
    fn parts(self) -> (String, String) {
        match self {
            Self::Rate(rate) => (format_rate(rate.best), rate.spread_suffix()),
            Self::Skipped => ("-".to_owned(), String::new()),
            Self::NotBuilt => ("n/a".to_owned(), String::new()),
        }
    }

    fn best(self) -> Option<f64> {
        match self {
            Self::Rate(rate) => Some(rate.best),
            Self::Skipped | Self::NotBuilt => None,
        }
    }
}

/// A rate with no decimals from 100 MiB/s up and one decimal below.
pub(crate) fn format_rate(rate: f64) -> String {
    let tenths = (rate * 10.0).round() / 10.0;
    if tenths >= 100.0 {
        format!("{rate:.0}")
    } else {
        format!("{tenths:.1}")
    }
}

/// The parallel cells of one algorithm at one thread count.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct JobsCells {
    pub(crate) threads: usize,
    /// `JOBS`: the portable code on `threads` threads.
    pub(crate) portable: Cell,
    /// `SIMD+JOBS`: the accelerated back end on `threads` threads.
    pub(crate) simd: Cell,
}

/// The measured cells of one algorithm.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Row {
    pub(crate) name: &'static str,
    pub(crate) small: Cell,
    pub(crate) large: Cell,
    pub(crate) simd: Cell,
    /// One entry per thread count, ascending.
    pub(crate) jobs: Vec<JobsCells>,
}

impl Row {
    /// The fastest large-input cell (`LARGE`, `SIMD` and every `JOBS` and
    /// `SIMD+JOBS`) divided by `LARGE`; 1 when nothing beats `LARGE`.
    pub(crate) fn ratio(&self) -> f64 {
        let Some(large) = self.large.best().filter(|&large| large > 0.0) else {
            return 1.0;
        };
        let fastest = self
            .jobs
            .iter()
            .flat_map(|jobs| [jobs.portable, jobs.simd])
            .chain([self.simd])
            .filter_map(Cell::best)
            .fold(large, f64::max);
        fastest / large
    }
}

/// A ratio as the table prints it: two decimals and `x`.
pub(crate) fn format_ratio(ratio: f64) -> String {
    format!("{ratio:.2}x")
}

/// What the header lines report about the machine and the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Machine {
    pub(crate) version: &'static str,
    pub(crate) arch: &'static str,
    pub(crate) os: &'static str,
    pub(crate) cpus: Option<usize>,
    pub(crate) simd: bool,
    /// The thread counts measured, ascending.
    pub(crate) jobs: Vec<usize>,
    pub(crate) size_mib: usize,
    pub(crate) min_time_ms: u64,
}

/// The header lines, each `key: value`, then the blank line before the table.
pub(crate) fn header(machine: &Machine) -> String {
    let cpus = machine
        .cpus
        .map_or_else(|| "unknown".to_owned(), |cpus| cpus.to_string());
    let simd = if machine.simd { "built" } else { "not built" };
    let jobs = machine
        .jobs
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "hasher: {}\n\
         arch: {}\n\
         os: {}\n\
         cpus: {cpus}\n\
         simd: {simd}\n\
         jobs: {jobs}\n\
         large input: {} MiB\n\
         small input: {SMALL_BYTES} B\n\
         figures: MiB/s, best of three, in memory; they vary with other load on the machine\n\
         \n",
        machine.version, machine.arch, machine.os, machine.size_mib
    )
}

/// The column headings for these thread counts: `JOBS` and `SIMD+JOBS` for
/// one count, `JOBS=N` and `SIMD+JOBS=N` for each of several.
pub(crate) fn columns(jobs: &[usize]) -> Vec<String> {
    let mut columns = ["NAME", "SMALL", "LARGE", "SIMD"]
        .map(str::to_owned)
        .to_vec();
    if let [_] = jobs {
        columns.push("JOBS".to_owned());
        columns.push("SIMD+JOBS".to_owned());
    } else {
        for threads in jobs {
            columns.push(format!("JOBS={threads}"));
            columns.push(format!("SIMD+JOBS={threads}"));
        }
    }
    columns.push("RATIO".to_owned());
    columns
}

/// The cells of `row` after the name, in column order, each split into the
/// value and the spread suffix; `RATIO` is last and has no suffix.
fn row_parts(row: &Row) -> Vec<(String, String)> {
    let mut parts = vec![row.small.parts(), row.large.parts(), row.simd.parts()];
    for jobs in &row.jobs {
        parts.push(jobs.portable.parts());
        parts.push(jobs.simd.parts());
    }
    parts.push((format_ratio(row.ratio()), String::new()));
    parts
}

/// The column widths of a table with rows named `names` and the thread
/// counts `jobs`, fixed before anything is measured: the name column fits
/// every name, every rate column is its heading or a [`RATE_WIDTH`] rate,
/// whichever is wider, followed by the [`SUFFIX_WIDTH`] spread slot, and
/// `RATIO` fits its heading and [`RATE_WIDTH`]. A wider rate widens only its
/// own row.
pub(crate) fn widths(names: &[&str], jobs: &[usize]) -> Vec<usize> {
    let headings = columns(jobs);
    let last = headings.len() - 1;
    headings
        .iter()
        .enumerate()
        .map(|(index, heading)| {
            let heading = heading.len();
            if index == 0 {
                names
                    .iter()
                    .map(|name| name.len())
                    .fold(heading, usize::max)
            } else if index == last {
                heading.max(RATE_WIDTH)
            } else {
                heading.max(RATE_WIDTH) + SUFFIX_WIDTH
            }
        })
        .collect()
}

/// `cells` as one table line with [`table_line`], names left-aligned and
/// everything else right-aligned, without trailing spaces.
fn line<S: AsRef<str>>(cells: &[S], widths: &[usize]) -> String {
    let mut align = vec![Align::Right; cells.len()];
    align[0] = Align::Left;
    let line = table_line(cells, widths, &align);
    format!("{}\n", line.trim_end())
}

/// The table's heading line for the thread counts `jobs`. A rate column's
/// heading is right-aligned over the rates, before the spread slot.
pub(crate) fn columns_line(jobs: &[usize], widths: &[usize]) -> String {
    let mut headings = columns(jobs);
    let last = headings.len() - 1;
    for heading in &mut headings[1..last] {
        heading.push_str(&" ".repeat(SUFFIX_WIDTH));
    }
    line(&headings, widths)
}

/// The table line of `row`. A rate is right-aligned in its column less the
/// [`SUFFIX_WIDTH`] slot, which holds the spread suffix or spaces, so the
/// rates of a column line up whether or not they have a suffix. Every cell
/// is padded here to its full width in characters, so the two-byte `±`
/// does not upset [`table_line`]'s byte-based padding.
pub(crate) fn row_line(row: &Row, widths: &[usize]) -> String {
    let parts = row_parts(row);
    let last = parts.len() - 1;
    let mut cells = vec![row.name.to_owned()];
    for (index, ((value, suffix), &width)) in parts.iter().zip(&widths[1..]).enumerate() {
        if index == last {
            cells.push(format!("{value:>width$}"));
        } else {
            let rate = width.saturating_sub(SUFFIX_WIDTH);
            cells.push(format!("{value:>rate$}{suffix:<SUFFIX_WIDTH$}"));
        }
    }
    line(&cells, widths)
}

/// The whole table for `rows` at the thread counts `jobs`.
#[cfg(test)]
pub(crate) fn table(rows: &[Row], jobs: &[usize]) -> String {
    let names = rows.iter().map(|row| row.name).collect::<Vec<_>>();
    let widths = widths(&names, jobs);
    let mut text = columns_line(jobs, &widths);
    for row in rows {
        text.push_str(&row_line(row, &widths));
    }
    text
}

/// `text` as a JSON string, quoted and escaped.
fn json_string(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(control));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// A finite number for JSON with `decimals` decimals; anything not finite,
/// which the measurement never produces, is `null`.
fn json_number(value: f64, decimals: usize) -> String {
    if value.is_finite() {
        format!("{value:.decimals$}")
    } else {
        "null".to_owned()
    }
}

/// A cell as JSON: `{"mib_per_s":..,"spread_percent":..}`, or `null` where
/// the measurement does not apply or the `simd` feature is not built.
fn json_cell(cell: Cell) -> String {
    match cell {
        Cell::Rate(rate) => format!(
            "{{\"mib_per_s\":{},\"spread_percent\":{}}}",
            json_number(rate.best, 3),
            json_number(rate.spread_percent(), 2)
        ),
        Cell::Skipped | Cell::NotBuilt => "null".to_owned(),
    }
}

/// The `--json` document: the run's facts, then one object per row, each on
/// its own line, and a final newline.
pub(crate) fn json(machine: &Machine, rows: &[Row]) -> String {
    let jobs = machine
        .jobs
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let cpus = machine
        .cpus
        .map_or_else(|| "null".to_owned(), |cpus| cpus.to_string());
    let mut text = format!(
        "{{\"version\":{JSON_VERSION},\"hasher_version\":{},\"arch\":{},\"os\":{},\
         \"cpus\":{cpus},\"simd_compiled\":{},\"jobs\":[{jobs}],\"size_mib\":{},\
         \"small_bytes\":{SMALL_BYTES},\"min_time_ms\":{},\"rounds\":{ROUNDS},\"algorithms\":[",
        json_string(machine.version),
        json_string(machine.arch),
        json_string(machine.os),
        machine.simd,
        machine.size_mib,
        machine.min_time_ms,
    );
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            text.push(',');
        }
        let jobs = row
            .jobs
            .iter()
            .map(|jobs| {
                format!(
                    "{{\"threads\":{},\"portable\":{},\"simd\":{}}}",
                    jobs.threads,
                    json_cell(jobs.portable),
                    json_cell(jobs.simd)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(
            text,
            "\n{{\"name\":{},\"small\":{},\"large\":{},\"simd\":{},\"jobs\":[{jobs}],\"ratio\":{}}}",
            json_string(row.name),
            json_cell(row.small),
            json_cell(row.large),
            json_cell(row.simd),
            json_number(row.ratio(), 3),
        );
    }
    if !rows.is_empty() {
        text.push('\n');
    }
    text.push_str("]}\n");
    text
}

/// The algorithms to measure: those named, or every one when none is,
/// without duplicates and sorted by canonical name.
pub(crate) fn selection(named: &[AlgorithmName]) -> Vec<Algorithm> {
    let mut algorithms: Vec<Algorithm> = if named.is_empty() {
        AlgorithmName::value_variants()
            .iter()
            .map(|name| name.algorithm())
            .collect()
    } else {
        named.iter().map(|name| name.algorithm()).collect()
    };
    algorithms.sort_by_key(|algorithm| algorithm.name());
    algorithms.dedup();
    algorithms
}

/// Hashes `input` with `hasher` in [`PIECE`]-byte updates.
fn digest_pieces(mut hasher: Hasher, input: &[u8]) -> Result<Digest, String> {
    for piece in black_box(input).chunks(PIECE) {
        hasher.update(piece).map_err(|error| error.to_string())?;
    }
    Ok(black_box(hasher.finalize()))
}

/// Measures every cell of `algorithm` over `large`, with each of the thread
/// counts `jobs` for the parallel cells. Every digest of the large input
/// must equal the first one; a difference is an error naming the algorithm.
pub(crate) fn measure(
    algorithm: Algorithm,
    large: &[u8],
    jobs: &[usize],
    min_time: Duration,
    clock: &mut impl Clock,
) -> Result<Row, String> {
    let name = algorithm.name();
    let fail = |message: String| format!("{name}: {message}");
    let simd = Execution::new().simd(true);
    let accelerated_hasher = || {
        Hasher::with_execution(algorithm, &Params::new(), &simd).map_err(|error| error.to_string())
    };
    let mut reference: Option<Digest> = None;
    let mut check = |digest: Digest| -> Result<(), String> {
        match &reference {
            None => reference = Some(digest),
            Some(first) if *first == digest => {}
            Some(_) => {
                return Err(
                    "the digests of the large input differ between back ends or thread counts"
                        .to_owned(),
                );
            }
        }
        Ok(())
    };

    let small_input = &large[..SMALL_BYTES.min(large.len())];
    let small = best_rate(clock, min_time, small_input.len(), || {
        let mut hasher = Hasher::new(algorithm);
        hasher
            .update(black_box(small_input))
            .map_err(|error| error.to_string())?;
        black_box(hasher.finalize());
        Ok::<(), String>(())
    })
    .map_err(fail)?;

    let large_rate = best_rate(clock, min_time, large.len(), || {
        check(digest_pieces(Hasher::new(algorithm), large)?)
    })
    .map_err(fail)?;

    let simd_built = hasher::simd_compiled();
    let accelerated = simd_built && algorithm.accelerated();
    let skipped = if simd_built {
        Cell::Skipped
    } else {
        Cell::NotBuilt
    };

    let simd_cell = if accelerated {
        Cell::Rate(
            best_rate(clock, min_time, large.len(), || {
                check(digest_pieces(accelerated_hasher()?, large)?)
            })
            .map_err(fail)?,
        )
    } else {
        skipped
    };
    let mut jobs_cells = Vec::with_capacity(jobs.len());
    for &threads in jobs {
        let parallel = algorithm.supports_parallel() && threads > 1;
        let portable = if parallel {
            Cell::Rate(
                best_rate(clock, min_time, large.len(), || {
                    let digest = Hasher::new(algorithm)
                        .digest_reader_parallel(black_box(large), threads)
                        .map_err(|error| error.to_string())?;
                    check(black_box(digest))
                })
                .map_err(fail)?,
            )
        } else {
            Cell::Skipped
        };
        let simd_jobs = if accelerated && parallel {
            Cell::Rate(
                best_rate(clock, min_time, large.len(), || {
                    let digest = accelerated_hasher()?
                        .digest_reader_parallel(black_box(large), threads)
                        .map_err(|error| error.to_string())?;
                    check(black_box(digest))
                })
                .map_err(fail)?,
            )
        } else {
            skipped
        };
        jobs_cells.push(JobsCells {
            threads,
            portable,
            simd: simd_jobs,
        });
    }
    Ok(Row {
        name,
        small: Cell::Rate(small),
        large: Cell::Rate(large_rate),
        simd: simd_cell,
        jobs: jobs_cells,
    })
}

/// Runs `hasher benchmark`. Without `--json` it writes the header and the
/// column line, then each row as it is measured, flushing after each; with
/// `--json` it writes only the JSON document at the end. A digest
/// disagreement is reported on `errors` with status 1, after the rows
/// already written, or with nothing on `output` for `--json`.
pub(crate) fn run(
    args: BenchmarkArgs,
    output: &mut impl Write,
    errors: &mut impl Write,
) -> io::Result<u8> {
    let algorithms = selection(&args.algorithm);
    let jobs = job_counts(&args.jobs);
    let machine = Machine {
        version: env!("CARGO_PKG_VERSION"),
        arch: std::env::consts::ARCH,
        os: std::env::consts::OS,
        cpus: std::thread::available_parallelism()
            .ok()
            .map(std::num::NonZero::get),
        simd: hasher::simd_compiled(),
        jobs: jobs.clone(),
        size_mib: args.size,
        min_time_ms: args.min_time,
    };
    let min_time = Duration::from_millis(args.min_time);
    let names = algorithms
        .iter()
        .map(|algorithm| algorithm.name())
        .collect::<Vec<_>>();
    let widths = widths(&names, &jobs);
    if !args.json {
        output.write_all(header(&machine).as_bytes())?;
        output.write_all(columns_line(&jobs, &widths).as_bytes())?;
        output.flush()?;
    }

    let large = (0..args.size * MIB)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<u8>>();
    let mut clock = SystemClock(Instant::now());
    let mut rows = Vec::with_capacity(algorithms.len());
    let mut failure = None;
    for algorithm in algorithms {
        match measure(algorithm, &large, &jobs, min_time, &mut clock) {
            Ok(row) => {
                if !args.json {
                    output.write_all(row_line(&row, &widths).as_bytes())?;
                    output.flush()?;
                }
                rows.push(row);
            }
            Err(message) => {
                failure = Some(message);
                break;
            }
        }
    }
    if args.json && failure.is_none() {
        output.write_all(json(&machine, &rows).as_bytes())?;
    }
    output.flush()?;
    if let Some(message) = failure {
        writeln!(errors, "hasher: {message}")?;
        errors.flush()?;
        return Ok(1);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::Parser;

    /// A clock that advances by `step` every time it is read.
    struct StepClock {
        now: Duration,
        step: Duration,
    }

    impl Clock for StepClock {
        fn now(&mut self) -> Duration {
            self.now += self.step;
            self.now
        }
    }

    /// A clock that advances by the next of `steps` on every read.
    struct ScriptedClock {
        now: Duration,
        steps: std::vec::IntoIter<Duration>,
    }

    impl Clock for ScriptedClock {
        fn now(&mut self) -> Duration {
            self.now += self.steps.next().expect("a scripted step");
            self.now
        }
    }

    /// A quiet rate: best and worst equal.
    fn quiet(rate: f64) -> Cell {
        Cell::Rate(Rate {
            best: rate,
            worst: rate,
        })
    }

    fn noisy(best: f64, worst: f64) -> Cell {
        Cell::Rate(Rate { best, worst })
    }

    fn one_count(threads: usize, portable: Cell, simd: Cell) -> Vec<JobsCells> {
        vec![JobsCells {
            threads,
            portable,
            simd,
        }]
    }

    fn rate_row(name: &'static str, rate: f64) -> Row {
        Row {
            name,
            small: quiet(rate),
            large: quiet(rate),
            simd: quiet(rate),
            jobs: one_count(4, quiet(rate), quiet(rate)),
        }
    }

    #[test]
    fn best_rate_with_zero_min_time_runs_one_pass_per_round() {
        let mut clock = StepClock {
            now: Duration::ZERO,
            step: Duration::from_millis(1),
        };
        let mut passes = 0;
        let rate = best_rate(&mut clock, Duration::ZERO, MIB, || {
            passes += 1;
            Ok::<(), ()>(())
        })
        .unwrap();
        assert_eq!(passes, ROUNDS);
        // One MiB per millisecond read.
        assert!((rate.best - 1000.0).abs() < 1e-6, "{rate:?}");
        assert!((rate.worst - 1000.0).abs() < 1e-6, "{rate:?}");
        assert!(rate.spread_percent().abs() < 1e-9, "{rate:?}");
    }

    #[test]
    fn best_rate_keeps_the_best_and_the_worst_round() {
        // Each round reads the clock twice with one pass between: the
        // rounds take 1 ms, 2 ms and 4 ms for one MiB each.
        let steps = [1, 1, 1, 2, 1, 4].map(Duration::from_millis).to_vec();
        let mut clock = ScriptedClock {
            now: Duration::ZERO,
            steps: steps.into_iter(),
        };
        let rate = best_rate(&mut clock, Duration::ZERO, MIB, || Ok::<(), ()>(())).unwrap();
        assert!((rate.best - 1000.0).abs() < 1e-6, "{rate:?}");
        assert!((rate.worst - 250.0).abs() < 1e-6, "{rate:?}");
        assert!((rate.spread_percent() - 75.0).abs() < 1e-9, "{rate:?}");
    }

    #[test]
    fn best_rate_repeats_until_the_min_time_and_keeps_the_best() {
        // The clock advances 1 ms per read; each round reads it once at the
        // start, so a 5 ms minimum takes batches 1, 1, 2, 1 before reaching it.
        let mut clock = StepClock {
            now: Duration::ZERO,
            step: Duration::from_millis(1),
        };
        let mut passes = 0;
        let rate = best_rate(&mut clock, Duration::from_millis(5), MIB, || {
            passes += 1;
            Ok::<(), ()>(())
        })
        .unwrap();
        assert!(passes >= ROUNDS * 2, "{passes}");
        assert!(rate.best > 0.0 && rate.best.is_finite(), "{rate:?}");
        assert!(rate.worst > 0.0 && rate.worst <= rate.best, "{rate:?}");
    }

    #[test]
    fn best_rate_waits_for_the_clock_to_move() {
        // A clock that moves only every third read.
        struct Coarse(u32);
        impl Clock for Coarse {
            fn now(&mut self) -> Duration {
                self.0 += 1;
                Duration::from_millis(u64::from(self.0 / 3))
            }
        }
        let rate = best_rate(&mut Coarse(0), Duration::ZERO, 64, || Ok::<(), ()>(())).unwrap();
        assert!(rate.best > 0.0 && rate.best.is_finite(), "{rate:?}");
    }

    #[test]
    fn best_rate_stops_at_the_first_error() {
        let mut clock = StepClock {
            now: Duration::ZERO,
            step: Duration::from_millis(1),
        };
        let mut passes = 0;
        let result = best_rate(&mut clock, Duration::ZERO, 64, || {
            passes += 1;
            if passes == 2 { Err("stop") } else { Ok(()) }
        });
        assert_eq!(result, Err("stop"));
        assert_eq!(passes, 2);
    }

    #[test]
    fn format_rate_drops_the_decimal_from_100_up() {
        assert_eq!(format_rate(0.04), "0.0");
        assert_eq!(format_rate(5.0), "5.0");
        assert_eq!(format_rate(99.94), "99.9");
        assert_eq!(format_rate(99.96), "100");
        assert_eq!(format_rate(100.0), "100");
        assert_eq!(format_rate(100.4), "100");
        assert_eq!(format_rate(2503.6), "2504");
    }

    #[test]
    fn spread_suffix_appears_above_five_percent_after_rounding() {
        let suffix = |worst: f64| {
            Rate {
                best: 1000.0,
                worst,
            }
            .spread_suffix()
        };
        assert_eq!(suffix(1000.0), "");
        assert_eq!(suffix(950.0), "");
        // 5.4 % rounds to 5: not shown.
        assert_eq!(suffix(946.0), "");
        // 5.5 % rounds to 6.
        assert_eq!(suffix(945.0), " ±6%");
        assert_eq!(suffix(930.0), " ±7%");
        // Capped at 99, so the suffix fits its five-character slot.
        assert_eq!(suffix(10.0), " ±99%");
        assert_eq!(suffix(0.0), " ±99%");
        assert_eq!(
            Rate {
                best: 0.0,
                worst: 0.0
            }
            .spread_percent(),
            0.0
        );
    }

    #[test]
    fn table_aligns_names_left_and_rates_right() {
        let rows = [
            Row {
                name: "crc32",
                small: quiet(812.25),
                large: quiet(1503.0),
                simd: quiet(20_481.0),
                jobs: one_count(4, quiet(9_999.9), quiet(123_456.0)),
            },
            Row {
                name: "sha256",
                small: quiet(99.94),
                large: quiet(400.0),
                simd: Cell::NotBuilt,
                jobs: one_count(4, Cell::Skipped, Cell::NotBuilt),
            },
            Row {
                name: "xxh3-128",
                small: quiet(7.25),
                large: quiet(100.0),
                simd: Cell::Skipped,
                jobs: one_count(4, Cell::Skipped, Cell::Skipped),
            },
        ];
        assert_eq!(
            table(&rows, &[4]),
            "NAME       SMALL        LARGE         SIMD         JOBS       SIMD+JOBS        RATIO\n\
             crc32        812         1503        20481        10000          123456       82.14x\n\
             sha256      99.9          400          n/a            -             n/a        1.00x\n\
             xxh3-128     7.3          100            -            -               -        1.00x\n"
        );
    }

    #[test]
    fn a_rate_wider_than_the_column_widens_only_its_row() {
        let text = table(
            &[rate_row("md5", 12_345_678.0), rate_row("sha1", 1.0)],
            &[4],
        );
        assert_eq!(
            text,
            "NAME   SMALL        LARGE         SIMD         JOBS       SIMD+JOBS        RATIO\n\
             md5   12345678       12345678       12345678       12345678        12345678        1.00x\n\
             sha1     1.0          1.0          1.0          1.0             1.0        1.00x\n"
        );
    }

    #[test]
    fn table_marks_a_large_spread_and_keeps_the_rates_aligned() {
        let rows = [
            Row {
                name: "crc32",
                small: quiet(812.0),
                large: noisy(1000.0, 930.0),
                simd: quiet(2000.0),
                jobs: one_count(4, quiet(3000.0), noisy(4000.0, 3950.0)),
            },
            rate_row("sha256", 400.0),
        ];
        assert_eq!(
            table(&rows, &[4]),
            "NAME     SMALL        LARGE         SIMD         JOBS       SIMD+JOBS        RATIO\n\
             crc32      812         1000 ±7%     2000         3000            4000        4.00x\n\
             sha256     400          400          400          400             400        1.00x\n"
        );
    }

    #[test]
    fn several_thread_counts_get_a_column_pair_each() {
        assert_eq!(
            columns(&[8]),
            [
                "NAME",
                "SMALL",
                "LARGE",
                "SIMD",
                "JOBS",
                "SIMD+JOBS",
                "RATIO"
            ]
        );
        assert_eq!(
            columns(&[2, 8]),
            [
                "NAME",
                "SMALL",
                "LARGE",
                "SIMD",
                "JOBS=2",
                "SIMD+JOBS=2",
                "JOBS=8",
                "SIMD+JOBS=8",
                "RATIO"
            ]
        );
        let row = Row {
            name: "crc32",
            small: quiet(800.0),
            large: quiet(1000.0),
            simd: quiet(2000.0),
            jobs: vec![
                JobsCells {
                    threads: 2,
                    portable: quiet(1900.0),
                    simd: quiet(3500.0),
                },
                JobsCells {
                    threads: 8,
                    portable: quiet(6920.0),
                    simd: quiet(5000.0),
                },
            ],
        };
        assert_eq!(
            table(&[row], &[2, 8]),
            "NAME    SMALL        LARGE         SIMD       JOBS=2       SIMD+JOBS=2       JOBS=8       SIMD+JOBS=8        RATIO\n\
             crc32     800         1000         2000         1900              3500         6920              5000        6.92x\n"
        );
    }

    #[test]
    fn ratio_is_the_fastest_large_input_cell_over_large() {
        let mut row = Row {
            name: "crc32",
            small: quiet(99_999.0),
            large: quiet(1000.0),
            simd: Cell::Skipped,
            jobs: one_count(1, Cell::Skipped, Cell::Skipped),
        };
        // SMALL does not count, and nothing else applies.
        assert_eq!(row.ratio(), 1.0);
        row.simd = quiet(500.0);
        assert_eq!(row.ratio(), 1.0);
        row.simd = quiet(2500.0);
        assert_eq!(row.ratio(), 2.5);
        row.jobs = vec![
            JobsCells {
                threads: 2,
                portable: quiet(1500.0),
                simd: quiet(4000.0),
            },
            JobsCells {
                threads: 4,
                portable: quiet(3000.0),
                simd: Cell::NotBuilt,
            },
        ];
        assert_eq!(row.ratio(), 4.0);
        assert_eq!(format_ratio(row.ratio()), "4.00x");
        assert_eq!(format_ratio(6.924), "6.92x");
        row.large = Cell::Skipped;
        assert_eq!(row.ratio(), 1.0);
    }

    fn machine() -> Machine {
        Machine {
            version: "1.2.3",
            arch: "aarch64",
            os: "macos",
            cpus: Some(10),
            simd: true,
            jobs: vec![4],
            size_mib: 64,
            min_time_ms: 200,
        }
    }

    #[test]
    fn header_lists_the_keys_in_order() {
        let machine = machine();
        assert_eq!(
            header(&machine),
            "hasher: 1.2.3\n\
             arch: aarch64\n\
             os: macos\n\
             cpus: 10\n\
             simd: built\n\
             jobs: 4\n\
             large input: 64 MiB\n\
             small input: 64 B\n\
             figures: MiB/s, best of three, in memory; they vary with other load on the machine\n\
             \n"
        );
        let unknown = Machine {
            cpus: None,
            simd: false,
            jobs: vec![2, 4, 8],
            ..machine
        };
        let text = header(&unknown);
        assert!(text.contains("\ncpus: unknown\n"), "{text}");
        assert!(text.contains("\nsimd: not built\n"), "{text}");
        assert!(text.contains("\njobs: 2,4,8\n"), "{text}");
    }

    #[test]
    fn json_writes_the_facts_and_one_object_per_row() {
        let machine = Machine {
            jobs: vec![2, 8],
            ..machine()
        };
        let rows = [
            Row {
                name: "crc32",
                small: noisy(812.25, 800.0),
                large: quiet(1000.0),
                simd: noisy(2000.0, 1500.0),
                jobs: vec![
                    JobsCells {
                        threads: 2,
                        portable: quiet(1900.0),
                        simd: quiet(3500.0),
                    },
                    JobsCells {
                        threads: 8,
                        portable: quiet(6920.0),
                        simd: Cell::Skipped,
                    },
                ],
            },
            Row {
                name: "sha256",
                small: quiet(99.5),
                large: quiet(400.0),
                simd: Cell::NotBuilt,
                jobs: vec![
                    JobsCells {
                        threads: 2,
                        portable: Cell::Skipped,
                        simd: Cell::NotBuilt,
                    },
                    JobsCells {
                        threads: 8,
                        portable: Cell::Skipped,
                        simd: Cell::NotBuilt,
                    },
                ],
            },
        ];
        assert_eq!(
            json(&machine, &rows),
            "{\"version\":1,\"hasher_version\":\"1.2.3\",\"arch\":\"aarch64\",\"os\":\"macos\",\
             \"cpus\":10,\"simd_compiled\":true,\"jobs\":[2,8],\"size_mib\":64,\
             \"small_bytes\":64,\"min_time_ms\":200,\"rounds\":3,\"algorithms\":[\n\
             {\"name\":\"crc32\",\
             \"small\":{\"mib_per_s\":812.250,\"spread_percent\":1.51},\
             \"large\":{\"mib_per_s\":1000.000,\"spread_percent\":0.00},\
             \"simd\":{\"mib_per_s\":2000.000,\"spread_percent\":25.00},\
             \"jobs\":[{\"threads\":2,\"portable\":{\"mib_per_s\":1900.000,\"spread_percent\":0.00},\
             \"simd\":{\"mib_per_s\":3500.000,\"spread_percent\":0.00}},\
             {\"threads\":8,\"portable\":{\"mib_per_s\":6920.000,\"spread_percent\":0.00},\
             \"simd\":null}],\"ratio\":6.920},\n\
             {\"name\":\"sha256\",\
             \"small\":{\"mib_per_s\":99.500,\"spread_percent\":0.00},\
             \"large\":{\"mib_per_s\":400.000,\"spread_percent\":0.00},\
             \"simd\":null,\
             \"jobs\":[{\"threads\":2,\"portable\":null,\"simd\":null},\
             {\"threads\":8,\"portable\":null,\"simd\":null}],\"ratio\":1.000}\n\
             ]}\n"
        );
        let empty = Machine {
            cpus: None,
            simd: false,
            ..machine
        };
        let text = json(&empty, &[]);
        assert!(
            text.ends_with(
                "\"cpus\":null,\"simd_compiled\":false,\"jobs\":[2,8],\"size_mib\":64,\
                 \"small_bytes\":64,\"min_time_ms\":200,\"rounds\":3,\"algorithms\":[]}\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("crc32"), "\"crc32\"");
        assert_eq!(
            json_string("a\"b\\c\nd\u{1}é"),
            "\"a\\\"b\\\\c\\nd\\u0001é\""
        );
        assert_eq!(json_number(f64::NAN, 3), "null");
        assert_eq!(json_number(f64::INFINITY, 3), "null");
        assert_eq!(json_number(1.5, 3), "1.500");
    }

    #[test]
    fn selection_sorts_and_removes_duplicates() {
        let picked = selection(&[
            AlgorithmName::Sha256,
            AlgorithmName::Crc32,
            AlgorithmName::Sha256,
            AlgorithmName::Adler32,
        ]);
        assert_eq!(
            picked,
            [Algorithm::Adler32, Algorithm::Crc32, Algorithm::Sha256]
        );
        let every = selection(&[]);
        let mut names = every
            .iter()
            .map(|algorithm| algorithm.name())
            .collect::<Vec<_>>();
        let sorted = {
            let mut sorted = names.clone();
            sorted.sort_unstable();
            sorted
        };
        assert_eq!(names, sorted);
        names.dedup();
        assert_eq!(names.len(), Algorithm::all().len());
    }

    fn parse(args: &[&str]) -> Result<BenchmarkArgs, clap::Error> {
        let cli = Cli::try_parse_from(["hasher", "benchmark"].iter().chain(args).copied())?;
        match cli.command {
            crate::cli::Command::Benchmark(args) => Ok(args),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn arguments_have_defaults_and_limits() {
        let defaults = parse(&[]).unwrap();
        assert!(defaults.algorithm.is_empty());
        assert_eq!(
            (
                defaults.jobs.clone(),
                defaults.size,
                defaults.min_time,
                defaults.json
            ),
            (vec![], 64, 200, false)
        );
        assert_eq!(job_counts(&defaults.jobs), [schedule::default_jobs()]);
        let given = parse(&[
            "-a",
            "sha256",
            "--algorithm",
            "b3",
            "-j",
            "4",
            "--size",
            "1024",
            "--min-time",
            "0",
            "--json",
        ])
        .unwrap();
        assert_eq!(
            given.algorithm,
            [AlgorithmName::Sha256, AlgorithmName::Blake3]
        );
        assert_eq!(
            (given.jobs, given.size, given.min_time, given.json),
            (vec![4], 1024, 0, true)
        );
        assert_eq!(
            parse(&["--size", "001", "--min-time", "10000"])
                .unwrap()
                .size,
            1
        );
        for args in [
            &["--size", "0"][..],
            &["--size", "1025"][..],
            &["--size", "+1"][..],
            &["--size", ""][..],
            &["--min-time", "10001"][..],
            &["--min-time", "-1"][..],
            &["--min-time", "1.5"][..],
            &["--jobs", "0"][..],
            &["--jobs", "33"][..],
            &["--jobs", "2,33"][..],
            &["--jobs", "2,,4"][..],
            &["--jobs", "2,"][..],
            &["--jobs", "2, 4"][..],
            &["-a", "nope"][..],
            &["file.bin"][..],
            &["--json=yes"][..],
        ] {
            let error = parse(args).expect_err("usage error");
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
        assert_eq!(
            parse_size("1025"),
            Err("expected an integer from 1 to 1024".to_owned())
        );
        assert_eq!(
            parse_min_time("10001"),
            Err("expected an integer from 0 to 10000".to_owned())
        );
        assert_eq!(parse_min_time("0"), Ok(0));
        assert_eq!(parse_min_time("000"), Ok(0));
    }

    #[test]
    fn several_jobs_values_are_sorted_and_deduplicated() {
        let args = parse(&["-j", "8,2", "--jobs", "4", "-j", "2"]).unwrap();
        assert_eq!(args.jobs, [8, 2, 4, 2]);
        assert_eq!(job_counts(&args.jobs), [2, 4, 8]);
        assert_eq!(job_counts(&[1]), [1]);
    }

    #[test]
    fn measure_fills_the_cells_that_apply() {
        let large = (0..2 * MIB).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
        let mut clock = StepClock {
            now: Duration::ZERO,
            step: Duration::from_millis(1),
        };
        let not_simd = if hasher::simd_compiled() {
            Cell::Skipped
        } else {
            Cell::NotBuilt
        };
        let row = measure(
            Algorithm::Sha3_256,
            &large,
            &[4],
            Duration::ZERO,
            &mut clock,
        )
        .unwrap();
        assert_eq!(row.name, "sha3-256");
        assert!(matches!(row.small, Cell::Rate(rate) if rate.best > 0.0));
        assert!(matches!(row.large, Cell::Rate(rate) if rate.best > 0.0));
        assert_eq!(row.simd, not_simd);
        assert_eq!(row.jobs, one_count(4, Cell::Skipped, not_simd));

        let row = measure(
            Algorithm::Crc32,
            &large,
            &[1, 4],
            Duration::ZERO,
            &mut clock,
        )
        .unwrap();
        assert_eq!(row.jobs.len(), 2);
        assert_eq!((row.jobs[0].threads, row.jobs[1].threads), (1, 4));
        assert_eq!(row.jobs[0].portable, Cell::Skipped);
        assert!(matches!(row.jobs[1].portable, Cell::Rate(rate) if rate.best > 0.0));
        if hasher::simd_compiled() && Algorithm::Crc32.accelerated() {
            assert!(matches!(row.simd, Cell::Rate(_)));
            assert_eq!(row.jobs[0].simd, Cell::Skipped);
            assert!(matches!(row.jobs[1].simd, Cell::Rate(_)));
        } else {
            assert_eq!(
                (row.simd, row.jobs[0].simd, row.jobs[1].simd),
                (not_simd, not_simd, not_simd)
            );
        }
    }
}
