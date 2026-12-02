use crate::{
    base64,
    cli::{self, HashArgs},
    expect::{self, DigestForm, Verdicts},
    label::{digest_line, path_label},
    schedule::{self, Executor, Outcome},
};
use clap::error::ErrorKind;
use std::{
    ffi::OsStr,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

/// Runs `hasher hash`.
pub(crate) fn run(
    args: HashArgs,
    stdin_is_terminal: bool,
    input: &mut impl Read,
    output: &mut impl Write,
    errors: &mut impl Write,
) -> io::Result<u8> {
    let params = match args.parameters.params("hash", args.algorithm) {
        Ok(params) => params,
        Err(error) => return cli::report(&error, output, errors),
    };
    let execution = match cli::execution("hash", args.performance.simd) {
        Ok(execution) => execution,
        Err(error) => return cli::report(&error, output, errors),
    };
    let paths = if args.files.is_empty() {
        if stdin_is_terminal {
            let help = cli::subcommand("hash").render_help().to_string();
            errors.write_all(help.as_bytes())?;
            errors.flush()?;
            return Ok(2);
        }
        vec![PathBuf::from("-")]
    } else {
        args.files
    };

    if paths.iter().filter(|path| is_stdin(path)).count() > 1 {
        let error = cli::usage_error(
            "hash",
            ErrorKind::ArgumentConflict,
            "stdin may appear only once",
        );
        return cli::report(&error, output, errors);
    }

    let jobs = cli::jobs(args.performance.jobs);
    if let Some(expected) = args.expect {
        let (path, expected) = match expect::one_input("hash", &paths, &expected).and_then(|path| {
            let form = DigestForm::from_flag(args.base64);
            expect::validate("hash", args.algorithm, &params, &expected, form)
                .map(|bytes| (path, bytes))
        }) {
            Ok(checked) => checked,
            Err(error) => return cli::report(&error, output, errors),
        };
        let verdicts = Verdicts {
            mismatch: "MISMATCH",
            quiet: false,
        };
        return expect::verify(
            &path,
            &expected,
            args.algorithm,
            &params,
            &execution,
            jobs,
            verdicts,
            input,
            output,
            errors,
        );
    }

    let algorithm = args.algorithm.algorithm();
    let in_base64 = args.base64;
    // Every file operand goes to `work`, which hashes a regular file and
    // returns any other open handle unread; stdin and those handles are read
    // here, on the calling thread, when the sink reaches them.
    let files = paths.iter().filter(|path| !is_stdin(path)).count();
    let executor = Executor::new(schedule::plan(jobs, files, false));

    let sequential = executor.is_sequential();
    // The `--jobs` limit is shared: with one input at a time (a sequential
    // plan) that input gets every job, and with a pool each input, pooled,
    // deferred or stdin alike, gets `jobs / threads`. `--jobs 1` gives 1, so
    // no library thread is started.
    let threads = schedule::inner_threads(jobs, executor.threads());
    let mut exit_code = 0;
    schedule::run(
        &paths,
        &executor,
        |path| !is_stdin(path),
        |path| {
            schedule::open_regular(path, sequential, |file| {
                cli::digest_reader(algorithm, &params, &execution, file, threads)
            })
        },
        |path, outcome| {
            let result = match outcome {
                Outcome::Done(result) => result,
                Outcome::Deferred(file) => {
                    cli::digest_reader(algorithm, &params, &execution, file, threads)
                }
                Outcome::Local => {
                    cli::digest_reader(algorithm, &params, &execution, &mut *input, threads)
                }
            };
            match result {
                Ok(digest) => {
                    let text = if in_base64 {
                        base64::encode(digest.as_bytes())
                    } else {
                        digest.to_hex()
                    };
                    writeln!(output, "{}", digest_line(&text, path.as_os_str()))?;
                }
                Err(error) => {
                    let label = path_label(path.as_os_str());
                    writeln!(errors, "hasher: {label}: {error}")?;
                    exit_code = 1;
                }
            }
            Ok::<_, io::Error>(())
        },
    )?;
    output.flush()?;
    errors.flush()?;
    Ok(exit_code)
}

fn is_stdin(path: &Path) -> bool {
    path.as_os_str() == OsStr::new("-")
}
