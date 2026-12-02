//! The bounded file scheduler behind `--jobs`.
//!
//! [`plan`] decides whether an invocation runs on the calling thread or on a
//! pool, [`Executor`] holds at most one pool for the invocation, and [`run`]
//! maps items in input-order windows and hands every outcome to a sink on the
//! calling thread in input order. A worker that opens something other than a
//! regular file returns the open handle as [`Outcome::Deferred`], and the sink
//! reads it on the calling thread, so streams are read in input order.

use rayon::{ThreadPool, ThreadPoolBuilder, prelude::*};
use std::{cell::OnceCell, fs::File, io, path::Path};

/// The largest accepted `--jobs` value and the cap on the default.
pub(crate) const MAX_JOBS: usize = 32;

/// A window holds at most this many items per pool thread.
pub(crate) const WINDOW_PER_THREAD: usize = 4;

/// The `--jobs` value used when the option is absent: the parallelism the
/// operating system reports, at most [`MAX_JOBS`], or 1 if it cannot be read.
pub(crate) fn default_jobs() -> usize {
    std::thread::available_parallelism().map_or(1, |count| count.get().min(MAX_JOBS))
}

/// Parses a `--jobs` value: unsigned decimal digits (leading zeros allowed)
/// for an integer from 1 to [`MAX_JOBS`], with no sign or space.
pub(crate) fn parse_jobs(text: &str) -> Result<u8, String> {
    let error = || format!("expected an integer from 1 to {MAX_JOBS}");
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error());
    }
    let digits = text.trim_start_matches('0');
    match digits.parse::<u8>() {
        Ok(jobs) if (1..=MAX_JOBS).contains(&usize::from(jobs)) => Ok(jobs),
        _ => Err(error()),
    }
}

/// How an invocation runs its file inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Every input on the calling thread, with no pool.
    Sequential,
    /// One pool of `threads` threads for the whole invocation.
    Pool { threads: usize },
}

/// Chooses the plan for `files` file operands (stdin not counted) under a
/// limit of `jobs`. One job, at most one file, and `--expect` run
/// sequentially; otherwise the pool has `min(jobs, files)` threads.
pub(crate) fn plan(jobs: usize, files: usize, expect: bool) -> Plan {
    if jobs <= 1 || files <= 1 || expect {
        Plan::Sequential
    } else {
        Plan::Pool {
            threads: jobs.min(files),
        }
    }
}

/// The threads one input may use inside the library
/// (`Hasher::digest_reader_parallel`) when `outer_threads` inputs are hashed
/// at once under a limit of `jobs`: `max(1, jobs / max(1, outer_threads))`,
/// so the inputs in flight never use more than about `jobs` threads together.
/// One job always gives 1, the plain sequential path.
pub(crate) fn inner_threads(jobs: usize, outer_threads: usize) -> usize {
    (jobs / outer_threads.max(1)).max(1)
}

/// What [`run`] hands to the sink for one item.
pub(crate) enum Outcome<R, D> {
    /// The result, computed by `work`.
    Done(R),
    /// Work opened something that must be read on the calling thread, such as
    /// a FIFO or a character device; the sink reads this handle.
    Deferred(D),
    /// The item was not given to `work` (for example stdin); the sink handles it.
    Local,
}

/// Opens `path` and hashes it with `hash` if it is a regular file. Anything
/// else that opens (a FIFO, a character device, a socket, a directory where
/// opening one succeeds) is returned unread as [`Outcome::Deferred`], so the
/// calling thread reads it in input order. An open error is the result.
///
/// With `sequential` (from [`Executor::is_sequential`]) every item already
/// runs on the calling thread in order, so the `fstat` is skipped and whatever
/// opens is hashed directly.
pub(crate) fn open_regular<R>(
    path: &Path,
    sequential: bool,
    hash: impl FnOnce(File) -> io::Result<R>,
) -> Outcome<io::Result<R>, File> {
    match File::open(path) {
        Err(error) => Outcome::Done(Err(error)),
        Ok(file) if sequential => Outcome::Done(hash(file)),
        Ok(file) => match file.metadata() {
            Ok(metadata) if metadata.is_file() => Outcome::Done(hash(file)),
            // Not a regular file, or its type is unknown: read it in order.
            _ => Outcome::Deferred(file),
        },
    }
}

#[cfg(test)]
thread_local! {
    /// Pools built by an [`Executor`] on this thread, for tests.
    pub(crate) static POOLS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Where [`run`] executes pool-eligible work: the calling thread, or one pool
/// of `threads` threads for the invocation, built at most once.
pub(crate) struct Executor {
    threads: usize,
    /// `None` inside means the operating system refused the threads; work then
    /// runs on the calling thread, which gives the same output.
    pool: OnceCell<Option<ThreadPool>>,
}

impl Executor {
    /// The executor for a known `plan`. Only [`Plan::Pool`] builds a pool, and
    /// builds it here.
    pub(crate) fn new(plan: Plan) -> Self {
        let threads = match plan {
            Plan::Sequential => 1,
            Plan::Pool { threads } => threads,
        };
        let executor = Self {
            threads,
            pool: OnceCell::new(),
        };
        executor.pool();
        executor
    }

    /// An executor for inputs that are not known in advance, such as the lines
    /// of sumfiles read one at a time: a pool of `jobs` threads is built when
    /// the first window with at least two items for `work` is ready, and never
    /// for one job.
    pub(crate) fn deferred(jobs: usize) -> Self {
        Self {
            threads: jobs.max(1),
            pool: OnceCell::new(),
        }
    }

    /// Whether every item runs on the calling thread.
    pub(crate) fn is_sequential(&self) -> bool {
        self.threads <= 1
    }

    /// The inputs this executor may hash at once: 1 for a sequential plan,
    /// the pool size otherwise (`jobs` for [`Executor::deferred`]), whether or
    /// not the pool has been built yet.
    pub(crate) fn threads(&self) -> usize {
        self.threads
    }

    /// The most items a window holds.
    fn window(&self) -> usize {
        WINDOW_PER_THREAD * self.threads
    }

    /// The pool, built on first use; `None` for one thread or if the build failed.
    fn pool(&self) -> Option<&ThreadPool> {
        if self.threads <= 1 {
            return None;
        }
        self.pool
            .get_or_init(|| {
                #[cfg(test)]
                POOLS_BUILT.with(|built| built.set(built.get() + 1));
                ThreadPoolBuilder::new()
                    .num_threads(self.threads)
                    .thread_name(|index| format!("hasher-{index}"))
                    .build()
                    .ok()
            })
            .as_ref()
    }
}

/// Passes every item of `items`, with its [`Outcome`], to `sink` in input
/// order on the calling thread.
///
/// An item for which `pooled` holds is mapped by `work`, which may run on a
/// pool thread; any other item is never given to `work` and reaches the sink
/// as [`Outcome::Local`]. Items are taken in windows of at most
/// `WINDOW_PER_THREAD * threads`; the `work` items of a window are mapped in
/// parallel (on the calling thread when there is only one), the window's
/// outcomes are emitted after the whole window has completed, and the next
/// window starts only after that. Items are pulled from the iterator as they
/// are needed, so at most one window is held at a time. When `sink` returns an
/// error, no further item is started and the error is returned. A panic in
/// `work` propagates to the caller.
pub(crate) fn run<I, R, D, E>(
    items: impl IntoIterator<Item = I>,
    executor: &Executor,
    pooled: impl Fn(&I) -> bool,
    work: impl Fn(&I) -> Outcome<R, D> + Sync,
    mut sink: impl FnMut(I, Outcome<R, D>) -> Result<(), E>,
) -> Result<(), E>
where
    I: Sync,
    R: Send,
    D: Send,
{
    if executor.threads <= 1 {
        for item in items {
            let outcome = if pooled(&item) {
                work(&item)
            } else {
                Outcome::Local
            };
            sink(item, outcome)?;
        }
        return Ok(());
    }
    let window = executor.window();
    let mut items = items.into_iter().peekable();
    let mut pending: Vec<(I, bool)> = Vec::with_capacity(window);
    while items.peek().is_some() {
        pending.extend(items.by_ref().take(window).map(|item| {
            let pooled = pooled(&item);
            (item, pooled)
        }));
        let mapped: Vec<&I> = pending
            .iter()
            .filter(|(_, pooled)| *pooled)
            .map(|(item, _)| item)
            .collect();
        // The pool is built, at most once, only for a window of two or more.
        let pool = if mapped.len() > 1 {
            executor.pool()
        } else {
            None
        };
        let outcomes: Vec<Outcome<R, D>> = match pool {
            // One task per item, so a slow item never holds others back.
            Some(pool) => pool.install(|| {
                mapped
                    .par_iter()
                    .with_max_len(1)
                    .map(|item| work(item))
                    .collect()
            }),
            None => mapped.iter().map(|item| work(item)).collect(),
        };
        let mut outcomes = outcomes.into_iter();
        for (item, pooled) in pending.drain(..) {
            let outcome = if pooled {
                outcomes.next().expect("one outcome per mapped item")
            } else {
                Outcome::Local
            };
            sink(item, outcome)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        time::Duration,
    };

    /// A generous bound so a scheduling bug fails the test instead of hanging it.
    const DEADLOCK: Duration = Duration::from_secs(60);

    fn pools_built() -> usize {
        POOLS_BUILT.with(|built| built.get())
    }

    /// The finished result of an outcome; panics on any other kind.
    fn done<R, D>(outcome: Outcome<R, D>) -> R {
        match outcome {
            Outcome::Done(result) => result,
            _ => panic!("expected a finished result"),
        }
    }

    /// Runs `items` with every item pooled and collects the results.
    fn collect<R: Send>(
        items: &[usize],
        executor: &Executor,
        work: impl Fn(&usize) -> R + Sync,
    ) -> Vec<(usize, R)> {
        let mut seen = Vec::new();
        run(
            items.iter().copied(),
            executor,
            |_| true,
            |item| Outcome::<R, ()>::Done(work(item)),
            |item, outcome| {
                seen.push((item, done(outcome)));
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        seen
    }

    #[test]
    fn plan_is_sequential_for_one_job() {
        assert_eq!(plan(1, 100, false), Plan::Sequential);
    }

    #[test]
    fn plan_caps_threads_at_the_file_count() {
        assert_eq!(plan(32, 3, false), Plan::Pool { threads: 3 });
        assert_eq!(plan(4, 100, false), Plan::Pool { threads: 4 });
        assert_eq!(plan(2, 2, false), Plan::Pool { threads: 2 });
    }

    #[test]
    fn plan_is_sequential_for_at_most_one_file() {
        assert_eq!(plan(8, 1, false), Plan::Sequential);
        assert_eq!(plan(8, 0, false), Plan::Sequential);
    }

    #[test]
    fn plan_is_sequential_for_expect() {
        assert_eq!(plan(8, 1, true), Plan::Sequential);
        assert_eq!(plan(8, 5, true), Plan::Sequential);
    }

    #[test]
    fn inner_threads_shares_the_job_limit_between_outer_threads() {
        for outer in [0, 1, 2, 8, 32] {
            assert_eq!(inner_threads(1, outer), 1, "outer {outer}");
        }
        assert_eq!(inner_threads(8, 1), 8);
        assert_eq!(inner_threads(8, 2), 4);
        assert_eq!(inner_threads(8, 3), 2);
        assert_eq!(inner_threads(8, 8), 1);
        // More outer threads than jobs still leaves one thread per input.
        assert_eq!(inner_threads(8, 9), 1);
        assert_eq!(inner_threads(2, 32), 1);
        // Zeros do not divide by zero.
        assert_eq!(inner_threads(8, 0), 8);
        assert_eq!(inner_threads(0, 0), 1);
        assert_eq!(inner_threads(0, 4), 1);
    }

    #[test]
    fn executor_threads_are_one_when_sequential_and_the_pool_size_otherwise() {
        assert_eq!(Executor::new(Plan::Sequential).threads(), 1);
        assert_eq!(Executor::new(Plan::Pool { threads: 3 }).threads(), 3);
        assert_eq!(Executor::deferred(0).threads(), 1);
        assert_eq!(Executor::deferred(5).threads(), 5);
    }

    #[test]
    fn parse_jobs_accepts_unsigned_decimal_from_1_to_32() {
        assert_eq!(parse_jobs("1"), Ok(1));
        assert_eq!(parse_jobs("32"), Ok(32));
        assert_eq!(parse_jobs("08"), Ok(8));
        assert_eq!(parse_jobs("0004"), Ok(4));
        for text in [
            "", "0", "00", "33", "256", "+4", "-1", " 4", "4 ", "x", "0x4", "4.0", "1_0",
        ] {
            assert_eq!(
                parse_jobs(text),
                Err("expected an integer from 1 to 32".to_owned()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn default_jobs_is_within_range() {
        assert!((1..=MAX_JOBS).contains(&default_jobs()));
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_hashes_regular_files_and_defers_everything_else() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sequential = false;
        let length = |file: File| file.metadata().map(|metadata| metadata.len());
        assert!(matches!(
            open_regular(&dir.join("Cargo.toml"), sequential, length),
            Outcome::Done(Ok(length)) if length > 0
        ));
        assert!(matches!(
            open_regular(&dir.join("no such file"), sequential, length),
            Outcome::Done(Err(error)) if error.kind() == io::ErrorKind::NotFound
        ));
        let never = |_: File| -> io::Result<()> { panic!("a deferred handle is not read") };
        assert!(matches!(
            open_regular(Path::new("/dev/null"), sequential, never),
            Outcome::Deferred(_)
        ));
        // A directory either fails to open or is deferred, never hashed.
        assert!(!matches!(
            open_regular(dir, sequential, never),
            Outcome::Done(Ok(()))
        ));
        // A sequential executor hashes whatever opens, on the calling thread.
        assert!(Executor::new(Plan::Sequential).is_sequential());
        assert!(!Executor::deferred(2).is_sequential());
        assert!(matches!(
            open_regular(Path::new("/dev/null"), true, length),
            Outcome::Done(Ok(0))
        ));
    }

    #[test]
    fn sequential_plan_builds_no_pool_and_a_pool_plan_builds_one() {
        POOLS_BUILT.with(|built| built.set(0));
        let executor = Executor::new(Plan::Sequential);
        assert!(executor.pool().is_none());
        collect(&[1, 2, 3], &executor, |item| item * 2);
        assert_eq!(pools_built(), 0);
        let executor = Executor::new(Plan::Pool { threads: 2 });
        assert_eq!(pools_built(), 1);
        // Several batches share the one pool.
        for _ in 0..3 {
            collect(&[1, 2, 3], &executor, |item| item * 2);
        }
        assert_eq!(pools_built(), 1);
    }

    #[test]
    fn a_deferred_executor_builds_its_pool_for_the_first_window_of_two() {
        POOLS_BUILT.with(|built| built.set(0));
        let executor = Executor::deferred(1);
        collect(&[1, 2, 3, 4], &executor, |item| item * 2);
        assert_eq!(pools_built(), 0);
        let executor = Executor::deferred(4);
        // Windows with at most one item for `work` run on the calling thread.
        collect(&[1], &executor, |item| item * 2);
        let mut seen = Vec::new();
        run(
            [1, 0, 0, 0],
            &executor,
            |&item| item != 0,
            |&item| Outcome::<_, ()>::Done(item),
            |item, outcome| {
                seen.push(match outcome {
                    Outcome::Done(result) => result,
                    Outcome::Local => 100 + item,
                    Outcome::Deferred(()) => unreachable!(),
                });
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        assert_eq!(seen, [1, 100, 100, 100]);
        assert_eq!(pools_built(), 0);
        for _ in 0..2 {
            collect(&[1, 2], &executor, |item| item * 2);
        }
        assert_eq!(pools_built(), 1);
    }

    #[test]
    fn sequential_runs_in_order_on_the_calling_thread() {
        let caller = std::thread::current().id();
        let seen = collect(&[0, 1, 2, 3], &Executor::new(Plan::Sequential), |&item| {
            assert_eq!(std::thread::current().id(), caller);
            item
        });
        assert_eq!(seen, [(0, 0), (1, 1), (2, 2), (3, 3)]);
    }

    #[test]
    fn local_and_deferred_items_reach_the_sink_in_order_on_the_calling_thread() {
        let executor = Executor::new(Plan::Pool { threads: 3 });
        let caller = std::thread::current().id();
        // Multiples of 5 are local; multiples of 3 are deferred by `work`.
        let items: Vec<usize> = (1..100).collect();
        let worked = Mutex::new(Vec::new());
        let mut seen = Vec::new();
        run(
            items.iter().copied(),
            &executor,
            |&item| item % 5 != 0,
            |&item| {
                assert_ne!(item % 5, 0, "a local item reached work");
                worked.lock().unwrap().push(item);
                if item % 3 == 0 {
                    Outcome::Deferred(item * 10)
                } else {
                    Outcome::Done(item)
                }
            },
            |item, outcome| {
                assert_eq!(std::thread::current().id(), caller);
                let result = match outcome {
                    Outcome::Done(result) => result,
                    Outcome::Deferred(handle) => handle + 1,
                    Outcome::Local => 0,
                };
                seen.push((item, result));
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        let expected: Vec<_> = items
            .iter()
            .map(|&item| {
                let result = match (item % 5, item % 3) {
                    (0, _) => 0,
                    (_, 0) => item * 10 + 1,
                    _ => item,
                };
                (item, result)
            })
            .collect();
        assert_eq!(seen, expected);
        assert_eq!(worked.into_inner().unwrap().len(), 99 - 19);
    }

    #[test]
    fn results_reach_the_sink_in_input_order_when_work_finishes_out_of_order() {
        let executor = Executor::new(Plan::Pool { threads: 2 });
        let items: Vec<usize> = (0..8).collect();
        // Item 0 waits until item 5, in the same window, has finished.
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let done_rx = Mutex::new(done_rx);
        let done_tx = Mutex::new(done_tx);
        let finished = Mutex::new(Vec::new());
        let caller = std::thread::current().id();
        let seen = collect(&items, &executor, |&item| {
            assert_ne!(std::thread::current().id(), caller);
            if item == 0 {
                done_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(DEADLOCK)
                    .expect("item 5 finished");
            }
            finished.lock().unwrap().push(item);
            if item == 5 {
                done_tx.lock().unwrap().send(()).unwrap();
            }
            item * 10
        });
        let finished = finished.into_inner().unwrap();
        let position = |wanted| finished.iter().position(|&item| item == wanted).unwrap();
        assert!(position(5) < position(0), "{finished:?}");
        assert_eq!(
            seen,
            (0..8).map(|item| (item, item * 10)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_failing_item_does_not_stop_later_items() {
        let executor = Executor::new(Plan::Pool { threads: 3 });
        let items: Vec<usize> = (0..30).collect();
        let fallible = |item: usize| if item % 7 == 2 { Err(item) } else { Ok(item) };
        let seen = collect(&items, &executor, |&item| fallible(item));
        let expected: Vec<_> = (0..30).map(|item| (item, fallible(item))).collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn a_sink_error_stops_further_windows_and_is_returned() {
        let threads = 2;
        let window = WINDOW_PER_THREAD * threads;
        for failing in [3, window + 3, 3 * window] {
            let executor = Executor::new(Plan::Pool { threads });
            let items: Vec<usize> = (0..window * 5).collect();
            let started = AtomicUsize::new(0);
            let mut sunk = 0;
            let result = run(
                items.iter().copied(),
                &executor,
                |_| true,
                |_| {
                    started.fetch_add(1, Ordering::SeqCst);
                    Outcome::<(), ()>::Done(())
                },
                |item, _| {
                    sunk += 1;
                    if item == failing {
                        Err("write failed")
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(result, Err("write failed"));
            assert_eq!(sunk, failing + 1);
            assert_eq!(
                started.load(Ordering::SeqCst),
                (failing / window + 1) * window
            );
        }
    }

    #[test]
    fn a_panic_in_work_propagates_and_the_executor_stays_usable() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let executor = Executor::new(Plan::Pool { threads: 3 });
        let items: Vec<usize> = (0..40).collect();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            collect(&items, &executor, |&item| {
                assert_ne!(item, 17, "work panicked");
                item
            })
        }));
        let message = outcome.expect_err("the panic reaches the caller");
        let message = message
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(message.contains("work panicked"), "{message}");
        // The same pool still runs later batches.
        let seen = collect(&items, &executor, |&item| item + 1);
        assert_eq!(
            seen,
            items
                .iter()
                .map(|&item| (item, item + 1))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_pooled_run_leaves_the_global_pool_uninitialised() {
        // No other test in this binary touches Rayon's global pool, and this is
        // the only test that builds it.
        let executor = Executor::new(Plan::Pool { threads: 2 });
        collect(&(0..20).collect::<Vec<_>>(), &executor, |&item| item);
        drop(executor);
        ThreadPoolBuilder::new()
            .num_threads(1)
            .build_global()
            .expect("the global pool was not initialised");
    }

    #[test]
    fn concurrency_and_pending_windows_are_bounded() {
        for threads in [2, 3, 5] {
            let window = WINDOW_PER_THREAD * threads;
            let executor = Executor::new(Plan::Pool { threads });
            let items: Vec<usize> = (0..window * 4 + 3).collect();
            let running = AtomicUsize::new(0);
            let most_running = AtomicUsize::new(0);
            let emitted = AtomicUsize::new(0);
            let early_start = AtomicBool::new(false);
            run(
                items.iter().copied(),
                &executor,
                |_| true,
                |&item| {
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most_running.fetch_max(now, Ordering::SeqCst);
                    // Every item of earlier windows must have been emitted.
                    if emitted.load(Ordering::SeqCst) < item / window * window {
                        early_start.store(true, Ordering::SeqCst);
                    }
                    std::thread::yield_now();
                    running.fetch_sub(1, Ordering::SeqCst);
                    Outcome::<(), ()>::Done(())
                },
                |_, _| {
                    emitted.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ()>(())
                },
            )
            .unwrap();
            assert_eq!(emitted.load(Ordering::SeqCst), items.len());
            assert!(most_running.load(Ordering::SeqCst) <= threads);
            assert!(!early_start.load(Ordering::SeqCst), "threads {threads}");
        }
    }
}
