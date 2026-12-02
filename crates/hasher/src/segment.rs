//! The engine that hashes one stream on several threads.
//!
//! The calling thread reads the stream in fixed-size segments and hands every
//! segment except the last to worker threads, which turn it into a partial
//! result with `work`. The caller passes the partials to `sink` strictly in
//! input order, then the last segment as raw bytes. The engine knows nothing
//! about the algorithm: a tree hash's partial is a subtree chaining value, a
//! combinable checksum's partial is the segment's checksum.
//!
//! A full segment is dispatched only after at least one further byte has been
//! read, so the sink always gets at least one byte after the last partial.
//! The last segment, short or full, is never dispatched. The first `Ok(0)`
//! from the reader ends the stream on every path: nothing is read after it.
//!
//! Workers are spawned lazily, inside one `std::thread::scope`, so none
//! outlives the call. No thread exists before the first dispatch, so a stream
//! that holds no full segment followed by more input spawns none. At each
//! dispatch, finished results are collected first; one more worker is spawned
//! only if every spawned worker still holds an unmerged segment and fewer than
//! `workers` exist. A failed spawn stops further attempts: the workers that
//! exist are used, and with none every segment goes to the sink as raw bytes
//! on the calling thread, in order.
//!
//! In flight: a segment counts from its dispatch until its partial has been
//! passed to the sink, and at most `spawned` segments are in flight, where
//! `spawned` is the number of workers spawned so far. That bounds the job
//! queue. Memory: at most `spawned + 1` segment buffers exist (the in-flight
//! ones, the one held back and the one being filled), or `spawned + 2` once a
//! spawn has failed; never more than `workers + 1`. Buffers are recycled.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Mutex, mpsc};
use std::thread;

use crate::UpdateError;

/// One piece of the stream, delivered to the sink in input order.
pub(crate) enum Piece<'a, P> {
    /// The partial result of a dispatched segment of `len` bytes.
    Partial { partial: P, len: u64 },
    /// Bytes to feed to the sequential state.
    Bytes(&'a [u8]),
}

#[cfg(test)]
thread_local! {
    /// Thread spawns `run` attempted on this thread.
    pub(crate) static SPAWN_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Segment buffers `run` allocated on this thread.
    pub(crate) static BUFFERS_ALLOCATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The most segments in flight at once in `run` on this thread.
    pub(crate) static MAX_IN_FLIGHT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Spawn attempts after this many are treated as failed, to test the fallback.
    pub(crate) static FAIL_SPAWNS_AFTER: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// A segment sent to a worker: its index in dispatch order, its offset in the
/// stream and its bytes, which come back with the result.
struct Job {
    index: u64,
    offset: u64,
    buffer: Vec<u8>,
}

enum Message<P> {
    Done {
        index: u64,
        partial: P,
        buffer: Vec<u8>,
    },
    /// A worker is unwinding from a panic in `work`; its job never completes.
    Panicked,
}

/// Owns a worker's result sender and reports a panic on the way out, so the
/// caller never waits for a result that cannot arrive.
struct PanicNotice<P> {
    results: mpsc::Sender<Message<P>>,
}

impl<P> Drop for PanicNotice<P> {
    fn drop(&mut self) {
        if thread::panicking() {
            let _ = self.results.send(Message::Panicked);
        }
    }
}

/// Hashes the rest of `reader` in segments of `segment_len` bytes on up to
/// `workers` scoped threads. Segment `i` starts at stream offset
/// `first_offset + i * segment_len`, which `work` receives with its bytes.
///
/// The reader stays on the calling thread. Interrupted reads are retried,
/// other read errors are returned, and an `UpdateError` from the sink, or a
/// segment offset that does not fit in a `u64`, becomes an `InvalidData`
/// error. After an error no segment is dispatched; the workers finish what
/// they hold and exit before this returns.
pub(crate) fn run<R, P, W, S>(
    reader: &mut R,
    workers: usize,
    segment_len: usize,
    first_offset: u64,
    work: &W,
    sink: S,
) -> io::Result<()>
where
    R: io::Read + ?Sized,
    P: Send,
    W: Fn(u64, &[u8]) -> P + Sync,
    S: FnMut(Piece<'_, P>) -> Result<(), UpdateError>,
{
    debug_assert!(segment_len > 0);
    let (job_sender, job_receiver) = mpsc::channel::<Job>();
    let job_receiver = Mutex::new(job_receiver);
    let jobs = &job_receiver;
    thread::scope(move |scope| {
        let (result_sender, results) = mpsc::channel::<Message<P>>();
        let mut pipeline = Pipeline {
            sink,
            results,
            ready: BTreeMap::new(),
            next_merge: 0,
            in_flight: 0,
            free: Vec::new(),
            segment_len,
            pool: Pool {
                scope,
                jobs,
                job_sender,
                work,
                result_sender,
                spawned: 0,
                limit: workers,
                failed: false,
            },
        };
        // Returning drops the job sender, which tells the workers to exit
        // once the queue is empty; the scope then joins them.
        pipeline.drive(reader, first_offset)
    })
}

/// The workers of one call: spawned on demand inside the scope.
struct Pool<'scope, 'env, P, W> {
    scope: &'scope thread::Scope<'scope, 'env>,
    jobs: &'env Mutex<mpsc::Receiver<Job>>,
    job_sender: mpsc::Sender<Job>,
    work: &'env W,
    /// Cloned for each new worker. Holding it means `recv` never reports a
    /// disconnect; a worker that panics sends `Message::Panicked` instead.
    result_sender: mpsc::Sender<Message<P>>,
    spawned: usize,
    limit: usize,
    failed: bool,
}

impl<'scope, 'env, P, W> Pool<'scope, 'env, P, W>
where
    P: Send + 'scope,
    W: Fn(u64, &[u8]) -> P + Sync,
{
    fn can_spawn(&self) -> bool {
        !self.failed && self.spawned < self.limit
    }

    /// Spawns one more worker if allowed; a failure stops further attempts.
    fn try_spawn(&mut self) {
        if !self.can_spawn() {
            return;
        }
        #[cfg(test)]
        {
            let attempts = SPAWN_ATTEMPTS.with(|count| {
                count.set(count.get() + 1);
                count.get()
            });
            if attempts > FAIL_SPAWNS_AFTER.with(std::cell::Cell::get) {
                self.failed = true;
                return;
            }
        }
        let notice = PanicNotice {
            results: self.result_sender.clone(),
        };
        let (jobs, work) = (self.jobs, self.work);
        let worker = move || work_loop(jobs, work, notice);
        match thread::Builder::new().spawn_scoped(self.scope, worker) {
            Ok(_) => self.spawned += 1,
            Err(_) => self.failed = true,
        }
    }
}

/// A worker: takes jobs until the queue is closed or the caller stops
/// listening for results.
fn work_loop<P, W>(jobs: &Mutex<mpsc::Receiver<Job>>, work: &W, notice: PanicNotice<P>)
where
    W: Fn(u64, &[u8]) -> P,
{
    loop {
        // The lock is held only while waiting for a job, never during `work`.
        let job = match jobs.lock() {
            Ok(receiver) => receiver.recv(),
            Err(_) => return,
        };
        let Ok(Job {
            index,
            offset,
            buffer,
        }) = job
        else {
            return;
        };
        let partial = work(offset, &buffer);
        let message = Message::Done {
            index,
            partial,
            buffer,
        };
        if notice.results.send(message).is_err() {
            return;
        }
    }
}

/// The caller's side of the engine: dispatch, in-order merging and buffer
/// recycling.
struct Pipeline<'scope, 'env, P, S, W> {
    sink: S,
    results: mpsc::Receiver<Message<P>>,
    /// Partials that arrived before an earlier segment's, by index.
    ready: BTreeMap<u64, (P, Vec<u8>)>,
    next_merge: u64,
    /// Segments dispatched and not yet passed to the sink; at most `pool.spawned`.
    in_flight: usize,
    free: Vec<Vec<u8>>,
    segment_len: usize,
    pool: Pool<'scope, 'env, P, W>,
}

impl<'scope, 'env, P, S, W> Pipeline<'scope, 'env, P, S, W>
where
    P: Send + 'scope,
    S: FnMut(Piece<'_, P>) -> Result<(), UpdateError>,
    W: Fn(u64, &[u8]) -> P + Sync,
{
    fn drive<R: io::Read + ?Sized>(&mut self, reader: &mut R, first_offset: u64) -> io::Result<()> {
        let segment = self.segment_len as u64;
        let mut next_index: u64 = 0;
        let mut current = self.buffer();
        let mut filled = fill(reader, &mut current)?;
        while filled == self.segment_len {
            self.collect()?;
            // Without room for one more segment, and no worker to add, wait
            // before reading ahead, so the buffers stay within `spawned + 1`.
            if self.pool.spawned > 0 && !self.pool.can_spawn() {
                while self.in_flight >= self.pool.spawned {
                    self.wait()?;
                }
            }
            let mut next = self.buffer();
            let next_filled = fill(reader, &mut next)?;
            if next_filled == 0 {
                // `current` is full and final: it goes to the sink as bytes.
                self.free.push(next);
                break;
            }
            let offset = next_index
                .checked_mul(segment)
                .and_then(|start| first_offset.checked_add(start))
                .ok_or_else(|| UpdateError::InputTooLong.into_io_error())?;
            self.dispatch(next_index, offset, current)?;
            next_index += 1;
            current = next;
            filled = next_filled;
        }
        while self.in_flight > 0 {
            self.wait()?;
        }
        (self.sink)(Piece::Bytes(&current[..filled])).map_err(UpdateError::into_io_error)
    }

    /// Sends a segment to a worker, spawning one if every worker holds an
    /// unmerged segment. With no worker at all, the segment goes to the sink.
    fn dispatch(&mut self, index: u64, offset: u64, buffer: Vec<u8>) -> io::Result<()> {
        if self.in_flight >= self.pool.spawned {
            self.pool.try_spawn();
        }
        if self.pool.spawned == 0 {
            // Nothing was ever dispatched, so this keeps input order.
            let result = (self.sink)(Piece::Bytes(&buffer));
            self.free.push(buffer);
            return result.map_err(UpdateError::into_io_error);
        }
        while self.in_flight >= self.pool.spawned {
            self.wait()?;
        }
        let job = Job {
            index,
            offset,
            buffer,
        };
        // The receiver lives until the scope ends, so this cannot fail.
        if self.pool.job_sender.send(job).is_err() {
            return Err(worker_lost());
        }
        self.in_flight += 1;
        #[cfg(test)]
        MAX_IN_FLIGHT.with(|max| max.set(max.get().max(self.in_flight)));
        Ok(())
    }

    fn buffer(&mut self) -> Vec<u8> {
        self.free.pop().unwrap_or_else(|| {
            #[cfg(test)]
            BUFFERS_ALLOCATED.with(|count| count.set(count.get() + 1));
            vec![0; self.segment_len]
        })
    }

    /// Takes every result that has already arrived, without blocking.
    fn collect(&mut self) -> io::Result<()> {
        while let Ok(message) = self.results.try_recv() {
            self.accept(message)?;
        }
        Ok(())
    }

    /// Waits for one result and accepts it.
    fn wait(&mut self) -> io::Result<()> {
        match self.results.recv() {
            Ok(message) => self.accept(message),
            Err(_) => Err(worker_lost()),
        }
    }

    /// Records a result, then passes every partial that is next in input
    /// order to the sink.
    fn accept(&mut self, message: Message<P>) -> io::Result<()> {
        match message {
            Message::Done {
                index,
                partial,
                buffer,
            } => {
                self.ready.insert(index, (partial, buffer));
            }
            Message::Panicked => return Err(worker_lost()),
        }
        while let Some((partial, buffer)) = self.ready.remove(&self.next_merge) {
            let len = buffer.len() as u64;
            self.free.push(buffer);
            self.next_merge += 1;
            self.in_flight -= 1;
            (self.sink)(Piece::Partial { partial, len }).map_err(UpdateError::into_io_error)?;
        }
        Ok(())
    }
}

/// Reads until `buffer` is full or the stream ends, retrying interrupted
/// reads. Returns the count; less than the buffer length only at EOF.
fn fill<R: io::Read + ?Sized>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Reads once into `buffer`, retrying interrupted reads. Returns the count, 0 at EOF.
#[cfg(feature = "blake3")]
pub(crate) fn read_once<R: io::Read + ?Sized>(
    reader: &mut R,
    buffer: &mut [u8],
) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// A worker panicked or vanished. The scope re-raises a worker's panic when
/// it joins the threads, so this error is seen only if no panic is pending.
fn worker_lost() -> io::Error {
    io::Error::other("a hashing thread stopped unexpectedly")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    /// Runs the engine with a partial that records its offset and bytes, and
    /// returns the sink's view of the stream.
    fn pieces(input: &[u8], workers: usize, segment_len: usize) -> Vec<(bool, u64, Vec<u8>)> {
        let mut seen = Vec::new();
        let mut offset = 100;
        let work = |at: u64, bytes: &[u8]| (at, bytes.to_vec());
        run(
            &mut &input[..],
            workers,
            segment_len,
            100,
            &work,
            |piece: Piece<'_, (u64, Vec<u8>)>| {
                match piece {
                    Piece::Partial { partial, len } => {
                        assert_eq!(partial.0, offset);
                        assert_eq!(len, partial.1.len() as u64);
                        offset += len;
                        seen.push((true, partial.0, partial.1));
                    }
                    Piece::Bytes(bytes) => {
                        seen.push((false, offset, bytes.to_vec()));
                        offset += bytes.len() as u64;
                    }
                }
                Ok(())
            },
        )
        .unwrap();
        seen
    }

    #[test]
    fn pieces_arrive_in_order_and_the_last_segment_is_never_dispatched() {
        let segment = 16;
        for workers in [1, 2, 3, 8] {
            for len in [0, 1, 15, 16, 17, 31, 32, 33, 48, 49, 160, 161] {
                let input = pattern(len);
                let seen = pieces(&input, workers, segment);
                let joined: Vec<u8> = seen.iter().flat_map(|piece| piece.2.clone()).collect();
                assert_eq!(joined, input, "{workers} workers, {len} bytes");
                let (last, partials) = seen.split_last().unwrap();
                assert!(!last.0, "the last piece is bytes");
                assert!(
                    partials
                        .iter()
                        .all(|piece| piece.0 && piece.2.len() == segment)
                );
                // Every full segment but a final one is dispatched.
                let expected = if len == 0 { 0 } else { (len - 1) / segment };
                assert_eq!(partials.len(), expected, "{workers} workers, {len} bytes");
                assert!(!last.2.is_empty() || len == 0);
            }
        }
    }

    #[test]
    fn without_workers_everything_is_bytes() {
        let input = pattern(100);
        let seen = pieces(&input, 0, 16);
        assert!(seen.iter().all(|piece| !piece.0));
        let joined: Vec<u8> = seen.iter().flat_map(|piece| piece.2.clone()).collect();
        assert_eq!(joined, input);
    }

    #[test]
    fn a_sink_error_stops_the_engine() {
        let input = pattern(1000);
        for workers in [1, 4] {
            let mut calls = 0;
            let error = run(
                &mut &input[..],
                workers,
                16,
                0,
                &|_, bytes: &[u8]| bytes.len(),
                |_: Piece<'_, usize>| {
                    calls += 1;
                    if calls == 3 {
                        Err(UpdateError::InputTooLong)
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(calls, 3);
        }
    }

    #[test]
    #[should_panic(expected = "a scoped thread panicked")]
    fn a_worker_panic_propagates_without_a_hang() {
        let input = pattern(1000);
        let _ = run(
            &mut &input[..],
            3,
            16,
            0,
            &|offset, _: &[u8]| {
                if offset == 64 {
                    panic!("work failed");
                }
                offset
            },
            |_: Piece<'_, u64>| Ok(()),
        );
    }

    use std::cell::Cell;
    use std::sync::Condvar;
    use std::time::{Duration, Instant};

    fn reset_stats() {
        SPAWN_ATTEMPTS.with(|count| count.set(0));
        BUFFERS_ALLOCATED.with(|count| count.set(0));
        MAX_IN_FLIGHT.with(|count| count.set(0));
        FAIL_SPAWNS_AFTER.with(|count| count.set(usize::MAX));
    }

    fn stat(cell: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
        cell.with(Cell::get)
    }

    /// Yields `chunk` pattern bytes, then `Ok(0)`, then `chunk` more, and so
    /// on, `rounds` times; counts reads after the first `Ok(0)`.
    struct NonStickyEof {
        chunk: usize,
        rounds: usize,
        given: usize,
        at_eof: bool,
        eof_seen: bool,
        reads_after_eof: usize,
    }

    impl NonStickyEof {
        fn new(chunk: usize, rounds: usize) -> Self {
            Self {
                chunk,
                rounds,
                given: 0,
                at_eof: false,
                eof_seen: false,
                reads_after_eof: 0,
            }
        }
    }

    impl io::Read for NonStickyEof {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.eof_seen {
                self.reads_after_eof += 1;
            }
            let round_end = self.chunk * (self.given / self.chunk + 1);
            if self.at_eof || self.given >= self.chunk * self.rounds {
                self.at_eof = false;
                self.eof_seen = true;
                return Ok(0);
            }
            let count = buffer.len().min(round_end - self.given);
            for (index, byte) in buffer[..count].iter_mut().enumerate() {
                *byte = ((self.given + index) % 251) as u8;
            }
            self.given += count;
            self.at_eof = self.given == round_end;
            Ok(count)
        }
    }

    #[test]
    fn the_first_eof_ends_the_stream_on_every_path() {
        for workers in [0, 3] {
            for fail_after in [0, usize::MAX] {
                reset_stats();
                FAIL_SPAWNS_AFTER.with(|count| count.set(fail_after));
                let mut reader = NonStickyEof::new(40, 3);
                let mut hashed = Vec::new();
                run(
                    &mut reader,
                    workers,
                    16,
                    0,
                    &|_, bytes: &[u8]| bytes.to_vec(),
                    |piece: Piece<'_, Vec<u8>>| {
                        match piece {
                            Piece::Partial { partial, .. } => hashed.extend(partial),
                            Piece::Bytes(bytes) => hashed.extend_from_slice(bytes),
                        }
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(hashed, pattern(40), "{workers} workers");
                assert_eq!(reader.reads_after_eof, 0, "{workers} workers");
            }
        }
    }

    #[test]
    fn no_thread_is_spawned_until_a_segment_is_dispatched() {
        for workers in [1, 4] {
            for (len, spawns) in [(0, 0), (15, 0), (16, 0), (17, 1)] {
                reset_stats();
                let seen = pieces(&pattern(len), workers, 16);
                assert_eq!(seen.iter().filter(|piece| piece.0).count(), spawns);
                assert_eq!(
                    stat(&SPAWN_ATTEMPTS),
                    spawns,
                    "{workers} workers, {len} bytes"
                );
            }
            for len in [33, 49, 65, 161, 1000] {
                reset_stats();
                let seen = pieces(&pattern(len), workers, 16);
                let dispatched = seen.iter().filter(|piece| piece.0).count();
                let spawned = stat(&SPAWN_ATTEMPTS);
                assert!(
                    spawned >= 1 && spawned <= workers.min(dispatched),
                    "{spawned}"
                );
            }
        }
    }

    #[test]
    fn in_flight_segments_and_buffers_stay_bounded() {
        let input = pattern(2000);
        for workers in [1, 2, 3, 8] {
            reset_stats();
            let seen = pieces(&input, workers, 16);
            assert_eq!(seen.iter().filter(|piece| piece.0).count(), 124);
            let spawned = stat(&SPAWN_ATTEMPTS);
            assert!(stat(&MAX_IN_FLIGHT) <= spawned);
            assert!(stat(&BUFFERS_ALLOCATED) <= spawned + 1);
            assert!(spawned <= workers);
        }
        // After a failed spawn, one more buffer may be held while waiting.
        for fail_after in [0, 1, 2] {
            reset_stats();
            FAIL_SPAWNS_AFTER.with(|count| count.set(fail_after));
            let seen = pieces(&input, 4, 16);
            let joined: Vec<u8> = seen.iter().flat_map(|piece| piece.2.clone()).collect();
            assert_eq!(joined, input);
            let spawned = fail_after;
            assert_eq!(stat(&SPAWN_ATTEMPTS), fail_after + 1);
            assert!(stat(&MAX_IN_FLIGHT) <= spawned);
            assert!(stat(&BUFFERS_ALLOCATED) <= spawned + 2);
            if fail_after == 0 {
                assert!(seen.iter().all(|piece| !piece.0), "no worker: all bytes");
            }
        }
    }

    #[test]
    fn out_of_order_completion_is_merged_in_input_order() {
        const SEGMENTS: usize = 4;
        reset_stats();
        let input = pattern(SEGMENTS * 16 + 1);
        let finished = (Mutex::new(Vec::new()), Condvar::new());
        let work = |offset: u64, _: &[u8]| {
            let (order, changed) = &finished;
            let mut order = order.lock().unwrap();
            if offset == 0 {
                // Segment 0 finishes only after every later segment has.
                let deadline = Instant::now() + Duration::from_secs(30);
                while order.len() < SEGMENTS - 1 {
                    let left = deadline.saturating_duration_since(Instant::now());
                    assert!(!left.is_zero(), "the later segments never finished");
                    order = changed.wait_timeout(order, left).unwrap().0;
                }
            }
            order.push(offset);
            changed.notify_all();
            offset
        };
        let mut merged = Vec::new();
        run(
            &mut &input[..],
            SEGMENTS,
            16,
            0,
            &work,
            |piece: Piece<'_, u64>| {
                if let Piece::Partial { partial, .. } = piece {
                    merged.push(partial);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(merged, [0, 16, 32, 48]);
        let order = finished.0.into_inner().unwrap();
        assert_eq!(order.last(), Some(&0));
        assert_eq!(stat(&SPAWN_ATTEMPTS), SEGMENTS);
    }

    #[test]
    fn an_overflowing_segment_offset_is_invalid_data() {
        let input = pattern(3 * 16 + 1);
        for workers in [0, 4] {
            let error = run(
                &mut &input[..],
                workers,
                16,
                u64::MAX - 20,
                &|offset, _: &[u8]| offset,
                |_: Piece<'_, u64>| Ok(()),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{workers}");
        }
    }

    #[test]
    #[should_panic(expected = "sink failed")]
    fn a_sink_panic_with_segments_in_flight_propagates_without_a_hang() {
        let input = pattern(1000);
        let mut partials = 0;
        let _ = run(
            &mut &input[..],
            3,
            16,
            0,
            &|offset, _: &[u8]| offset,
            |piece: Piece<'_, u64>| {
                if let Piece::Partial { .. } = piece {
                    partials += 1;
                    if partials == 2 {
                        panic!("sink failed");
                    }
                }
                Ok(())
            },
        );
    }
}
