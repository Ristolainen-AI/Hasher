//! The whole-input buffer of the algorithms that cannot be computed in one
//! streaming pass: MurmurHash2 starts from `seed ^ len`, so its first step
//! needs the total length, and CityHash64 starts an input over 64 bytes from
//! its last 64 bytes and its length. Such an algorithm appends every update here and
//! computes its result in `finalize`.
//!
//! Each algorithm passes its own limit to [`Buffered::update`]:
//! `murmur2.rs:INPUT_MAX` (2^31 - 1 bytes, the reference's `int len`) and
//! `cityhash64.rs:INPUT_MAX` (4 GiB). The limits are `u64`, so they can be
//! stated on 32-bit targets, where 4 GiB does not fit a `usize`. A `Vec<u8>`
//! holds at most `isize::MAX` bytes, so the buffer holds at most
//! `min(limit, isize::MAX)` bytes ([`effective_limit`]): on a 64-bit target
//! that is the limit itself, and on a 32-bit target at most 2^31 - 1 bytes,
//! in practice less, because the allocation fails first. An update that
//! would pass that is [`UpdateError::InputTooLong`], one whose memory cannot
//! be allocated is [`UpdateError::OutOfMemory`], and either leaves the buffer
//! unchanged.

use crate::UpdateError;

/// The smallest capacity the buffer grows to, so that byte-at-a-time updates
/// do not reallocate for every byte at the start.
const MIN_CAPACITY: u64 = 64;

/// The most bytes the buffer holds for `limit`: `limit`, but at most
/// `isize::MAX`, the most a `Vec<u8>` can hold (2^63 - 1 bytes on a 64-bit
/// target, 2^31 - 1 on a 32-bit one). The result always fits a `usize`.
pub(crate) const fn effective_limit(limit: u64) -> u64 {
    let vec_max = isize::MAX as u64;
    if limit < vec_max { limit } else { vec_max }
}

/// The capacities to try, in order, when an update needs `total` bytes and
/// the buffer has `capacity` (`total > capacity`, `total <= limit`): first
/// the geometric target, `total` or twice the capacity (at least
/// [`MIN_CAPACITY`]), whichever is larger, but at most `limit`, as `Vec`
/// grows; then, if that differs, exactly `total`. The exact retry matters
/// when the doubled reservation cannot be allocated (on a 32-bit target,
/// growing towards 2^31 - 1 bytes needs the old and the new buffer at
/// once), so an input the limit admits is not rejected for the doubling.
fn reservation_targets(total: u64, capacity: u64, limit: u64) -> (u64, Option<u64>) {
    let geometric = total
        .max(capacity.saturating_mul(2))
        .max(MIN_CAPACITY)
        .min(limit);
    (geometric, (geometric != total).then_some(total))
}

/// The input received so far, in order.
pub(crate) struct Buffered {
    bytes: Vec<u8>,
}

impl Buffered {
    /// An empty buffer; it allocates nothing until the first non-empty update.
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Appends `bytes`. Fails, leaving the buffer unchanged, with
    /// [`UpdateError::InputTooLong`] when the total would exceed
    /// [`effective_limit`]`(limit)`, and with [`UpdateError::OutOfMemory`]
    /// when the memory cannot be allocated. The unit tests pass a small
    /// `limit`.
    pub(crate) fn update(&mut self, bytes: &[u8], limit: u64) -> Result<(), UpdateError> {
        self.update_with(bytes, limit, |buffer, additional| {
            buffer.try_reserve_exact(additional).is_ok()
        })
    }

    /// [`Buffered::update`] with the reservation as an argument:
    /// `try_reserve(buffer, additional)` reserves room for `additional` more
    /// bytes and returns whether it could, leaving `buffer` as it was when it
    /// could not, as `Vec::try_reserve_exact` does. The unit tests pass one
    /// that fails, to reach the allocation failure without exhausting memory.
    fn update_with(
        &mut self,
        bytes: &[u8],
        limit: u64,
        mut try_reserve: impl FnMut(&mut Vec<u8>, usize) -> bool,
    ) -> Result<(), UpdateError> {
        let limit = effective_limit(limit);
        // Both lengths are at most `isize::MAX`, so the sum cannot overflow
        // a `u64`; the arithmetic is in `u64` so a limit above `usize::MAX`
        // on a 32-bit target is compared, not truncated.
        let len = self.bytes.len() as u64;
        let total = len
            .checked_add(bytes.len() as u64)
            .filter(|&total| total <= limit)
            .ok_or(UpdateError::InputTooLong)?;
        let capacity = self.bytes.capacity() as u64;
        if total > capacity {
            let (geometric, exact) = reservation_targets(total, capacity, limit);
            // Both targets are at most `limit <= isize::MAX`, so they fit a
            // `usize`. A failed reservation leaves the `Vec` as it was, so
            // the exact retry starts from the same state.
            let mut reserve = |bytes: &mut Vec<u8>, target: u64| {
                usize::try_from(target - len)
                    .ok()
                    .is_some_and(|additional| try_reserve(bytes, additional))
            };
            if !reserve(&mut self.bytes, geometric)
                && !exact.is_some_and(|target| reserve(&mut self.bytes, target))
            {
                return Err(UpdateError::OutOfMemory);
            }
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    /// The whole input.
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffered_keeps_every_update_in_order() {
        let mut buffer = Buffered::new();
        for piece in [&b"a"[..], b"", b"bc", b"defgh"] {
            buffer.update(piece, u64::MAX).unwrap();
        }
        assert_eq!(buffer.as_slice(), b"abcdefgh");
    }

    #[test]
    fn buffered_accepts_exactly_the_limit_and_rejects_one_more_byte() {
        let mut buffer = Buffered::new();
        assert_eq!(buffer.update(b"0123456", 10), Ok(()));
        assert_eq!(buffer.update(b"789", 10), Ok(()));
        assert_eq!(buffer.as_slice(), b"0123456789");
        // A rejected update leaves the buffer unchanged, also an empty one.
        assert_eq!(buffer.update(b"a", 10), Err(UpdateError::InputTooLong));
        assert_eq!(buffer.update(b"", 10), Ok(()));
        assert_eq!(buffer.as_slice(), b"0123456789");
    }

    #[test]
    fn buffered_rejects_one_update_past_the_limit_without_appending() {
        let mut buffer = Buffered::new();
        buffer.update(b"abc", 10).unwrap();
        assert_eq!(
            buffer.update(b"01234567", 10),
            Err(UpdateError::InputTooLong)
        );
        assert_eq!(buffer.as_slice(), b"abc");
        assert_eq!(buffer.update(b"0123456", 10), Ok(()));
        assert_eq!(buffer.as_slice(), b"abc0123456");
    }

    #[test]
    fn buffered_limit_below_the_length_is_an_error() {
        let mut buffer = Buffered::new();
        buffer.update(b"ab", u64::MAX).unwrap();
        assert_eq!(buffer.update(b"c", 1), Err(UpdateError::InputTooLong));
        assert_eq!(buffer.as_slice(), b"ab");
    }

    #[test]
    fn buffered_capacity_never_exceeds_the_limit() {
        let limit = 1000;
        let mut buffer = Buffered::new();
        for _ in 0..limit {
            buffer.update(b"x", limit).unwrap();
            assert!(
                buffer.bytes.capacity() as u64 <= limit,
                "{}",
                buffer.bytes.capacity()
            );
        }
        assert_eq!(buffer.as_slice().len() as u64, limit);
        assert_eq!(buffer.update(b"x", limit), Err(UpdateError::InputTooLong));
    }

    #[test]
    fn buffered_capacity_never_exceeds_the_limit_from_a_large_update() {
        let mut buffer = Buffered::new();
        buffer.update(&[1; 100], 150).unwrap();
        buffer.update(&[2; 10], 150).unwrap();
        assert!(
            buffer.bytes.capacity() <= 150,
            "{}",
            buffer.bytes.capacity()
        );
        buffer.update(&[3; 40], 150).unwrap();
        assert_eq!(buffer.as_slice().len(), 150);
        assert!(
            buffer.bytes.capacity() <= 150,
            "{}",
            buffer.bytes.capacity()
        );
    }

    /// The order of the reservations `update` tries; the tests below force
    /// the allocation failures through `update_with`.
    #[test]
    fn buffered_reservation_targets_double_then_fall_back_to_exact() {
        // Plenty of room below the limit: double, then exactly the total.
        assert_eq!(reservation_targets(1000, 800, 1 << 32), (1600, Some(1000)));
        // At least the minimum capacity first.
        assert_eq!(reservation_targets(3, 0, 1 << 32), (64, Some(3)));
        // The doubled target is above the limit: the limit, then exact.
        assert_eq!(reservation_targets(1000, 800, 1200), (1200, Some(1000)));
        // The total is the geometric target (larger than double, or equal
        // to the limit): one exact reservation, no retry.
        assert_eq!(reservation_targets(5000, 800, 1 << 32), (5000, None));
        assert_eq!(reservation_targets(1200, 800, 1200), (1200, None));
        // The candidates never exceed the limit.
        let limit = (1 << 31) - 1;
        let total = (1 << 30) + 2;
        assert_eq!(
            reservation_targets(total, total - 1, limit),
            (limit, Some(total))
        );
    }

    #[test]
    fn buffered_effective_limit_is_at_most_isize_max() {
        assert_eq!(effective_limit(0), 0);
        assert_eq!(effective_limit(10), 10);
        assert_eq!(effective_limit((1 << 31) - 1), (1 << 31) - 1);
        assert_eq!(effective_limit(u64::MAX), isize::MAX as u64);
        // 4 GiB is the CityHash64 limit; on a 32-bit target a `Vec` cannot
        // hold it, and the buffer stops at 2^31 - 1 bytes.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(effective_limit(1 << 32), 1 << 32);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(effective_limit(1 << 32), (1 << 31) - 1);
        assert!(usize::try_from(effective_limit(u64::MAX)).is_ok());
    }

    #[test]
    fn buffered_limit_above_isize_max_accepts_updates() {
        let mut buffer = Buffered::new();
        buffer.update(b"abc", u64::MAX).unwrap();
        buffer.update(b"def", 1 << 32).unwrap();
        assert_eq!(buffer.as_slice(), b"abcdef");
    }

    /// A reservation that always fails is `OutOfMemory`, not `InputTooLong`,
    /// and leaves the buffer, its length and its capacity unchanged.
    #[test]
    fn buffered_failed_allocation_is_out_of_memory_and_changes_nothing() {
        let mut buffer = Buffered::new();
        buffer.update(b"abc", 1000).unwrap();
        let capacity = buffer.bytes.capacity();
        let mut attempts = Vec::new();
        let result = buffer.update_with(&[7; 100], 1000, |_, additional| {
            attempts.push(additional);
            false
        });
        assert_eq!(result, Err(UpdateError::OutOfMemory));
        // The doubled capacity first (128 bytes, 3 held), then exactly the
        // total of 103.
        assert_eq!(attempts, [125, 100]);
        assert_eq!(buffer.as_slice(), b"abc");
        assert_eq!(buffer.bytes.capacity(), capacity);
        // The limit is checked before any allocation: past it, the error is
        // `InputTooLong` and no reservation is tried.
        let result = buffer.update_with(&[7; 998], 1000, |_, _| panic!("reserved"));
        assert_eq!(result, Err(UpdateError::InputTooLong));
        assert_eq!(buffer.as_slice(), b"abc");
        // The buffer still works afterwards.
        buffer.update(b"def", 1000).unwrap();
        assert_eq!(buffer.as_slice(), b"abcdef");
    }

    /// When only the doubled reservation fails, the exact retry succeeds and
    /// the update is applied.
    #[test]
    fn buffered_failed_doubling_falls_back_to_the_exact_size() {
        let mut buffer = Buffered::new();
        buffer.update(&[1; 64], 1000).unwrap();
        assert_eq!(buffer.bytes.capacity(), 64);
        let mut attempts = Vec::new();
        let result = buffer.update_with(&[2; 10], 1000, |bytes, additional| {
            attempts.push(additional);
            attempts.len() > 1 && bytes.try_reserve_exact(additional).is_ok()
        });
        assert_eq!(result, Ok(()));
        assert_eq!(attempts, [64, 10]);
        assert_eq!(buffer.as_slice().len(), 74);
        assert_eq!(&buffer.as_slice()[64..], [2; 10]);
    }
}
