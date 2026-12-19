//! Robustness of the process list decoder (#244): whatever bytes it is given, the walk of a
//! `SystemProcessInformation` buffer returns (no panic, also not on an overflow in a debug build),
//! ends, and reads only inside the buffer. Inputs are arbitrary bytes, and well-formed chains with
//! fields set to what a truncated copy or a broken record could hold: offsets that point back, at
//! themselves or past the end, name pointers anywhere, thread counts larger than the buffer,
//! counters at the top of their range. Run by `scripts/property-tests.sh` with the other `props`
//! modules.

use super::tests::{encode, Rec};
use super::*;
use proptest::prelude::*;

/// A u64 field: any value, weighted towards 0 and the extremes.
fn field64() -> impl Strategy<Value = u64> {
    prop_oneof![2 => any::<u64>(), 1 => Just(0u64), 1 => Just(u64::MAX), 1 => Just(i64::MAX as u64), 1 => Just(1u64 << 63)]
}

proptest! {
    #![proptest_config(crate::metrics::props::config(256))]

    /// Any bytes at any base address: the walk ends, with no more records than fit in the buffer.
    #[test]
    fn process_lists_of_any_bytes(buf in proptest::collection::vec(any::<u8>(), 0..2000), base in any::<usize>()) {
        let n = decode_processes(&buf, base).count();
        prop_assert!(n <= MAX_RECORDS);
        // The same bytes read as if filled at their own address, so name pointers can land inside.
        let _ = decode_processes(&buf, buf.as_ptr() as usize).count();
    }

    /// A well-formed chain of 1-4 records with one 8-byte field of one record overwritten with an
    /// awkward value, cut anywhere: no panic, no more records than the chain has unless an offset was
    /// overwritten (then the walk still ends), and an uncut chain with an untouched offset reads
    /// every record.
    #[test]
    fn process_lists_with_broken_fields(
        pids in proptest::collection::vec(1u64..100_000, 1..5),
        which in any::<prop::sample::Index>(), field in (0usize..RECORD / 8).prop_map(|f| f * 8), value in field64(),
        cut in any::<prop::sample::Index>(),
    ) {
        let base = 0x10_0000;
        let recs: Vec<Rec> = pids.iter().map(|&pid| Rec { pid, parent: 4, name: Some("a.exe"), threads: &[(5, 5)] }).collect();
        let mut buf = encode(base, &recs);
        // The offset of the record to break.
        let mut at = 0;
        for _ in 0..which.index(pids.len()) {
            at += u32_at(&buf, at).unwrap() as usize;
        }
        buf[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
        let all: Vec<ProcessRecord> = decode_processes(&buf, base).collect();
        if field != NEXT_ENTRY_OFFSET {
            prop_assert_eq!(all.len(), pids.len());
        }
        let short = &buf[..cut.index(buf.len() + 1)];
        prop_assert!(decode_processes(short, base).count() <= MAX_RECORDS);
    }
}

proptest! {
    #![proptest_config(crate::metrics::props::config(256))]

    /// One process's details from any bytes (rule 53): a command line only when its text lies
    /// wholly inside the buffer, never an empty one; an architecture TMOP names or none; a
    /// creation time only from a whole reply and never negative.
    #[test]
    fn process_details_of_any_bytes(mut buf in proptest::collection::vec(any::<u8>(), 0..300), len in any::<u16>(), at in 0usize..400, base in any::<usize>()) {
        let _ = decode_command_line(&buf, base);
        if buf.len() >= UNICODE_STRING {
            buf[0..2].copy_from_slice(&len.to_le_bytes());
            buf[8..16].copy_from_slice(&(base.wrapping_add(at) as u64).to_le_bytes());
            let line = decode_command_line(&buf, base);
            let inside = (base as u64).checked_add(at as u64).is_some_and(|p| p as usize == base.wrapping_add(at)) && at + len as usize <= buf.len();
            prop_assert_eq!(line.is_some(), inside && len >= 2, "len {} at {} of {}", len, at, buf.len());
            prop_assert!(line.is_none_or(|l| !l.is_empty()));
        }
        prop_assert!(["", "x64", "x86", "ARM64", "ARM"].contains(&decode_architecture(&buf)));
        let created = decode_creation_time(&buf);
        prop_assert!(created.is_none_or(|t| t >= 0));
        prop_assert!(created.is_none() || buf.len() >= PROCESS_TIMES);
    }
}
