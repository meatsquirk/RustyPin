//! Fuzz test for Profile 1 frame reader streaming edge cases.
//!
//! This fuzzer feeds data in small, irregular chunks to exercise
//! truncated headers and partial frame buffering logic.

#![no_main]

use arbitrary::Arbitrary;
use dcpp_wire_protocol::framing::{FrameReader, FramingProfile};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    data: Vec<u8>,
    chunk_sizes: Vec<u8>,
    read_full: bool,
}

fn drain_reader(reader: &mut FrameReader, read_full: bool) {
    if read_full {
        while let Ok(Some(_)) = reader.try_read_frame_full() {}
    } else {
        while let Ok(Some(_)) = reader.try_read_frame() {}
    }
}

fuzz_target!(|input: FuzzInput| {
    let mut reader = FrameReader::new(FramingProfile::Profile1);

    if input.chunk_sizes.is_empty() {
        let _ = reader.extend(&input.data);
        drain_reader(&mut reader, input.read_full);
        return;
    }

    let mut offset = 0usize;
    for size in input.chunk_sizes {
        if offset >= input.data.len() {
            break;
        }
        let end = (offset + size as usize).min(input.data.len());
        let _ = reader.extend(&input.data[offset..end]);
        drain_reader(&mut reader, input.read_full);
        offset = end;
    }

    if offset < input.data.len() {
        let _ = reader.extend(&input.data[offset..]);
        drain_reader(&mut reader, input.read_full);
    }
});
