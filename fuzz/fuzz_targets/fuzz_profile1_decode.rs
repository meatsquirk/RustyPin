//! Fuzz test for Profile 1 (raw TCP) frame decoding.
//!
//! This fuzzer tests the robustness of the Profile 1 frame parser
//! against malformed input, including CRC validation.

#![no_main]

use libfuzzer_sys::fuzz_target;
use dcpp_wire_protocol::framing::Profile1;

fuzz_target!(|data: &[u8]| {
    // Try to decode arbitrary data as a Profile 1 frame
    // The decoder should never panic, only return errors
    let _ = Profile1::decode(data);

    // Also test magic byte detection
    let _ = Profile1::has_magic(data);
});
