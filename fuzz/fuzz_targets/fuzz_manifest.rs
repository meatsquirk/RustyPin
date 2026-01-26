//! Fuzz test for Manifest CBOR deserialization.
//!
//! This fuzzer tests the robustness of manifest parsing
//! which is critical for collection integrity.

#![no_main]

use libfuzzer_sys::fuzz_target;
use dcpp_wire_protocol::manifest::Manifest;

fuzz_target!(|data: &[u8]| {
    // Try to decode arbitrary data as a Manifest
    // The decoder should never panic, only return errors
    let _ = Manifest::from_cbor(data);
});
