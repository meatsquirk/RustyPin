//! Fuzz test for CID parsing and validation.
//!
//! This fuzzer targets malformed CID strings to ensure parsing
//! and validation paths return errors without panicking.

#![no_main]

use arbitrary::Arbitrary;
use dcpp_wire_protocol::cid_verify::{
    parse_and_validate_cid, parse_cid, verify_cid, verify_cid_lenient,
};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    cid_bytes: Vec<u8>,
    data: Vec<u8>,
}

fuzz_target!(|input: FuzzInput| {
    let cid_str = String::from_utf8_lossy(&input.cid_bytes);

    let _ = parse_cid(&cid_str);
    let _ = parse_and_validate_cid(&cid_str);
    let _ = verify_cid_lenient(&cid_str, &input.data);
    let _ = verify_cid(&cid_str, &input.data);
});
