//! Fuzz test for CBOR message deserialization.
//!
//! This fuzzer tests the robustness of message CBOR parsing
//! for all message types.

#![no_main]

use libfuzzer_sys::fuzz_target;
use arbitrary::Arbitrary;
use dcpp_wire_protocol::messages::Message;
use dcpp_wire_protocol::types::MessageType;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    msg_type: u8,
    data: Vec<u8>,
}

fuzz_target!(|input: FuzzInput| {
    // Map arbitrary byte to message type
    let msg_type = match input.msg_type % 17 {
        0 => MessageType::Hello,
        1 => MessageType::Announce,
        2 => MessageType::GetManifest,
        3 => MessageType::Manifest,
        4 => MessageType::GetPeers,
        5 => MessageType::Peers,
        6 => MessageType::HealthProbe,
        7 => MessageType::HealthResponse,
        8 => MessageType::Goodbye,
        9 => MessageType::Error,
        10 => MessageType::Invite,
        11 => MessageType::Join,
        12 => MessageType::JoinAck,
        13 => MessageType::Leave,
        14 => MessageType::Revoke,
        15 => MessageType::GetMembers,
        16 => MessageType::Members,
        _ => MessageType::Hello,
    };

    // Try to decode arbitrary CBOR data as a message
    // The decoder should never panic, only return errors
    let _ = Message::from_cbor(msg_type, &input.data);
});
