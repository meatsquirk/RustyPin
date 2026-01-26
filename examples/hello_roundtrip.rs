use dcpp_wire_protocol::{
    framing::Profile1,
    messages::{HelloMessage, Message},
    signing::KeyPair,
    types::{Capability, MessageType},
};

fn main() {
    let key_pair = KeyPair::generate();
    let hello = HelloMessage::new(
        key_pair.peer_id(),
        vec![Capability::Guardian, Capability::Seeder],
        vec!["eth:0xBC4CA0".to_string()],
    );

    let message = Message::Hello(hello);
    let payload = message.to_cbor().expect("cbor serialize");
    let framed = Profile1::encode(MessageType::Hello, &payload).expect("frame");

    let decoded = Profile1::decode_full(&framed).expect("decode");
    assert_eq!(decoded.message_type, MessageType::Hello);
}
