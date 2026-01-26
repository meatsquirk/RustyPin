//! DCPP Test Client
//!
//! **TEST-ONLY**: A simple client for testing the DCPP daemon using raw TCP.
//! Production clients should use the libp2p-based implementation.
//!
//! Usage:
//!     cargo run --bin dcpp_client -- --host 127.0.0.1 --port 4001 hello
//!     cargo run --bin dcpp_client -- get-peers eth:0xBC4CA0

use dcpp_wire_protocol::{
    framing::{DecodedFrame, FrameReader, FramingProfile, Profile1},
    messages::{
        Challenge, GetManifestMessage, GetPeersMessage, GoodbyeMessage, HealthProbeMessage,
        HelloMessage, Message,
    },
    signing::KeyPair,
    types::{Capability, PROTOCOL_ID},
    VERSION,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let mut host = "127.0.0.1".to_string();
    let mut port = 4001u16;
    let mut command_idx = 1;

    // Parse flags
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            "--host" | "-H" => {
                i += 1;
                if i < args.len() {
                    host = args[i].clone();
                }
                command_idx = i + 1;
            }
            "--port" | "-p" => {
                i += 1;
                if i < args.len() {
                    port = args[i].parse().unwrap_or(4001);
                }
                command_idx = i + 1;
            }
            _ if !args[i].starts_with('-') => {
                command_idx = i;
                break;
            }
            _ => {
                eprintln!("Unknown flag: {}", args[i]);
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if command_idx >= args.len() {
        print_usage();
        std::process::exit(1);
    }

    let command = &args[command_idx];
    let command_args = &args[command_idx + 1..];

    // Generate a key pair for this client session
    let key_pair = KeyPair::generate();

    println!("DCPP Client {} ({})", VERSION, PROTOCOL_ID);
    println!("*** TEST-ONLY: Uses raw TCP ***");
    println!("Connecting to {}:{}...", host, port);
    println!("Using framing: Full Envelope (Profile1)");
    println!("Client ID: {}", hex::encode(&key_pair.peer_id()[..8]));
    println!();

    // Connect to server
    let addr = format!("{}:{}", host, port);
    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to connect to {}: {}", addr, e);
            std::process::exit(1);
        }
    };

    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    println!("Connected!");
    println!();

    // Always use Profile1 (full envelope) framing
    let mut reader = FrameReader::new(FramingProfile::Profile1);

    match command.as_str() {
        "hello" => {
            send_hello(&mut stream, &mut reader, &key_pair, command_args);
        }
        "get-peers" => {
            // First send HELLO
            let hello = create_hello(&key_pair, &[]);
            let request_id = send_message(&mut stream, Message::Hello(hello));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));

            // Then send GET_PEERS
            if command_args.is_empty() {
                eprintln!("Usage: get-peers <collection_id>");
                std::process::exit(1);
            }
            let collection_id = &command_args[0];
            let get_peers = GetPeersMessage::new(collection_id);
            println!("Sending GET_PEERS for {}...", collection_id);
            let request_id = send_message(&mut stream, Message::GetPeers(get_peers));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));
        }
        "get-manifest" => {
            // First send HELLO
            let hello = create_hello(&key_pair, &[]);
            let request_id = send_message(&mut stream, Message::Hello(hello));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));

            // Then send GET_MANIFEST
            if command_args.is_empty() {
                eprintln!("Usage: get-manifest <collection_id>");
                std::process::exit(1);
            }
            let collection_id = &command_args[0];
            let get_manifest = GetManifestMessage::latest(collection_id);
            println!("Sending GET_MANIFEST for {}...", collection_id);
            let request_id = send_message(&mut stream, Message::GetManifest(get_manifest));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));
        }
        "health-probe" => {
            // First send HELLO
            let hello = create_hello(&key_pair, &[]);
            let request_id = send_message(&mut stream, Message::Hello(hello));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));

            // Then send HEALTH_PROBE
            if command_args.is_empty() {
                eprintln!("Usage: health-probe <collection_id>");
                std::process::exit(1);
            }
            let collection_id = &command_args[0];
            let challenges = vec![
                Challenge::new("QmTest1", 0, 256),
                Challenge::new("QmTest2", 1024, 512),
            ];
            let probe = HealthProbeMessage::new(collection_id, challenges);
            println!("Sending HEALTH_PROBE for {}...", collection_id);
            let request_id = send_message(&mut stream, Message::HealthProbe(probe));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));
        }
        "goodbye" => {
            // First send HELLO
            let hello = create_hello(&key_pair, &[]);
            let request_id = send_message(&mut stream, Message::Hello(hello));
            receive_message_with_id(&mut stream, &mut reader, Some(request_id));

            // Send GOODBYE
            let goodbye = GoodbyeMessage::shutdown();
            println!("Sending GOODBYE (shutdown)...");
            send_message(&mut stream, Message::Goodbye(goodbye));
            // No response expected for GOODBYE
        }
        "benchmark" => {
            // Benchmark message roundtrip with request ID verification
            let iterations = command_args
                .first()
                .and_then(|s| s.parse().ok())
                .unwrap_or(100);

            println!(
                "Benchmarking {} HELLO roundtrips with request ID verification...",
                iterations
            );
            let start = std::time::Instant::now();

            for i in 0..iterations {
                let hello = create_hello(&key_pair, &[format!("test:{}", i)]);
                let request_id = send_message(&mut stream, Message::Hello(hello));
                receive_message_with_id(&mut stream, &mut reader, Some(request_id));
            }

            let elapsed = start.elapsed();
            println!("Completed {} roundtrips in {:?}", iterations, elapsed);
            println!("Average: {:?} per roundtrip", elapsed / iterations as u32);
        }
        _ => {
            eprintln!("Unknown command: {}", command);
            print_usage();
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    println!("DCPP Test Client");
    println!();
    println!("*** TEST-ONLY: Uses raw TCP. Production should use libp2p. ***");
    println!();
    println!("USAGE:");
    println!("    dcpp_client [OPTIONS] <COMMAND> [ARGS]");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help           Print this help message");
    println!("    -H, --host <HOST>    Server host (default: 127.0.0.1)");
    println!("    -p, --port <PORT>    Server port (default: 4001)");
    println!();
    println!("COMMANDS:");
    println!("    hello [collections]  Send HELLO and receive response");
    println!("    get-peers <id>       Request peers for a collection");
    println!("    get-manifest <id>    Request manifest for a collection");
    println!("    health-probe <id>    Send health probe to collection");
    println!("    goodbye              Send GOODBYE and disconnect");
    println!("    benchmark [n]        Benchmark n HELLO roundtrips");
    println!();
    println!("EXAMPLES:");
    println!("    dcpp_client hello");
    println!("    dcpp_client get-peers eth:0xBC4CA0");
    println!("    dcpp_client --port 4002 get-manifest polygon:0x123456");
    println!("    dcpp_client benchmark 1000");
}

fn create_hello(key_pair: &KeyPair, collections: &[String]) -> HelloMessage {
    HelloMessage::new(
        key_pair.peer_id(),
        vec![Capability::Guardian, Capability::Seeder],
        collections.to_vec(),
    )
    .with_user_agent(format!("dcpp-client/{}", VERSION))
}

fn send_hello(
    stream: &mut TcpStream,
    reader: &mut FrameReader,
    key_pair: &KeyPair,
    collections: &[String],
) {
    let hello = create_hello(key_pair, collections);
    println!("Sending HELLO...");
    println!("  Capabilities: {:?}", hello.capabilities);
    println!("  Collections: {:?}", hello.collections);
    println!();

    let request_id = send_message(stream, Message::Hello(hello));
    receive_message_with_id(stream, reader, Some(request_id));
}

/// Send a message and return the request ID for correlation
fn send_message(stream: &mut TcpStream, message: Message) -> u32 {
    let msg_type = message.message_type();
    let payload = message.to_cbor().expect("Failed to serialize message");

    // Generate request ID and encode with it so we can track it
    let request_id: u32 = rand::random();
    let frame = Profile1::encode_with_request_id(msg_type, &payload, request_id)
        .expect("Failed to encode frame");

    println!(
        ">> Sending {:?} ({} bytes payload, {} bytes framed, request_id: 0x{:08X})",
        msg_type,
        payload.len(),
        frame.len(),
        request_id
    );

    stream.write_all(&frame).expect("Failed to send message");
    request_id
}

/// Receive a message and verify the request ID matches the expected value
fn receive_message_with_id(
    stream: &mut TcpStream,
    reader: &mut FrameReader,
    expected_request_id: Option<u32>,
) {
    let mut buf = [0u8; 4096];
    const MAX_DECODE_ERRORS: usize = 3;
    let mut decode_errors = 0usize;

    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                println!("<< Connection closed");
                break;
            }
            Ok(n) => {
                if let Err(e) = reader.extend(&buf[..n]) {
                    eprintln!("Buffer overflow: {}", e);
                    break;
                }

                // Use try_read_frame_full to get request_id for correlation
                let frame = match reader.try_read_frame_full() {
                    Ok(frame) => frame,
                    Err(e) => {
                        decode_errors += 1;
                        eprintln!(
                            "Frame decode error ({} of {}): {}",
                            decode_errors, MAX_DECODE_ERRORS, e
                        );
                        *reader = FrameReader::new(FramingProfile::Profile1);
                        if decode_errors >= MAX_DECODE_ERRORS {
                            eprintln!("Too many decode errors, aborting.");
                            return;
                        }
                        continue;
                    }
                };
                if let Some(frame) = frame {
                    let DecodedFrame {
                        message_type: msg_type,
                        request_id,
                        payload,
                    } = frame;

                    println!(
                        "<< Received {:?} ({} bytes payload, request_id: 0x{:08X})",
                        msg_type,
                        payload.len(),
                        request_id
                    );

                    // RFC 5.1.2: Verify response echoes the request ID
                    if let Some(expected_id) = expected_request_id {
                        if request_id != expected_id {
                            println!(
                                "   WARNING: Request ID mismatch! Expected 0x{:08X}, got 0x{:08X}",
                                expected_id, request_id
                            );
                        } else {
                            println!("   Request ID correlation: OK");
                        }
                    }

                    match Message::from_cbor(msg_type, &payload) {
                        Ok(message) => {
                            print_message(&message);
                        }
                        Err(e) => {
                            println!("   Failed to decode: {}", e);
                        }
                    }

                    return; // Got a response
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                println!("<< Timeout waiting for response");
                return;
            }
            Err(e) => {
                println!("<< Read error: {}", e);
                return;
            }
        }
    }
}

fn print_message(message: &Message) {
    match message {
        Message::Hello(h) => {
            println!("   HELLO Response:");
            println!("     Node ID: {}", hex::encode(&h.node_id[..8]));
            println!("     Capabilities: {:?}", h.capabilities);
            println!("     Collections: {:?}", h.collections);
            println!("     Timestamp: {}", h.timestamp);
            if let Some(ref ua) = h.user_agent {
                println!("     User Agent: {}", ua);
            }
        }
        Message::Peers(p) => {
            println!("   PEERS Response:");
            println!("     Collection: {}", p.collection_id);
            println!("     Peer count: {}", p.peers.len());
            for (i, peer) in p.peers.iter().enumerate() {
                println!(
                    "     [{}] {} - coverage: {:.0}% - addrs: {:?}",
                    i,
                    hex::encode(&peer.node_id[..8]),
                    peer.coverage * 100.0,
                    peer.multiaddrs
                );
            }
        }
        Message::Error(e) => {
            println!("   ERROR Response:");
            println!("     Code: {} ({:?})", e.code, e.error_code());
            println!("     Message: {}", e.message);
            println!("     Request Type: {:?}", e.request_message_type());
        }
        Message::HealthResponse(hr) => {
            println!("   HEALTH_RESPONSE:");
            println!("     Nonce: {}", hex::encode(&hr.nonce));
            println!("     Responses: {}", hr.responses.len());
            for r in &hr.responses {
                if let Some(ref data) = r.data {
                    println!("       {} - {} bytes", r.cid, data.len());
                }
                if let Some(ref error) = r.error {
                    println!("       {} - ERROR: {}", r.cid, error);
                }
            }
        }
        Message::Goodbye(g) => {
            println!("   GOODBYE:");
            println!("     Reason: {:?}", g.reason);
            if let Some(ref cols) = g.collections {
                println!("     Leaving: {:?}", cols);
            }
        }
        _ => {
            println!("   (Other message type)");
        }
    }
    println!();
}
