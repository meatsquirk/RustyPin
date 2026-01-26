use dcpp_wire_protocol::manifest::{Manifest, TorrentInfo};
use dcpp_wire_protocol::types::{AccessMode, CollectionType};

fn main() {
    let torrent = TorrentInfo::new("abc123", "magnet:?xt=urn:btih:abc123", 262144);
    let manifest = Manifest::new_public(
        "eth:0xBC4CA0".to_string(),
        "Example Collection".to_string(),
        CollectionType::NftCollection,
        torrent,
    );

    let cbor = manifest.to_cbor().expect("cbor serialize");
    let decoded = Manifest::from_cbor(&cbor).expect("cbor deserialize");

    assert_eq!(decoded.collection_id, manifest.collection_id);
    assert_eq!(decoded.name, manifest.name);
    assert_eq!(decoded.collection_type, CollectionType::NftCollection);
    assert_eq!(decoded.access_mode, AccessMode::Public);
}
