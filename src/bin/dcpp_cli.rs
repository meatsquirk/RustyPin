//! DCPP CLI Tool
//!
//! Command-line interface for interacting with the DCPP daemon's ingest API.
//!
//! Usage:
//!     dcpp_cli ingest [collection_id] [file_path] [--api-url URL] [--api-key KEY]
//!     dcpp_cli status [collection_id] [job_id] [--api-url URL]
//!     dcpp_cli collection-status [collection_id] [--api-url URL] [--json]
//!     dcpp_cli jobs [collection_id] [--api-url URL]
//!     dcpp_cli manifest [collection_id] [--api-url URL]
//!     dcpp_cli guardian-init --collection [ID] --content-dir [PATH] [--name NAME]
//!     dcpp_cli verify-collection --collection [ID] [--api-url URL] [--json]
//!     dcpp_cli health [--api-url URL] [--detailed]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use dcpp_wire_protocol::cid_verify::{compute_cid, Multicodec};

/// Default API URL.
const DEFAULT_API_URL: &str = "http://127.0.0.1:8080";

fn print_cli_error(message: impl std::fmt::Display) {
    eprintln!("cli: {}", message);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 {
        print_help();
        std::process::exit(1);
    }

    match args[1].as_str() {
        "help" | "--help" | "-h" => {
            print_help();
        }
        "ingest" => {
            if args.len() < 4 {
                print_cli_error("Usage: dcpp_cli ingest <collection_id> <file_path> [OPTIONS]");
                std::process::exit(1);
            }
            let collection_id = &args[2];
            let file_path = &args[3];
            let options = parse_options(&args[4..]);
            cmd_ingest(collection_id, file_path, &options);
        }
        "status" => {
            if args.len() < 4 {
                print_cli_error("Usage: dcpp_cli status <collection_id> <job_id> [OPTIONS]");
                std::process::exit(1);
            }
            let collection_id = &args[2];
            let job_id = &args[3];
            let options = parse_options(&args[4..]);
            cmd_status(collection_id, job_id, &options);
        }
        "jobs" => {
            if args.len() < 3 {
                print_cli_error("Usage: dcpp_cli jobs <collection_id> [OPTIONS]");
                std::process::exit(1);
            }
            let collection_id = &args[2];
            let options = parse_options(&args[3..]);
            cmd_jobs(collection_id, &options);
        }
        "manifest" => {
            if args.len() < 3 {
                print_cli_error("Usage: dcpp_cli manifest <collection_id> [OPTIONS]");
                std::process::exit(1);
            }
            let collection_id = &args[2];
            let options = parse_options(&args[3..]);
            cmd_manifest(collection_id, &options);
        }
        "health" => {
            let options = parse_options(&args[2..]);
            cmd_health(&options);
        }
        "collection-status" => {
            if args.len() < 3 {
                print_cli_error("Usage: dcpp_cli collection-status <collection_id> [OPTIONS]");
                std::process::exit(1);
            }
            let collection_id = &args[2];
            let options = parse_options(&args[3..]);
            cmd_collection_status(collection_id, &options);
        }
        "guardian-init" => {
            let options = parse_options(&args[2..]);
            cmd_guardian_init(&options);
        }
        "verify-collection" => {
            let options = parse_options(&args[2..]);
            cmd_verify_collection(&options);
        }
        _ => {
            print_cli_error(format!("Unknown command: {}", args[1]));
            print_help();
            std::process::exit(1);
        }
    }
}

/// CLI options.
#[derive(Debug, Default)]
struct Options {
    api_url: String,
    api_key: Option<String>,
    item_id: Option<String>,
    verbose: bool,
    json_output: bool,
    detailed: bool,
    collection: Option<String>,
    content_dir: Option<String>,
    name: Option<String>,
}

fn parse_options(args: &[String]) -> Options {
    let mut options = Options {
        api_url: DEFAULT_API_URL.to_string(),
        ..Default::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--api-url" | "-u" => {
                i += 1;
                if i < args.len() {
                    options.api_url = args[i].clone();
                }
            }
            "--api-key" | "-k" => {
                i += 1;
                if i < args.len() {
                    options.api_key = Some(args[i].clone());
                }
            }
            "--item-id" | "-i" => {
                i += 1;
                if i < args.len() {
                    options.item_id = Some(args[i].clone());
                }
            }
            "--verbose" | "-v" => {
                options.verbose = true;
            }
            "--json" => {
                options.json_output = true;
            }
            "--detailed" => {
                options.detailed = true;
            }
            "--collection" | "-c" => {
                i += 1;
                if i < args.len() {
                    options.collection = Some(args[i].clone());
                }
            }
            "--content-dir" => {
                i += 1;
                if i < args.len() {
                    options.content_dir = Some(args[i].clone());
                }
            }
            "--name" | "-n" => {
                i += 1;
                if i < args.len() {
                    options.name = Some(args[i].clone());
                }
            }
            _ => {}
        }
        i += 1;
    }

    options
}

/// Print help message.
fn print_help() {
    println!("DCPP CLI - Command-line interface for DCPP ingest API");
    println!();
    println!("USAGE:");
    println!("    dcpp_cli <COMMAND> [ARGS] [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!("    ingest <collection_id> <file_path>   Ingest a file into a collection");
    println!("    status <collection_id> <job_id>      Check job status");
    println!(
        "    collection-status <collection_id>    Get collection status (state, coverage, etc.)"
    );
    println!("    jobs <collection_id>                 List jobs for a collection");
    println!("    manifest <collection_id>             Get collection manifest");
    println!("    health                               Check API health");
    println!("    guardian-init                        Initialize as guardian for a collection");
    println!("    verify-collection                    Verify all items in a collection");
    println!("    help                                 Print this help message");
    println!();
    println!("OPTIONS:");
    println!(
        "    -u, --api-url <URL>     API base URL (default: {})",
        DEFAULT_API_URL
    );
    println!("    -k, --api-key <KEY>     API key for authentication");
    println!("    -i, --item-id <ID>      Custom item ID (for ingest)");
    println!("    -v, --verbose           Verbose output");
    println!("    --json                  Output as JSON");
    println!("    --detailed              Show detailed information");
    println!("    -c, --collection <ID>   Collection ID (for guardian-init, verify-collection)");
    println!("    --content-dir <PATH>    Content directory (for guardian-init)");
    println!("    -n, --name <NAME>       Collection name (for guardian-init)");
    println!();
    println!("EXAMPLES:");
    println!("    # Ingest a file");
    println!("    dcpp_cli ingest test:collection ./photo.jpg");
    println!("    dcpp_cli ingest test:collection ./photo.jpg --item-id photo-001");
    println!();
    println!("    # Check collection status");
    println!("    dcpp_cli collection-status test:collection --json");
    println!();
    println!("    # Check job status");
    println!("    dcpp_cli status test:collection abc123-def456");
    println!();
    println!("    # List all jobs");
    println!("    dcpp_cli jobs test:collection");
    println!();
    println!("    # Get manifest");
    println!("    dcpp_cli manifest test:collection");
    println!();
    println!("    # Initialize as guardian");
    println!("    dcpp_cli guardian-init --collection test:collection --content-dir ./content --name \"My Collection\"");
    println!();
    println!("    # Verify collection integrity");
    println!("    dcpp_cli verify-collection --collection test:collection --json");
    println!();
    println!("    # Use custom API URL and key");
    println!("    dcpp_cli ingest test:collection ./file.txt --api-url http://localhost:9090 --api-key mysecret");
}

/// Ingest a file.
fn cmd_ingest(collection_id: &str, file_path: &str, options: &Options) {
    let path = Path::new(file_path);

    if !path.exists() {
        print_cli_error(format!("File not found: {}", file_path));
        std::process::exit(1);
    }

    // Read file content
    let content = match fs::read(path) {
        Ok(c) => c,
        Err(e) => {
            print_cli_error(format!("Failed to read file: {}", e));
            std::process::exit(1);
        }
    };

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unnamed");

    let mime_type = guess_mime_type(path);

    if options.verbose {
        eprintln!(
            "Ingesting: {} ({} bytes, {})",
            file_name,
            content.len(),
            mime_type
        );
    }

    // Build multipart form data
    let boundary = format!(
        "----dcppcli{}",
        uuid::Uuid::new_v4().to_string().replace("-", "")
    );

    let mut body = Vec::new();

    // File part
    write!(body, "--{}\r\n", boundary).unwrap();
    write!(
        body,
        "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
        file_name
    )
    .unwrap();
    write!(body, "Content-Type: {}\r\n", mime_type).unwrap();
    write!(body, "\r\n").unwrap();
    body.extend_from_slice(&content);
    write!(body, "\r\n").unwrap();

    // Item ID part (if provided)
    if let Some(ref item_id) = options.item_id {
        write!(body, "--{}\r\n", boundary).unwrap();
        write!(body, "Content-Disposition: form-data; name=\"item_id\"\r\n").unwrap();
        write!(body, "\r\n").unwrap();
        write!(body, "{}\r\n", item_id).unwrap();
    }

    // End boundary
    write!(body, "--{}--\r\n", boundary).unwrap();

    // Make request
    let url = format!(
        "{}/api/v1/collections/{}/ingest",
        options.api_url,
        urlencoding::encode(collection_id)
    );

    let response = make_request(
        "POST",
        &url,
        Some(&format!("multipart/form-data; boundary={}", boundary)),
        Some(&body),
        options,
    );

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                println!("{}", resp.body);
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// Check job status.
fn cmd_status(collection_id: &str, job_id: &str, options: &Options) {
    let url = format!(
        "{}/api/v1/collections/{}/ingest/status/{}",
        options.api_url,
        urlencoding::encode(collection_id),
        urlencoding::encode(job_id)
    );

    let response = make_request("GET", &url, None, None, options);

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                println!("{}", resp.body);
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// List jobs for a collection.
fn cmd_jobs(collection_id: &str, options: &Options) {
    let url = format!(
        "{}/api/v1/collections/{}/ingest/jobs",
        options.api_url,
        urlencoding::encode(collection_id)
    );

    let response = make_request("GET", &url, None, None, options);

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                println!("{}", resp.body);
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// Get manifest for a collection.
fn cmd_manifest(collection_id: &str, options: &Options) {
    let url = format!(
        "{}/api/v1/collections/{}/manifest",
        options.api_url,
        urlencoding::encode(collection_id)
    );

    let response = make_request("GET", &url, None, None, options);

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                // Pretty print JSON
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&resp.body) {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json).unwrap_or(resp.body)
                    );
                } else {
                    println!("{}", resp.body);
                }
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// Check API health.
fn cmd_health(options: &Options) {
    let endpoint = if options.detailed {
        "/health/detailed"
    } else {
        "/health"
    };
    let url = format!("{}{}", options.api_url, endpoint);

    let response = make_request("GET", &url, None, None, options);

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                if options.json_output {
                    println!("{}", resp.body);
                } else {
                    // Pretty print JSON
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&resp.body) {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json).unwrap_or(resp.body)
                        );
                    } else {
                        println!("OK: {}", resp.body);
                    }
                }
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// Get collection status.
fn cmd_collection_status(collection_id: &str, options: &Options) {
    let url = format!(
        "{}/api/v1/collections/{}/status",
        options.api_url,
        urlencoding::encode(collection_id)
    );

    let response = make_request("GET", &url, None, None, options);

    match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                if options.json_output {
                    println!("{}", resp.body);
                } else {
                    // Pretty print JSON
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&resp.body) {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json).unwrap_or(resp.body)
                        );
                    } else {
                        println!("{}", resp.body);
                    }
                }
            } else {
                print_cli_error(format!("HTTP {}: {}", resp.status, resp.body));
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    }
}

/// Initialize as guardian for a collection.
///
/// This command:
/// 1. Scans the content directory
/// 2. Uploads each file via the ingest API (which computes CIDs correctly)
/// 3. The daemon handles manifest updates and torrent creation
fn cmd_guardian_init(options: &Options) {
    let collection_id = match &options.collection {
        Some(c) => c.clone(),
        None => {
            print_cli_error("--collection is required");
            std::process::exit(1);
        }
    };

    let content_dir = match &options.content_dir {
        Some(d) => d.clone(),
        None => {
            print_cli_error("--content-dir is required");
            std::process::exit(1);
        }
    };

    let name = options
        .name
        .clone()
        .unwrap_or_else(|| collection_id.clone());

    if options.verbose {
        eprintln!("Initializing guardian for collection: {}", collection_id);
        eprintln!("Content directory: {}", content_dir);
    }

    // Scan content directory
    let content_path = Path::new(&content_dir);
    if !content_path.exists() {
        print_cli_error(format!("Content directory does not exist: {}", content_dir));
        std::process::exit(1);
    }

    // Collect all files to upload
    let mut files_to_upload: Vec<(PathBuf, String)> = Vec::new(); // (path, relative_path)
    let mut total_size: u64 = 0;

    // Recursively scan for files
    fn scan_dir(
        path: &Path,
        base_path: &Path,
        files: &mut Vec<(PathBuf, String)>,
        total_size: &mut u64,
        verbose: bool,
    ) {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let entry_path = entry.path();
                if entry_path.is_dir() {
                    scan_dir(&entry_path, base_path, files, total_size, verbose);
                } else if entry_path.is_file() {
                    if let Ok(metadata) = entry_path.metadata() {
                        let file_size = metadata.len();
                        *total_size += file_size;

                        // Get relative path as item_id
                        let relative_path = entry_path
                            .strip_prefix(base_path)
                            .unwrap_or(&entry_path)
                            .to_string_lossy()
                            .to_string();

                        if verbose {
                            eprintln!("  Found: {} ({} bytes)", relative_path, file_size);
                        }

                        files.push((entry_path.clone(), relative_path));
                    }
                }
            }
        }
    }

    scan_dir(
        content_path,
        content_path,
        &mut files_to_upload,
        &mut total_size,
        options.verbose,
    );

    if files_to_upload.is_empty() {
        print_cli_error("No files found in content directory");
        std::process::exit(1);
    }

    if options.verbose {
        eprintln!(
            "Found {} files, total size: {} bytes",
            files_to_upload.len(),
            total_size
        );
        eprintln!("Uploading files via ingest API...");
    }

    // Upload each file via the ingest API
    let mut uploaded_count = 0;
    let mut failed_count = 0;
    let mut uploaded_items = Vec::new();

    for (file_path, relative_path) in &files_to_upload {
        // Read file content
        let content = match fs::read(file_path) {
            Ok(c) => c,
            Err(e) => {
                print_cli_error(format!("[FAIL] {}: {}", relative_path, e));
                failed_count += 1;
                continue;
            }
        };

        // Compute CID using proper encoding for display
        let cid = compute_cid(&content, Multicodec::Raw);

        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unnamed")
            .to_string();

        let mime_type = guess_mime_type(file_path);

        // Build multipart form data (same as cmd_ingest)
        let boundary = format!(
            "----dcppcli{}",
            uuid::Uuid::new_v4().to_string().replace("-", "")
        );

        let mut body = Vec::new();

        // File part
        write!(body, "--{}\r\n", boundary).unwrap();
        write!(
            body,
            "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
            file_name
        )
        .unwrap();
        write!(body, "Content-Type: {}\r\n", mime_type).unwrap();
        write!(body, "\r\n").unwrap();
        body.extend_from_slice(&content);
        write!(body, "\r\n").unwrap();

        // Item ID part (use relative path)
        write!(body, "--{}\r\n", boundary).unwrap();
        write!(body, "Content-Disposition: form-data; name=\"item_id\"\r\n").unwrap();
        write!(body, "\r\n").unwrap();
        write!(body, "{}\r\n", relative_path).unwrap();

        // End boundary
        write!(body, "--{}--\r\n", boundary).unwrap();

        // Make request
        let url = format!(
            "{}/api/v1/collections/{}/ingest",
            options.api_url,
            urlencoding::encode(&collection_id)
        );

        let response = make_request(
            "POST",
            &url,
            Some(&format!("multipart/form-data; boundary={}", boundary)),
            Some(&body),
            options,
        );

        match response {
            Ok(resp) => {
                if resp.status >= 200 && resp.status < 300 {
                    uploaded_count += 1;
                    if options.verbose {
                        eprintln!("  [OK] {} -> {}", relative_path, cid);
                    }
                    uploaded_items.push(serde_json::json!({
                        "item_id": relative_path,
                        "name": file_name,
                        "cid": cid,
                        "size_bytes": content.len()
                    }));
                } else {
                    eprintln!(
                        "  [FAIL] {}: HTTP {} - {}",
                        relative_path, resp.status, resp.body
                    );
                    failed_count += 1;
                }
            }
            Err(e) => {
                print_cli_error(format!("[FAIL] {}: {}", relative_path, e));
                failed_count += 1;
            }
        }
    }

    // Report results
    let success = failed_count == 0;
    let result = serde_json::json!({
        "success": success,
        "collection_id": collection_id,
        "name": name,
        "total_files": files_to_upload.len(),
        "uploaded_count": uploaded_count,
        "failed_count": failed_count,
        "total_size_bytes": total_size,
        "items": uploaded_items
    });

    if options.json_output {
        println!("{}", serde_json::to_string(&result).unwrap());
    } else if success {
        println!("Guardian initialized successfully!");
        println!("  Collection: {}", collection_id);
        println!("  Name: {}", name);
        println!("  Uploaded: {} files", uploaded_count);
        println!("  Total size: {} bytes", total_size);
        println!();
        println!("The daemon will generate a torrent file for this collection.");
        println!(
            "Use 'dcpp_cli collection-status {}' to check status.",
            collection_id
        );
    } else {
        print_cli_error("Guardian initialization completed with errors:");
        eprintln!("  Uploaded: {} files", uploaded_count);
        eprintln!("  Failed: {} files", failed_count);
        std::process::exit(1);
    }
}

/// Verify all items in a collection.
///
/// This command calls the server-side verification endpoint which:
/// 1. Reads each item from storage
/// 2. Computes its CID
/// 3. Verifies it matches the manifest CID
fn cmd_verify_collection(options: &Options) {
    let collection_id = match &options.collection {
        Some(c) => c.clone(),
        None => {
            print_cli_error("--collection is required");
            std::process::exit(1);
        }
    };

    if options.verbose {
        eprintln!("Verifying collection: {}", collection_id);
    }

    // Call the server-side verification endpoint
    let verify_url = format!(
        "{}/api/v1/collections/{}/verify",
        options.api_url,
        urlencoding::encode(&collection_id)
    );

    let response = make_request("POST", &verify_url, None, None, options);

    let result: serde_json::Value = match response {
        Ok(resp) => {
            if resp.status >= 200 && resp.status < 300 {
                match serde_json::from_str(&resp.body) {
                    Ok(r) => r,
                    Err(e) => {
                        print_cli_error(format!("Verification result parse failed: {}", e));
                        std::process::exit(1);
                    }
                }
            } else {
                eprintln!(
                    "Error verifying collection ({}): {}",
                    resp.status, resp.body
                );
                std::process::exit(1);
            }
        }
        Err(e) => {
            print_cli_error(e);
            std::process::exit(1);
        }
    };

    // Extract results
    let total_items = result
        .get("total_items")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let verified_count = result
        .get("verified_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let missing_count = result
        .get("missing_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let corrupted_count = result
        .get("corrupted_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let all_verified = result
        .get("all_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let failed_items = result
        .get("failed_items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    if options.verbose {
        eprintln!("Server verification complete.");
    }

    if options.json_output {
        println!("{}", serde_json::to_string(&result).unwrap());
    } else {
        println!("Verification Results:");
        println!("  Collection: {}", collection_id);
        println!("  Total items: {}", total_items);
        println!("  Verified: {}", verified_count);
        println!("  Missing: {}", missing_count);
        println!("  Corrupted: {}", corrupted_count);
        println!();
        if all_verified {
            println!("All items verified successfully!");
        } else {
            println!("Some items failed verification:");
            for item in &failed_items {
                println!(
                    "  - {}: {}",
                    item.get("item_id").and_then(|v| v.as_str()).unwrap_or("?"),
                    item.get("error").and_then(|v| v.as_str()).unwrap_or("?")
                );
            }
            std::process::exit(1);
        }
    }
}

/// HTTP response.
struct HttpResponse {
    status: u16,
    body: String,
}

/// Make an HTTP request using std::net::TcpStream.
fn make_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    options: &Options,
) -> Result<HttpResponse, String> {
    use std::net::TcpStream;

    // Parse URL
    let url = url.strip_prefix("http://").unwrap_or(url);
    let (host_port, path) = url
        .split_once('/')
        .map(|(h, p)| (h, format!("/{}", p)))
        .unwrap_or((url, "/".to_string()));

    let (host, port) = host_port
        .split_once(':')
        .map(|(h, p)| (h, p.parse().unwrap_or(80)))
        .unwrap_or((host_port, 80));

    if options.verbose {
        eprintln!("Connecting to {}:{}", host, port);
    }

    // Connect
    let mut stream = TcpStream::connect(format!("{}:{}", host, port))
        .map_err(|e| format!("Connection failed: {}", e))?;

    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();

    // Build request
    let mut request = format!("{} {} HTTP/1.1\r\n", method, path);
    request.push_str(&format!("Host: {}\r\n", host_port));
    request.push_str("Connection: close\r\n");

    if let Some(ct) = content_type {
        request.push_str(&format!("Content-Type: {}\r\n", ct));
    }

    if let Some(b) = body {
        request.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }

    if let Some(ref key) = options.api_key {
        request.push_str(&format!("X-API-Key: {}\r\n", key));
    }

    request.push_str("\r\n");

    if options.verbose {
        eprintln!("Request:\n{}", request);
    }

    // Send request
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("Failed to send request: {}", e))?;

    if let Some(b) = body {
        stream
            .write_all(b)
            .map_err(|e| format!("Failed to send body: {}", e))?;
    }

    stream.flush().ok();

    // Read response
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|e| format!("Failed to read response: {}", e))?;

    let response_str = String::from_utf8_lossy(&response);

    if options.verbose {
        eprintln!("Response:\n{}", response_str);
    }

    // Parse response
    let mut lines = response_str.lines();
    let status_line = lines.next().ok_or("Empty response")?;

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    // Find body (after empty line)
    let body_start = response_str
        .find("\r\n\r\n")
        .or_else(|| response_str.find("\n\n"));
    let body = match body_start {
        Some(pos) => {
            let sep_len = if response_str[pos..].starts_with("\r\n\r\n") {
                4
            } else {
                2
            };
            response_str[pos + sep_len..].to_string()
        }
        None => String::new(),
    };

    Ok(HttpResponse { status, body })
}

/// Guess MIME type from file extension.
fn guess_mime_type(path: &Path) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("png") => "image/png".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("webp") => "image/webp".to_string(),
        Some("svg") => "image/svg+xml".to_string(),
        Some("mp4") => "video/mp4".to_string(),
        Some("webm") => "video/webm".to_string(),
        Some("mp3") => "audio/mpeg".to_string(),
        Some("wav") => "audio/wav".to_string(),
        Some("pdf") => "application/pdf".to_string(),
        Some("json") => "application/json".to_string(),
        Some("txt") => "text/plain".to_string(),
        Some("html") | Some("htm") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        Some("js") => "application/javascript".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

/// URL encoding module (minimal implementation).
mod urlencoding {
    pub fn encode(input: &str) -> String {
        let mut output = String::new();
        for c in input.chars() {
            match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => output.push(c),
                _ => {
                    for b in c.to_string().as_bytes() {
                        output.push_str(&format!("%{:02X}", b));
                    }
                }
            }
        }
        output
    }
}
