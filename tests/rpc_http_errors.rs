//! Exercise the real HTTP transport used by BitcoinClient, rather than mocking RpcError.
//! Bitcoin Core sends an unknown-transaction JSON-RPC error (-5) with HTTP 500.
use bitcoin::hashes::Hash;
use bitcoin::Txid;
use bitvmx_bitcoin_rpc::{
    bitcoin_client::{BitcoinClient, BitcoinClientApi},
    errors::BitcoinClientError,
    jsonrpc,
};
use redact::Secret;
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

/// A txid no node knows.
fn unknown_txid() -> Txid {
    Txid::from_byte_array([0x11; 32])
}

/// The answer Bitcoin Core gives for a transaction it does not find.
fn not_found() -> Value {
    json!({
        "result": null,
        "error": {
            "code": -5,
            "message": "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
        }
    })
}

/// The `getindexinfo` answer of a node whose transaction index is `synced` or still catching up.
fn index_info(synced: bool) -> Value {
    json!({
        "result": { "txindex": { "synced": synced, "best_block_height": 100 } },
        "error": null
    })
}

/// Runs `request` against a fake node on an OS-assigned loopback port, which serves one HTTP request per answer, in
/// order. Each answer is the RPC method the request must call, the HTTP status, and the JSON body (its `id` is copied
/// from the request), or `None` for a body that is not JSON. No Bitcoin node or Docker needed.
fn with_node_answers<T>(
    answers: Vec<(&'static str, u16, Option<Value>)>,
    request: impl FnOnce(&BitcoinClient) -> T,
) -> T {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for (method, status, body) in answers {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "RPC client never sent {method}");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_length = None;
            loop {
                let mut line = String::new();
                assert_ne!(
                    reader.read_line(&mut line).unwrap(),
                    0,
                    "incomplete HTTP request"
                );
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
            }
            let content_length = content_length.expect("missing Content-Length");
            assert!(content_length < 8192);
            let mut bytes = vec![0; content_length];
            reader.read_exact(&mut bytes).unwrap();
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request["method"], method);
            let body = match body {
                Some(mut body) => {
                    body["id"] = request["id"].clone();
                    body.to_string()
                }
                None => "upstream unavailable".to_owned(),
            };
            write!(
                stream,
                "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let client = BitcoinClient::new(
        &Secret::new(url),
        &Secret::new(String::new()),
        &Secret::new(String::new()),
    )
    .unwrap();
    let result = request(&client);
    server.join().expect("mock Bitcoin RPC server failed");
    result
}

// The client field is private, so the raw getrawtransaction request goes through the public verbosity two method,
// which sends it and returns the node's error unchanged.
fn unknown_transaction_response(status: u16, rpc_body: bool) -> BitcoinClientError {
    with_node_answers(
        vec![("getrawtransaction", status, rpc_body.then(not_found))],
        |client| {
            client
                .get_raw_transaction_verbosity_two(&unknown_txid())
                .expect_err("unknown transaction must return an RPC error")
        },
    )
}

#[test]
fn http_500_preserves_transaction_not_found_rpc_error() {
    let error = unknown_transaction_response(500, true);
    // Regression: returning Transport here prevents is_not_found from matching -5.
    // Monitoring then aborts the coordinator tick before the queued tx is broadcast.
    assert!(
        matches!(&error, BitcoinClientError::RpcError(jsonrpc::Error::Rpc(rpc)) if rpc.code == -5),
        "expected JSON-RPC -5 from Bitcoin Core's HTTP 500 response, got {error:?}"
    );
    assert!(error.is_not_found());
}

// The node answers -5 also while its transaction index is still catching up, when the transaction may be in a block the
// index has not reached. So -5 reads as None only once the index reports synced, after asking again. While it is still
// syncing, both methods return TxIndexNotSynced, which is neither "not found" nor an unreachable node.
#[test]
fn not_found_is_final_only_with_a_synced_txindex() {
    let txid = unknown_txid();
    let answers = |synced: bool| {
        let mut answers = vec![
            ("getrawtransaction", 500, Some(not_found())),
            ("getindexinfo", 200, Some(index_info(synced))),
        ];
        if synced {
            answers.push(("getrawtransaction", 500, Some(not_found())));
        }
        answers
    };

    let info = with_node_answers(answers(true), |client| {
        client.get_raw_transaction_info(&txid)
    });
    assert!(matches!(info, Ok(None)), "got {info:?}");
    let confirmations =
        with_node_answers(answers(true), |client| client.get_tx_confirmations(&txid));
    assert!(matches!(confirmations, Ok(None)), "got {confirmations:?}");

    let info = with_node_answers(answers(false), |client| {
        client.get_raw_transaction_info(&txid)
    });
    assert!(
        matches!(info, Err(BitcoinClientError::TxIndexNotSynced)),
        "got {info:?}"
    );
    let error =
        with_node_answers(answers(false), |client| client.get_tx_confirmations(&txid)).unwrap_err();
    assert!(
        matches!(error, BitcoinClientError::TxIndexNotSynced),
        "got {error:?}"
    );
    assert!(!error.is_not_found());
    assert!(!error.is_node_unreachable());
}

#[test]
fn bitcoin_client_api_preserves_the_same_rpc_error() {
    let error = unknown_transaction_response(500, true);
    assert!(
        matches!(
            &error,
            BitcoinClientError::RpcError(jsonrpc::Error::Rpc(rpc)) if rpc.code == -5
        ),
        "expected BitcoinClient API to preserve JSON-RPC -5, got {error:?}"
    );
}

#[test]
fn http_200_preserves_the_same_rpc_error() {
    let error = unknown_transaction_response(200, true);
    assert!(
        matches!(&error, BitcoinClientError::RpcError(jsonrpc::Error::Rpc(rpc)) if rpc.code == -5),
        "expected JSON-RPC -5, got {error:?}"
    );
}

#[test]
fn http_503_without_rpc_body_remains_a_transport_failure() {
    let error = unknown_transaction_response(503, false);
    assert!(
        matches!(
            &error,
            BitcoinClientError::RpcError(jsonrpc::Error::Transport(_))
        ),
        "a genuine HTTP failure must not be treated as a missing transaction: {error:?}"
    );
    assert!(error.is_node_unreachable());
    assert!(!error.is_not_found());
}

// A successful HTTP status with a body that is not JSON is a parsing failure, not a transport failure.
#[test]
fn http_200_without_rpc_body_is_a_json_error() {
    let error = unknown_transaction_response(200, false);
    assert!(
        matches!(
            &error,
            BitcoinClientError::RpcError(jsonrpc::Error::Json(_))
        ),
        "expected a JSON error, got {error:?}"
    );
    assert!(!error.is_node_unreachable());
}
