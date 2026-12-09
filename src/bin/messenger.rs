//! Servidor Relay E2EE Endurecido para Mensajería Post-Cuántica (Ordenador <-> Móvil)
//!
//! Protecciones aplicadas tras la auditoría Red-Team:
//!   - Anti-Key-Overwrite (MITM): rechaza (409 Conflict) sobrescribir un dispositivo ya registrado.
//!   - Anti-Replay: calcula SHA3-256 de cada sobre cifrado y rechaza (409 Conflict) duplicados.
//!   - Soporte de firmas post-cuánticas Merkle-WOTS+ (SHA-3) para autenticar el remitente.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server, StatusCode};

#[derive(Clone, Serialize, Deserialize)]
struct Peer {
    name: String,
    pk_b64: String,
    sig_pk_b64: String,
    fingerprint: String,
    pk_bytes: usize,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredEnvelope {
    id: u64,
    from: String,
    to: String,
    envelope_b64: String,
    sig_b64: String,
    envelope_bytes: usize,
    timestamp_ms: u128,
}

#[derive(Default)]
struct RelayState {
    peers: HashMap<String, Peer>,
    seen_envelopes: HashSet<[u8; 32]>,
    messages: Vec<StoredEnvelope>,
    next_id: u64,
}

#[derive(Deserialize)]
struct RegisterReq {
    name: String,
    pk_b64: String,
    sig_pk_b64: String,
}

#[derive(Deserialize)]
struct SendReq {
    from: String,
    to: String,
    envelope_b64: String,
    sig_b64: String,
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn fingerprint_hex(data: &[u8]) -> String {
    let hash: [u8; 32] = Sha3_256::digest(data).into();
    hash[..8]
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":")
}

fn json_response(status: u16, body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..])
        .unwrap();
    let cors = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], &b"*"[..]).unwrap();
    Response::from_string(body)
        .with_status_code(StatusCode(status))
        .with_header(header)
        .with_header(cors)
}

fn main() {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8443".to_string());
    let bind_addr = format!("0.0.0.0:{}", port);

    let wasm_path = PathBuf::from("target/wasm32-unknown-unknown/release/pqc_hybrid_proto.wasm");
    let html_path = PathBuf::from("web/index.html");

    if !wasm_path.exists() {
        eprintln!("ERROR: No se encontró {:?}. Compila el objetivo wasm32 primero.", wasm_path);
        std::process::exit(1);
    }

    let server = Server::http(&bind_addr).expect("No se pudo iniciar el servidor HTTP");
    let state = Arc::new(Mutex::new(RelayState::default()));

    println!("==================================================================");
    println!("  PQC E2EE MESSENGER RELAY [ENDURECIDO]");
    println!("  Cifrado : X25519 + Module-LWE + QC-MDPC + ChaCha20-Poly1305");
    println!("  Firma   : Merkle-WOTS+ (SHA-3) | Anti-Overwrite | Anti-Replay");
    println!("==================================================================");
    println!("  En este PC  : http://localhost:{}", port);
    println!("  En tu movil : http://192.168.1.68:{}", port);
    println!("==================================================================");

    for mut req in server.incoming_requests() {
        let url = req.url().to_string();
        let method = req.method().clone();
        let path = url.split('?').next().unwrap_or("/");
        let query = url.split('?').nth(1).unwrap_or("");

        match (method, path) {
            (Method::Get, "/") => {
                let html = fs::read_to_string(&html_path)
                    .unwrap_or_else(|_| "<h1>Error cargando web/index.html</h1>".to_string());
                let ct = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
                    .unwrap();
                let _ = req.respond(Response::from_string(html).with_header(ct));
            }
            (Method::Get, "/pqc.wasm") => match fs::read(&wasm_path) {
                Ok(bytes) => {
                    let ct = Header::from_bytes(&b"Content-Type"[..], &b"application/wasm"[..])
                        .unwrap();
                    let _ = req.respond(Response::from_data(bytes).with_header(ct));
                }
                Err(_) => {
                    let _ = req.respond(Response::from_string("WASM not found").with_status_code(404));
                }
            },
            (Method::Get, "/api/peers") => {
                let st = state.lock().unwrap();
                let mut list: Vec<&Peer> = st.peers.values().collect();
                list.sort_by(|a, b| a.name.cmp(&b.name));
                let _ = req.respond(json_response(200, serde_json::to_string(&list).unwrap()));
            }
            (Method::Post, "/api/register") => {
                let mut body_str = String::new();
                let _ = req.as_reader().read_to_string(&mut body_str);
                match serde_json::from_str::<RegisterReq>(&body_str) {
                    Ok(reg) => {
                        let name = reg.name.trim().to_string();
                        if name.is_empty() || name.len() > 32 {
                            let _ = req.respond(json_response(400, r#"{"error":"Nombre inválido"}"#.into()));
                            continue;
                        }
                        use base64::Engine;
                        let decoded_pk = match base64::engine::general_purpose::STANDARD.decode(&reg.pk_b64) {
                            Ok(b) if b.len() == 2373 => b,
                            _ => {
                                let _ = req.respond(json_response(400, r#"{"error":"PK debe ser 2373 bytes"}"#.into()));
                                continue;
                            }
                        };
                        let decoded_sig_pk = match base64::engine::general_purpose::STANDARD.decode(&reg.sig_pk_b64) {
                            Ok(b) if b.len() == 64 => b,
                            _ => {
                                let _ = req.respond(json_response(400, r#"{"error":"Sig PK debe ser 64 bytes"}"#.into()));
                                continue;
                            }
                        };

                        let mut st = state.lock().unwrap();
                        if st.peers.contains_key(&name) {
                            println!("[SECURITY] Bloqueado intento de sobrescritura de clave para '{}'", name);
                            let _ = req.respond(json_response(
                                409,
                                r#"{"error":"Nombre ya registrado (protección anti-suplantación activa). Usa otro nombre."}"#.into(),
                            ));
                            continue;
                        }

                        let mut combined = Vec::with_capacity(2373 + 64);
                        combined.extend_from_slice(&decoded_pk);
                        combined.extend_from_slice(&decoded_sig_pk);
                        let fp = fingerprint_hex(&combined);

                        let peer = Peer {
                            name: name.clone(),
                            pk_b64: reg.pk_b64,
                            sig_pk_b64: reg.sig_pk_b64,
                            fingerprint: fp.clone(),
                            pk_bytes: decoded_pk.len(),
                        };
                        println!("[RELAY] Registrado '{}' | PK: 2373 B + SigPK: 64 B | Huella: {}", name, fp);
                        st.peers.insert(name, peer.clone());
                        let _ = req.respond(json_response(200, serde_json::to_string(&peer).unwrap()));
                    }
                    Err(_) => {
                        let _ = req.respond(json_response(400, r#"{"error":"JSON inválido"}"#.into()));
                    }
                }
            }
            (Method::Post, "/api/send") => {
                let mut body_str = String::new();
                let _ = req.as_reader().read_to_string(&mut body_str);
                match serde_json::from_str::<SendReq>(&body_str) {
                    Ok(msg) => {
                        use base64::Engine;
                        let env_bytes = match base64::engine::general_purpose::STANDARD.decode(&msg.envelope_b64) {
                            Ok(b) if b.len() >= 2401 => b,
                            _ => {
                                let _ = req.respond(json_response(400, r#"{"error":"Sobre cifrado inválido"}"#.into()));
                                continue;
                            }
                        };
                        let env_hash: [u8; 32] = Sha3_256::digest(&env_bytes).into();

                        let mut st = state.lock().unwrap();
                        if !st.seen_envelopes.insert(env_hash) {
                            println!("[SECURITY] Bloqueado ataque de repetición (Replay) para {} -> {}", msg.from, msg.to);
                            let _ = req.respond(json_response(
                                409,
                                r#"{"error":"Sobre cifrado duplicado rechazado (protección anti-replay)"}"#.into(),
                            ));
                            continue;
                        }

                        st.next_id += 1;
                        let stored = StoredEnvelope {
                            id: st.next_id,
                            from: msg.from.clone(),
                            to: msg.to.clone(),
                            envelope_b64: msg.envelope_b64,
                            sig_b64: msg.sig_b64,
                            envelope_bytes: env_bytes.len(),
                            timestamp_ms: now_ms(),
                        };
                        println!(
                            "[RELAY] Sobre cifrado + firmado #{} | {} -> {} | {} bytes",
                            stored.id, stored.from, stored.to, stored.envelope_bytes
                        );
                        st.messages.push(stored.clone());
                        let _ = req.respond(json_response(200, serde_json::to_string(&stored).unwrap()));
                    }
                    Err(_) => {
                        let _ = req.respond(json_response(400, r#"{"error":"JSON inválido"}"#.into()));
                    }
                }
            }
            (Method::Get, "/api/messages") => {
                let user = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("user="))
                    .unwrap_or("")
                    .replace("%20", " ");
                let st = state.lock().unwrap();
                let filtered: Vec<&StoredEnvelope> = st
                    .messages
                    .iter()
                    .filter(|m| m.to == user || m.from == user)
                    .collect();
                let _ = req.respond(json_response(200, serde_json::to_string(&filtered).unwrap()));
            }
            (Method::Get, "/api/wiretap") => {
                let st = state.lock().unwrap();
                let _ = req.respond(json_response(200, serde_json::to_string(&st.messages).unwrap()));
            }
            _ => {
                let _ = req.respond(Response::from_string("Not found").with_status_code(404));
            }
        }
    }
}
