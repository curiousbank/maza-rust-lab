//! Offline reference for the proposed ZAP destination and optional MAZA256 reference.
//! The deployed wallet and node do not import this module.
use std::{env, fmt::Write, process::ExitCode};

type Hash = [u8; 32];
const SIGNING_TAG: &[u8] = b"QuantumPinball/ZAP/spend/v1\0";

#[derive(Debug, PartialEq)]
struct MazaOutput {
    block: Hash,
    txid: Hash,
    vout: u32,
}

#[derive(Debug, PartialEq)]
struct Domain {
    chain: Hash,
    source: Option<MazaOutput>,
}

impl Domain {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        out.extend(self.chain);
        if let Some(source) = &self.source {
            out.push(1); // MAZA256 outpoint
            out.extend(source.block);
            out.extend(source.txid);
            out.extend(source.vout.to_le_bytes());
        } else {
            out.push(0);
        }
        out
    }

    fn decode(data: &[u8], expected: Hash) -> Result<Self, &'static str> {
        let [1, chain @ .., kind] = data.get(..34).ok_or("truncated domain")? else {
            return Err("unsupported domain version");
        };
        if expected == [0; 32] || chain != expected {
            return Err("wrong destination chain");
        }
        let source = match (*kind, &data[34..]) {
            (0, []) => None,
            (1, bytes) if bytes.len() == 68 => Some(MazaOutput {
                block: bytes[..32].try_into().unwrap(),
                txid: bytes[32..64].try_into().unwrap(),
                vout: u32::from_le_bytes(bytes[64..].try_into().unwrap()),
            }),
            _ => return Err("invalid source reference"),
        };
        Ok(Self { chain: expected, source })
    }

    fn signing_preimage(&self, base_digest: Hash) -> Vec<u8> {
        let mut out = SIGNING_TAG.to_vec();
        out.extend(self.encode());
        out.extend(base_digest);
        out
    }
}

fn unhex(value: &str, size: usize) -> Result<Vec<u8>, &'static str> {
    if value.len() != 2 * size || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid hexadecimal field");
    }
    (0..value.len()).step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| "invalid hexadecimal field"))
        .collect()
}

fn hash(value: &str) -> Result<Hash, &'static str> {
    unhex(value, 32)?.try_into().map_err(|_| "invalid hash length")
}

fn rpc_to_wire(value: &str) -> Result<Hash, &'static str> {
    let mut bytes = hash(value)?;
    bytes.reverse();
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("String write");
    }
    out
}

fn run(args: &[String]) -> Result<(), &'static str> {
    match args {
        [cmd, dest, base, rest @ ..] if cmd == "encode" => {
            let chain = hash(dest)?;
            if chain == [0; 32] {
                return Err("missing destination chain");
            }
            let source = match rest {
                [] => None,
                [block, txid, vout] => Some(MazaOutput {
                    block: rpc_to_wire(block)?, txid: rpc_to_wire(txid)?,
                    vout: vout.parse().map_err(|_| "invalid output index")?,
                }),
                _ => return Err("expected a MAZA block hash, transaction ID and output index"),
            };
            let domain = Domain { chain, source };
            let preimage = domain.signing_preimage(hash(base)?);
            println!("{}\n{}", hex(&domain.encode()), hex(&preimage));
            Ok(())
        }
        [cmd, dest, data] if cmd == "check" => {
            if !matches!(data.len(), 68 | 204) {
                return Err("invalid domain length");
            }
            Domain::decode(&unhex(data, data.len() / 2)?, hash(dest)?)?;
            Ok(())
        }
        _ => Err("usage: tx-domain encode CHAIN BASE_DIGEST [MAZA_BLOCK MAZA_TXID VOUT] | check CHAIN EXTENSION"),
    }
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => { eprintln!("{error}"); ExitCode::FAILURE }
    }
}
