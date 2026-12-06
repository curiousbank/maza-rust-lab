//! Read a canonical PBQ or Pinball Signal OP_RETURN script. Output bytes are inert hex.
use std::{env, fmt::Write, process::ExitCode, str};

enum Record<'a> {
    Signal(&'a [u8; 32]),
    Message(&'a str),
    Sealed(&'a [u8]),
    File { mime: &'a str, bytes: &'a [u8] },
}

fn mime_token(token: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    token.bytes().next().is_some_and(alnum)
        && token.bytes().all(|b| alnum(b) || b".+-".contains(&b))
}

fn decode(script: &[u8]) -> Result<Record<'_>, &'static str> {
    let payload = match script {
        [0x6a, len @ 1..=75, body @ ..] if body.len() == usize::from(*len) => body,
        [0x6a, 0x4c, len @ 76..=255, body @ ..] if body.len() == usize::from(*len) => body,
        [0x6a, 0x4d, lo, hi, body @ ..]
            if (256..=8192).contains(&body.len())
                && body.len() == usize::from(u16::from_le_bytes([*lo, *hi])) => body,
        _ => return Err("expected one bounded, canonical push after OP_RETURN"),
    };
    let (version, body) = match payload {
        [b'P', b'B', b'S', b'1', digest @ ..] => {
            return digest.try_into().map(Record::Signal).map_err(|_| "expected a 32-byte PBS1 digest");
        }
        [b'P', b'B', b'Q', version @ 1..=2, rest @ ..] => (*version, rest),
        _ => return Err("expected a PBQ or PBS1 record"),
    };
    let sealed = body.first() == Some(&3);
    if (version == 2) != (sealed || payload.len() > 80) {
        return Err("noncanonical record version");
    }
    match body {
        [3, bytes @ ..] if bytes.starts_with(b"age-encryption.org/v1\n-> mlkem768x25519 ") => Ok(Record::Sealed(bytes)),
        [1, bytes @ ..] if bytes.len() <= 4096 => {
            let text = str::from_utf8(bytes).map_err(|_| "invalid UTF-8 message")?;
            // Python's str.strip() also recognizes ASCII information separators.
            if text.chars().all(|c| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)) {
                return Err("empty message");
            }
            Ok(Record::Message(text))
        }
        [2, len @ 1..=31, rest @ ..] if usize::from(*len) <= rest.len() => {
            let (label, bytes) = rest.split_at(usize::from(*len));
            if bytes.len() > 4096 { return Err("file exceeds 4096 bytes"); }
            let mime = str::from_utf8(label).map_err(|_| "invalid MIME type")?;
            let (top, sub) = mime.split_once('/').ok_or("invalid MIME type")?;
            if !mime_token(top) || !mime_token(sub) {
                return Err("invalid MIME type");
            }
            Ok(Record::File { mime, bytes })
        }
        _ => Err("unknown or truncated record"),
    }
}

fn parse_hex(value: &str) -> Result<Vec<u8>, &'static str> {
    if value.len() > 2 * (8192 + 4) || value.len() % 2 != 0 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected up to 8196 bytes of hexadecimal script");
    }
    (0..value.len()).step_by(2).map(|i| {
        u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| "invalid hexadecimal byte")
    }).collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to a String");
    }
    result
}

fn run() -> Result<(), &'static str> {
    let mut args = env::args_os().skip(1);
    let arg = args.next().ok_or("usage: maza-record SCRIPT_HEX")?;
    if args.next().is_some() { return Err("usage: maza-record SCRIPT_HEX"); }
    let script = parse_hex(arg.to_str().ok_or("expected ASCII hex")?)?;
    match decode(&script)? {
        Record::Signal(digest) => println!("pinball-signal\t{}", hex(digest)),
        Record::Sealed(bytes) => println!("sealed\t{}", hex(bytes)),
        Record::Message(text) => println!("message\t{}", hex(text.as_bytes())),
        Record::File { mime, bytes } => println!("file\t{mime}\t{}", hex(bytes)),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
