// Derived from MAZA and Bitcoin Core. Distributed under the MIT license in COPYING.

//! Transaction deserialization shared by peer messages, disk blocks and RPC.
//! No allocations or rewinding are required. The native stream reads scripts
//! directly into their destination, including on streams with no size hint.

use core::ffi::c_void;

#[repr(C)]
struct Reader {
    context: *mut c_void,
    read: extern "C" fn(*mut c_void, *mut u8, usize) -> bool,
    input: extern "C" fn(*mut c_void, *const u8, u32, usize) -> bool,
    output: extern "C" fn(*mut c_void, i64, usize) -> bool,
    witness: extern "C" fn(*mut c_void, usize, usize) -> bool,
    domain: extern "C" fn(*mut c_void, *const u8, usize) -> bool,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Ok,
    Stream,
    NoncanonicalSize,
    SizeLimit,
    UnknownFlags,
    InvalidDomain,
}

fn streamed(ok: bool) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(Error::Stream) }
}

impl Reader {
    fn take<const N: usize>(&self) -> Result<[u8; N], Error> {
        let mut buf = [0u8; N];
        streamed((self.read)(self.context, buf.as_mut_ptr(), N))?;
        Ok(buf)
    }

    fn compact_size(&self, limit: u32) -> Result<usize, Error> {
        let (count, minimum) = match self.take::<1>()?[0] {
            253 => (u64::from(u16::from_le_bytes(self.take()?)), 253),
            254 => (u64::from(u32::from_le_bytes(self.take()?)), 0x1_0000),
            255 => (u64::from_le_bytes(self.take()?), 0x1_0000_0000),
            small => (u64::from(small), 0),
        };
        if count < minimum {
            Err(Error::NoncanonicalSize)
        } else if count > u64::from(limit) {
            Err(Error::SizeLimit)
        } else {
            Ok(count as usize)
        }
    }

    fn domain(&self) -> Result<(), Error> {
        let mut bytes = [0u8; 102];
        let header = self.take::<34>()?;
        if header[0] != 1 || header[1..33].iter().all(|&b| b == 0) {
            return Err(Error::InvalidDomain);
        }
        bytes[..34].copy_from_slice(&header);
        let size = match header[33] {
            0 => 34,
            1 => {
                bytes[34..].copy_from_slice(&self.take::<68>()?);
                102
            }
            _ => return Err(Error::InvalidDomain),
        };
        streamed((self.domain)(self.context, bytes.as_ptr(), size))
    }

    fn transaction(&self, witness: bool, child_version: bool, limit: u32, lock: &mut u32) -> Result<(), Error> {
        let mut inputs = self.compact_size(limit)?;
        let extended = inputs == 0 && (witness || child_version);
        let flags = if extended { self.take::<1>()?[0] } else { 0 };
        let allowed_flags = u8::from(witness) | if child_version { 2 } else { 0 };
        if child_version && flags & !allowed_flags != 0 {
            return Err(Error::UnknownFlags);
        }
        if flags != 0 {
            inputs = self.compact_size(limit)?;
        }
        for _ in 0..inputs {
            let txid = self.take::<32>()?;
            let output = u32::from_le_bytes(self.take()?);
            let script_bytes = self.compact_size(limit)?;
            streamed((self.input)(self.context, txid.as_ptr(), output, script_bytes))?;
        }
        // A zero marker followed by zero flags is the historical empty-input,
        // empty-output transaction. Its next four bytes are the lock time.
        if !extended || flags != 0 {
            for _ in 0..self.compact_size(limit)? {
                let value = i64::from_le_bytes(self.take()?);
                let script_bytes = self.compact_size(limit)?;
                streamed((self.output)(self.context, value, script_bytes))?;
            }
        }
        if witness && flags & 1 != 0 {
            let mut any_stack = false;
            for input in 0..inputs {
                let items = self.compact_size(limit)?;
                any_stack |= items != 0;
                for _ in 0..items {
                    let length = self.compact_size(limit)?;
                    streamed((self.witness)(self.context, input, length))?;
                }
            }
            if flags & 2 != 0 && child_version && !any_stack {
                return Err(Error::InvalidDomain);
            }
        }
        if flags & !allowed_flags != 0 {
            return Err(Error::UnknownFlags);
        }
        if flags & 2 != 0 {
            self.domain()?;
        }
        *lock = u32::from_le_bytes(self.take()?);
        Ok(())
    }
}

#[no_mangle]
extern "C" fn zap_read_transaction(io: &Reader, witness: bool, child_version: bool, limit: u32, lock: &mut u32) -> Error {
    io.transaction(witness, child_version, limit, lock).err().unwrap_or(Error::Ok)
}
