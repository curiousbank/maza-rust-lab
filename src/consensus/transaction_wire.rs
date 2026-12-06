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
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Ok,
    Stream,
    NoncanonicalSize,
    SizeLimit,
    UnknownFlags,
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

    fn transaction(&self, witness: bool, limit: u32, lock: &mut u32) -> Result<(), Error> {
        let mut inputs = self.compact_size(limit)?;
        let extended = inputs == 0 && witness;
        let flags = if extended { self.take::<1>()?[0] } else { 0 };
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
        if flags & 1 != 0 {
            for input in 0..inputs {
                for _ in 0..self.compact_size(limit)? {
                    let length = self.compact_size(limit)?;
                    streamed((self.witness)(self.context, input, length))?;
                }
            }
        }
        if flags & !1 != 0 {
            return Err(Error::UnknownFlags);
        }
        *lock = u32::from_le_bytes(self.take()?);
        Ok(())
    }
}

#[no_mangle]
extern "C" fn zap_read_transaction(io: &Reader, witness: bool, limit: u32, lock: &mut u32) -> Error {
    io.transaction(witness, limit, lock).err().unwrap_or(Error::Ok)
}
