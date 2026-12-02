//! The plaintext container inside a package: a flat list of named entries.
//!
//! ```text
//! "RFWTARC1"
//! u32 BE   entry count
//! repeat:  u16 BE name length, name (UTF-8), u64 BE data length, data
//! ```
//!
//! Deliberately not tar or zip: nothing is ever extracted to disk by name,
//! names are checked against a strict pattern, and the reader needs no
//! dependency.

use super::PackageError;

const MAGIC: &[u8; 8] = b"RFWTARC1";
/// More entries than any engagement needs; bounds work on hostile input.
const MAX_ENTRIES: u32 = 1_000_000;
const MAX_NAME: usize = 200;

/// Entry names: lowercase ASCII letters, digits, `.`, `-`, `_`, and `/`
/// between non-empty segments. No `..`, no leading or trailing `/`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'/'))
        && name
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub fn write(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, PackageError> {
    let size: usize = entries.iter().map(|(n, d)| 10 + n.len() + d.len()).sum();
    let mut out = Vec::with_capacity(12 + size);
    out.extend_from_slice(MAGIC);
    let count =
        u32::try_from(entries.len()).map_err(|_| PackageError::format("too many entries"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for (name, data) in entries {
        if !valid_name(name) {
            return Err(PackageError::format(format!("invalid entry name {name:?}")));
        }
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PackageError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| PackageError::format("archive is truncated"))?;
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, PackageError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, PackageError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, PackageError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

/// Parses an archive. Rejects bad names, duplicates and trailing bytes.
pub fn read(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, PackageError> {
    let mut r = Reader { bytes, pos: 0 };
    if r.take(8)? != MAGIC {
        return Err(PackageError::format("not an RFWT archive"));
    }
    let count = r.u32()?;
    if count > MAX_ENTRIES {
        return Err(PackageError::format("too many entries"));
    }
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..count {
        let name_len = r.u16()? as usize;
        let name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| PackageError::format("entry name is not UTF-8"))?
            .to_owned();
        if !valid_name(&name) {
            return Err(PackageError::format(format!("invalid entry name {name:?}")));
        }
        if !seen.insert(name.clone()) {
            return Err(PackageError::format(format!("duplicate entry {name}")));
        }
        let len = usize::try_from(r.u64()?).map_err(|_| PackageError::format("entry too large"))?;
        entries.push((name, r.take(len)?.to_vec()));
    }
    if r.pos != bytes.len() {
        return Err(PackageError::format(
            "unexpected bytes after the last entry",
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["manifest.json", "blobs/ab12", "a/b/c-d_e.f"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "", "/abs", "a/", "a//b", "../x", "a/../b", "./x", "UPPER", "sp ace", "a\\b",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn round_trip_and_rejections() {
        let entries = vec![
            ("a.json".to_owned(), b"{}".to_vec()),
            ("blobs/00".to_owned(), vec![0, 1, 2]),
            ("empty".to_owned(), vec![]),
        ];
        let bytes = write(&entries).unwrap();
        assert_eq!(read(&bytes).unwrap(), entries);

        assert!(read(&bytes[..bytes.len() - 1]).is_err(), "truncated");
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(read(&extra).is_err(), "trailing bytes");
        let dup = write(&[("x".to_owned(), vec![]), ("y".to_owned(), vec![])]).unwrap();
        let dup = String::from_utf8_lossy(&dup).replace('y', "x").into_bytes();
        assert!(read(&dup).is_err(), "duplicate names");
        assert!(write(&[("../x".to_owned(), vec![])]).is_err());
        // A length that overflows must not panic.
        let mut huge = MAGIC.to_vec();
        huge.extend_from_slice(&1u32.to_be_bytes());
        huge.extend_from_slice(&1u16.to_be_bytes());
        huge.push(b'a');
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(read(&huge).is_err());
    }
}
