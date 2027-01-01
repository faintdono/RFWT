//! Packages written in pieces (file version 3, see `stream`): that they
//! carry what the older file carries, that a file someone cut, changed or
//! rearranged never opens, that nothing of a refused file stays on disk, and
//! which version is written for whom.

use std::{collections::BTreeSet, path::Path};

use super::*;
use crate::backend::package::stream::{self, CHUNK};

const TESS: &str = "22222222-2222-4222-8222-222222222222";

fn header() -> Header {
    Header {
        kind: Kind::Return,
        seq: 1,
        parent_id: None,
        created_at: "2026-01-02T18:00:00Z".into(),
        schema_version: 41,
    }
}

/// Bytes that do not repeat from piece to piece, so a moved piece shows.
fn bytes_of(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

/// The golden contents plus one attached file of each of `sizes`.
fn with_files(sizes: &[usize]) -> Contents {
    let mut c = golden_contents();
    for (i, len) in sizes.iter().enumerate() {
        let data = bytes_of(*len, i as u8 + 1);
        let sha = sha256_hex(&data);
        c.evidence.push(EvidenceData {
            uuid: format!("77777777-7777-4777-8777-{i:012}"),
            kind: "file".into(),
            title: format!("Capture {i}"),
            body: String::new(),
            body2: String::new(),
            original_name: Some(format!("capture-{i}.pcap")),
            mime: Some("application/octet-stream".into()),
            sha256: sha.clone(),
            created_by: TESS.into(),
            created_at: "2026-01-02 11:00".into(),
            links: vec![],
            origin: String::new(),
        });
        c.blobs.insert(sha, data);
    }
    c
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn receiver() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

/// A package in pieces for the receiver's key, not written yet.
fn for_key(c: &Contents) -> Pieces {
    build_pieces(
        c,
        header(),
        &signer(),
        Seal::Recipient(&receiver().verifying_key().to_bytes()),
        Extras::default(),
        &BTreeSet::new(),
    )
    .unwrap()
}

/// The same, locked with [`PASS`].
fn with_pass(c: &Contents) -> Pieces {
    build_pieces(
        c,
        header(),
        &signer(),
        Seal::Passphrase {
            passphrase: PASS,
            params: FAST,
            random: &Randomness::fresh().unwrap(),
        },
        Extras::default(),
        &BTreeSet::new(),
    )
    .unwrap()
}

fn key_file(c: &Contents) -> Vec<u8> {
    for_key(c).into_built().unwrap().file
}

fn open_key(file: &[u8]) -> Result<Opened, PackageError> {
    open_with(file, Unlock::Key(&receiver()))
}

/// What is in the `incoming` folder of a files folder.
fn incoming(files_dir: &Path) -> Vec<String> {
    match std::fs::read_dir(disk::incoming(files_dir)) {
        Ok(entries) => entries
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Opens `file` from disk as the pages and the command line do, and checks
/// that a refusal left nothing behind.
fn open_on_disk(dir: &Path, file: &[u8]) -> Result<Opened, PackageError> {
    let path = dir.join("in.rfwtpkg");
    std::fs::write(&path, file).unwrap();
    let files_dir = dir.join("files");
    let opened = open_file(&path, Unlock::Key(&receiver()), &files_dir);
    if opened.is_err() {
        assert!(
            incoming(&files_dir).is_empty(),
            "a refused package left files behind"
        );
    }
    opened
}

#[test]
fn a_package_in_pieces_round_trips_in_memory_and_on_disk() {
    // An empty file, one of less than a piece, one of exactly a piece, one
    // of exactly two, and one that ends inside its third.
    let sizes = [0, 5, CHUNK, 2 * CHUNK, 2 * CHUNK + 4321];
    let c = with_files(&sizes);
    let pieces = for_key(&c);
    let (id, manifest, len) = (
        pieces.id.clone(),
        pieces.manifest.clone(),
        pieces.file_len(),
    );
    assert_eq!(manifest.format, FORMAT_PIECES);
    assert_eq!(
        manifest.files.len(),
        sizes.len() + 1,
        "five files and a screenshot"
    );
    assert!(
        manifest.entries.keys().all(|n| !n.starts_with("blobs/")),
        "files are not entries"
    );
    let file = pieces.into_built().unwrap().file;
    assert_eq!(file.len() as u64, len, "the length is known before writing");
    assert_eq!(&file[..8], b"RFWTPKG\0");
    assert_eq!(&file[8..10], &[0, 3]);
    assert_eq!(crypto::mode(&file).unwrap(), crypto::Mode::Key);
    for (sha, data) in &c.blobs {
        if data.len() >= 64 {
            assert!(
                !file.windows(64).any(|w| w == &data[..64]),
                "plaintext of {sha} must not appear"
            );
        }
    }

    // In memory: the files are the same bytes.
    let opened = open_key(&file).unwrap();
    assert_eq!(opened.id, id);
    assert_eq!(opened.manifest, manifest);
    assert_eq!(opened.contents.blobs, c.blobs);
    assert!(!opened.is_staged());
    assert_eq!(opened.contents.findings, c.findings);

    // From disk: the files are unpacked into a folder of their own, each
    // the file the manifest names, and go away with the opened package.
    let dir = TempDir::new("pieces-roundtrip");
    let opened = open_on_disk(&dir.0, &file).unwrap();
    assert!(opened.is_staged());
    assert!(opened.contents.blobs.is_empty());
    assert_eq!(opened.contents.files.len(), c.blobs.len());
    for (sha, at) in &opened.contents.files {
        assert_eq!(&std::fs::read(&at.path).unwrap(), &c.blobs[sha]);
        assert_eq!(at.len, c.blobs[sha].len() as u64);
        assert!(at.path.starts_with(disk::incoming(&dir.0.join("files"))));
    }
    assert_eq!(incoming(&dir.0.join("files")).len(), 1);
    drop(opened);
    assert!(incoming(&dir.0.join("files")).is_empty());

    // Checked without keeping anything.
    let path = dir.0.join("in.rfwtpkg");
    let checked = check_file(&path, Unlock::Key(&receiver())).unwrap();
    assert_eq!(checked.contents.file_count(), 0);
    assert!(incoming(&dir.0.join("files")).is_empty());

    // Another RFWT is told the file is not for it; a passphrase does not
    // open it.
    assert!(matches!(
        open_with(&file, Unlock::Key(&signer())),
        Err(PackageError::Invalid(_))
    ));
    assert!(matches!(open(&file, PASS), Err(PackageError::Invalid(_))));

    // With a passphrase, and with a handoff code however it is typed.
    let file = with_pass(&c).into_built().unwrap().file;
    assert_eq!(crypto::mode(&file).unwrap(), crypto::Mode::Passphrase);
    assert_eq!(open(&file, PASS).unwrap().contents.blobs, c.blobs);
    assert_eq!(
        open(&file, "not the passphrase").err(),
        Some(PackageError::WrongPassphraseOrDamaged)
    );
    let code = pairing::new_code().unwrap();
    let coded = build_pieces(
        &c,
        header(),
        &signer(),
        Seal::Passphrase {
            passphrase: &code,
            params: FAST,
            random: &Randomness::fresh().unwrap(),
        },
        Extras::default(),
        &BTreeSet::new(),
    )
    .unwrap()
    .into_built()
    .unwrap()
    .file;
    let typed = code.to_lowercase().replace('-', " ");
    let opened = open_typed(&coded, &typed).unwrap();
    assert!(opened.opened_with_code);
    assert!(!open_typed(&file, PASS).unwrap().opened_with_code);

    // Two packages of the same content share no key: nothing repeats.
    let again = key_file(&c);
    assert_ne!(file, again);
    let start = again.len() - 2 * CHUNK;
    assert_ne!(key_file(&c)[start..], again[start..]);
}

/// Where the pieces of each file start in a package file for a key, and how
/// long each piece is with its tag.
fn layout(file: &[u8]) -> Vec<Vec<(usize, usize)>> {
    let opened = open_key(file).unwrap();
    let total: usize = opened
        .manifest
        .files
        .iter()
        .map(|f| stream::sealed_len(f.len).unwrap() as usize)
        .sum();
    let mut at = file.len() - total;
    let mut out = Vec::new();
    for f in &opened.manifest.files {
        let mut left = f.len as usize;
        let mut pieces = Vec::new();
        loop {
            let n = left.min(CHUNK);
            pieces.push((at, n + 16));
            at += n + 16;
            left -= n;
            if left == 0 {
                break;
            }
        }
        out.push(pieces);
    }
    assert_eq!(at, file.len());
    out
}

#[test]
fn a_damaged_file_in_pieces_never_opens_and_never_panics() {
    let c = with_files(&[2 * CHUNK + 100, 700]);
    let file = key_file(&c);
    let dir = TempDir::new("pieces-damaged");
    let layout = layout(&file);
    let files_start = layout[0][0].0;
    let long = layout.iter().find(|pieces| pieces.len() == 3).unwrap();

    // Cut short: at every byte of the prelude, at points through the head,
    // at every piece boundary and one byte to each side of it, and inside
    // pieces.
    let mut cuts: Vec<usize> = (0..120).collect();
    cuts.extend((120..files_start).step_by(97));
    for pieces in &layout {
        for (at, len) in pieces {
            cuts.extend([
                at.saturating_sub(1),
                *at,
                at + 1,
                at + len / 2,
                at + len - 1,
            ]);
        }
    }
    cuts.push(file.len() - 1);
    for cut in cuts {
        assert!(open_key(&file[..cut]).is_err(), "cut at {cut} opened");
    }
    // The same from disk, where nothing may be left behind: in the head, at
    // a piece boundary, and one byte before the end.
    for cut in [files_start - 1, long[1].0, file.len() - 1] {
        let err = open_on_disk(&dir.0, &file[..cut]).err().unwrap();
        assert!(
            err.to_string().contains("cut short") || err == PackageError::WrongPassphraseOrDamaged,
            "cut at {cut}: {err}"
        );
    }

    // One flipped bit: every byte of the prelude, bytes through the head,
    // and the first, a middle and the last byte of every piece and of its
    // tag.
    let mut flips: Vec<usize> = (0..100).collect();
    flips.extend((100..files_start).step_by(61));
    for pieces in &layout {
        for (at, len) in pieces {
            let data = len - 16;
            flips.extend([*at, at + data / 2, at + data.saturating_sub(1)]);
            flips.extend([at + data, at + data + 7, at + len - 1]);
        }
    }
    for at in flips {
        let mut bad = file.clone();
        bad[at] ^= 0x20;
        assert!(open_key(&bad).is_err(), "a flipped bit at {at} opened");
    }
    let mut bad = file.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(matches!(
        open_on_disk(&dir.0, &bad),
        Err(PackageError::Tampered(_))
    ));

    // Bytes after the end.
    let mut longer = file.clone();
    longer.push(0);
    assert!(matches!(open_key(&longer), Err(PackageError::Tampered(_))));
    assert!(matches!(
        open_on_disk(&dir.0, &longer),
        Err(PackageError::Tampered(_))
    ));

    // Random bytes, and a valid start with noise after it.
    for seed in 0..40u8 {
        let noise = bytes_of(300 + seed as usize * 37, seed);
        assert!(open_key(&noise).is_err());
        let mut mixed = file[..11 + seed as usize * 3].to_vec();
        mixed.extend_from_slice(&noise);
        assert!(open_key(&mixed).is_err());
        assert!(open(&mixed, PASS).is_err());
    }
    // The untouched file still opens after all that.
    assert_eq!(open_on_disk(&dir.0, &file).unwrap().contents.files.len(), 3);
}

#[test]
fn pieces_out_of_place_are_refused() {
    // Two files of three pieces each; the screenshot sorts somewhere too.
    let c = with_files(&[3 * CHUNK, 3 * CHUNK]);
    let file = key_file(&c);
    let dir = TempDir::new("pieces-moved");
    let layout = layout(&file);
    let big: Vec<&Vec<(usize, usize)>> = layout.iter().filter(|p| p.len() == 3).collect();
    assert_eq!(big.len(), 2);
    let swap = |a: (usize, usize), b: (usize, usize)| {
        assert_eq!(a.1, b.1);
        let mut moved = file.clone();
        let (x, y) = (file[a.0..a.0 + a.1].to_vec(), file[b.0..b.0 + b.1].to_vec());
        moved[a.0..a.0 + a.1].copy_from_slice(&y);
        moved[b.0..b.0 + b.1].copy_from_slice(&x);
        moved
    };
    // `why` is what the refusal must say: a piece in the wrong place is
    // refused as that piece, where it is read, not only later because the
    // file's hash comes out wrong.
    let refused = |what: &str, why: &str, bad: Vec<u8>| {
        for err in [open_key(&bad).err(), open_on_disk(&dir.0, &bad).err()] {
            assert!(
                matches!(&err, Some(PackageError::Tampered(m)) if m.contains(why)),
                "{what}: {err:?}"
            );
        }
    };
    let place = "not where it belongs";
    // Two pieces of one file change places.
    refused("swapped pieces", place, swap(big[0][0], big[0][1]));
    // The same piece of two files changes places.
    refused(
        "pieces of two files swapped",
        place,
        swap(big[0][1], big[1][1]),
    );
    // The last pieces of two files change places: both are marked last.
    refused("last pieces swapped", place, swap(big[0][2], big[1][2]));
    // A piece twice, in place of its neighbour.
    let mut twice = file.clone();
    let (a, b) = (big[0][0], big[0][1]);
    let first = file[a.0..a.0 + a.1].to_vec();
    twice[b.0..b.0 + b.1].copy_from_slice(&first);
    refused("a repeated piece", place, twice);
    // A piece taken out: the file is shorter than its manifest makes it.
    let mut dropped = file.clone();
    dropped.drain(a.0..a.0 + a.1);
    refused("a dropped piece", "cut short", dropped);
    // The last file left off whole.
    let last = layout.last().unwrap()[0].0;
    refused("a dropped file", "cut short", file[..last].to_vec());

    // The files of another package of the same content, for the same key,
    // under this package's head: every package has its own key.
    let other = key_file(&c);
    assert_eq!(other.len(), file.len());
    let files_start = layout[0][0].0;
    let mut spliced = file[..files_start].to_vec();
    spliced.extend_from_slice(&other[files_start..]);
    refused("files of another package", place, spliced);
    // And the other way round: another package's head over these files.
    let mut spliced = other[..files_start].to_vec();
    spliced.extend_from_slice(&file[files_start..]);
    refused("the head of another package", place, spliced);
}

/// Writes a package for the receiver's key by hand: the real head, then
/// each file's pieces as `mark` says whether a piece is the last one.
fn written_with(c: &Contents, mark: impl Fn(usize, bool) -> bool) -> Vec<u8> {
    let pieces = for_key(c);
    let mut out = pieces.start.clone();
    for (i, entry) in pieces.manifest.files.iter().enumerate() {
        let data = &c.blobs[&entry.sha256];
        let parts: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(CHUNK).collect()
        };
        for (number, part) in parts.iter().enumerate() {
            let last = number + 1 == parts.len();
            let mut piece = part.to_vec();
            let tag = pieces
                .sealer
                .seal(i as u32 + 1, number as u64, mark(number, last), &mut piece)
                .unwrap();
            out.extend_from_slice(&piece);
            out.extend_from_slice(&tag);
        }
    }
    out
}

#[test]
fn a_wrong_last_mark_is_refused() {
    let c = with_files(&[2 * CHUNK + 9]);
    // Written by hand as the writer does it: opens.
    let good = written_with(&c, |_, last| last);
    assert_eq!(open_key(&good).unwrap().contents.blobs, c.blobs);
    // No piece marked last, every piece marked last, the first marked last
    // instead of the last one: each is a file the writer never makes.
    for (what, bad) in [
        ("no last piece", written_with(&c, |_, _| false)),
        ("every piece last", written_with(&c, |_, _| true)),
        (
            "the first piece last",
            written_with(&c, |number, _| number == 0),
        ),
    ] {
        assert!(
            matches!(open_key(&bad), Err(PackageError::Tampered(_))),
            "{what} opened"
        );
    }
}

/// The signed head of `c` with its manifest changed by `edit` and signed
/// again with the signer's key, and then the files as the writer writes
/// them: what a signer who lies about its own files can make.
fn with_manifest(c: &Contents, edit: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
    with_manifest_signed_by(c, edit, &signer())
}

/// [`with_manifest`], with the changed manifest signed by `key`, which need
/// not be the key the manifest names.
fn with_manifest_signed_by(
    c: &Contents,
    edit: impl Fn(&mut serde_json::Value),
    key: &SigningKey,
) -> Vec<u8> {
    let honest = for_key(c);
    let listed: Vec<FileEntry> = honest.manifest.files.clone();
    let signed = sign(
        c,
        header(),
        &signer(),
        Extras::default(),
        &BTreeSet::new(),
        Err(listed.clone()),
    )
    .unwrap();
    let mut entries: BTreeMap<String, Vec<u8>> = signed.entries.into_iter().collect();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&entries["manifest.json"]).unwrap();
    edit(&mut manifest);
    let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    entries.insert("manifest.sig".into(), key.sign(&bytes).to_bytes().to_vec());
    entries.insert("manifest.json".into(), bytes);
    // manifest.json and manifest.sig first, as the writer has them.
    let mut list: Vec<(String, Vec<u8>)> = vec![
        (
            "manifest.json".into(),
            entries.remove("manifest.json").unwrap(),
        ),
        (
            "manifest.sig".into(),
            entries.remove("manifest.sig").unwrap(),
        ),
    ];
    list.extend(entries);
    let head = archive::write(&list).unwrap();
    let (mut out, sealer) = stream::begin(
        Seal::Recipient(&receiver().verifying_key().to_bytes()),
        &head,
    )
    .unwrap();
    let mut buf = Vec::new();
    for (i, entry) in listed.iter().enumerate() {
        let data = &c.blobs[&entry.sha256];
        stream::write_file(
            &sealer,
            i as u32 + 1,
            data.len() as u64,
            &mut &data[..],
            &mut out,
            &mut buf,
        )
        .ok()
        .unwrap();
    }
    out
}

#[test]
fn lengths_that_lie_are_refused_before_anything_is_unpacked() {
    let c = with_files(&[CHUNK + 50]);
    let dir = TempDir::new("pieces-lengths");
    // Unchanged, the hand-made file opens.
    assert!(open_key(&with_manifest(&c, |_| {})).is_ok());

    let big = |m: &serde_json::Value| {
        m["files"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| f["len"].as_u64().unwrap() > 1000)
            .unwrap()
    };
    // The signed manifest says a file is longer or shorter than it is, by a
    // byte, by a piece, or beyond anything: the package file is then not as
    // long as the manifest makes it, and nothing is unpacked.
    for len in [
        0u64,
        CHUNK as u64 + 49,
        CHUNK as u64 + 51,
        50,
        2 * CHUNK as u64 + 50,
        MAX_PACKAGE_BYTES,
        MAX_PACKAGE_BYTES + 1,
        u64::MAX,
    ] {
        let bad = with_manifest(&c, |m| {
            let i = big(m);
            m["files"][i]["len"] = serde_json::json!(len);
        });
        let err = open_on_disk(&dir.0, &bad).err().unwrap();
        assert!(
            matches!(err, PackageError::Tampered(_) | PackageError::Format(_)),
            "length {len}: {err}"
        );
        assert!(open_key(&bad).is_err(), "length {len}");
    }
    // Two files whose lengths are each allowed and together are not.
    let two = with_files(&[10, 20]);
    let bad = with_manifest(&two, |m| {
        for f in m["files"].as_array_mut().unwrap() {
            f["len"] = serde_json::json!(MAX_PACKAGE_BYTES - 5);
        }
    });
    assert!(matches!(open_key(&bad), Err(PackageError::Format(_))));

    // The length of the head, in the prelude: longer than the file, the
    // largest a prelude can say, zero, and smaller than a tag. It is read
    // before anything is decrypted, and no memory is set aside for it.
    let file = key_file(&c);
    let at = 11 + 32 + 32 + 11;
    for len in [u32::MAX, (stream::MAX_HEAD_BYTES + 17) as u32, 0, 15, 16] {
        let mut bad = file.clone();
        bad[at..at + 4].copy_from_slice(&len.to_be_bytes());
        assert!(open_key(&bad).is_err(), "head length {len}");
        assert!(open_on_disk(&dir.0, &bad).is_err(), "head length {len}");
    }
    let mut bad = file[..at + 4].to_vec();
    bad[at..at + 4].copy_from_slice(&(stream::MAX_HEAD_BYTES as u32).to_be_bytes());
    assert!(open_key(&bad).is_err(), "a head that is not there");

    // Key derivation settings out of range are refused before hashing.
    let mut pass = with_pass(&c).into_built().unwrap().file;
    pass[11..15].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        open(&pass, PASS).err(),
        Some(PackageError::format("key derivation settings out of range"))
    );
}

#[test]
fn the_signature_covers_every_file() {
    // Someone who can open the package (the receiver, or anyone with the
    // passphrase) knows the signed head. They write a new package around
    // it, for the same receiver, with other bytes in a file. Every piece is
    // then encrypted correctly, and the signature on the manifest is the
    // signer's own. Only the file's hash in the signed manifest stops it.
    let c = with_files(&[CHUNK + 50]);
    let mut swapped = c.clone();
    for data in swapped.blobs.values_mut() {
        if data.len() > 1000 {
            let last = data.len() - 1;
            data[last] ^= 1;
        }
    }
    let honest = for_key(&c);
    let (mut out, sealer) = stream::begin(
        Seal::Recipient(&receiver().verifying_key().to_bytes()),
        &archive::write(
            &archive::read(
                &stream::open_head(
                    &stream::read_prelude(&mut &honest.start[..], None).unwrap(),
                    &Unlock::Key(&receiver()),
                )
                .unwrap()
                .0,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut buf = Vec::new();
    for (i, entry) in honest.manifest.files.iter().enumerate() {
        let data = &swapped
            .blobs
            .values()
            .find(|d| d.len() as u64 == entry.len)
            .unwrap();
        stream::write_file(
            &sealer,
            i as u32 + 1,
            entry.len,
            &mut &data[..],
            &mut out,
            &mut buf,
        )
        .ok()
        .unwrap();
    }
    let dir = TempDir::new("pieces-signed");
    for err in [
        open_key(&out).err().unwrap(),
        open_on_disk(&dir.0, &out).err().unwrap(),
    ] {
        assert!(
            matches!(&err, PackageError::Tampered(m) if m.contains("not the file the manifest names")),
            "{err}"
        );
    }
    // With the signer's own bytes the same hand-made package opens.
    assert!(open_key(&with_manifest(&c, |_| {})).is_ok());
}

#[test]
fn a_manifest_in_pieces_must_list_its_files_honestly() {
    let c = with_files(&[300, 400]);
    let refused = |what: &str, edit: &dyn Fn(&mut serde_json::Value)| {
        let err = open_key(&with_manifest(&c, edit)).err();
        assert!(
            matches!(
                err,
                Some(PackageError::Tampered(_) | PackageError::Format(_))
            ),
            "{what}: {err:?}"
        );
    };
    let out_of_order = |what: &str, edit: &dyn Fn(&mut serde_json::Value)| {
        let err = open_key(&with_manifest(&c, edit)).err();
        assert!(
            matches!(&err, Some(PackageError::Tampered(m)) if m.contains("not in order")),
            "{what}: {err:?}"
        );
    };
    out_of_order("a file listed twice", &|m| {
        let first = m["files"][0].clone();
        m["files"][1] = first;
    });
    out_of_order("files out of order", &|m| {
        m["files"].as_array_mut().unwrap().reverse();
    });
    // A manifest that someone else signed, or that was changed after it was
    // signed: the key it names did not sign these bytes.
    for (what, key) in [
        ("another key", receiver()),
        ("a made-up key", SigningKey::from_bytes(&[3u8; 32])),
    ] {
        let err = open_key(&with_manifest_signed_by(&c, |_| {}, &key)).err();
        assert!(
            matches!(&err, Some(PackageError::Tampered(m)) if m.contains("signature is not valid")),
            "{what}: {err:?}"
        );
    }
    refused("a file no evidence names", &|m| {
        m["files"][0]["sha256"] = serde_json::json!("0".repeat(64));
    });
    refused("a name that is not a hash", &|m| {
        m["files"][0]["sha256"] = serde_json::json!("../../etc/passwd");
    });
    refused("a file wished away", &|m| {
        m["files"].as_array_mut().unwrap().remove(0);
    });
    refused("a file both carried and left out", &|m| {
        let sha = m["files"][0]["sha256"].clone();
        m["omitted"] = serde_json::json!([sha]);
    });
    refused("the older format's name", &|m| {
        m["format"] = serde_json::json!(FORMAT);
    });
    refused("a format from the future", &|m| {
        m["format"] = serde_json::json!("rfwt-package/4");
    });
    refused("an entry the manifest does not list", &|m| {
        m["entries"]
            .as_object_mut()
            .unwrap()
            .remove("findings.json");
    });

    // The format of pieces in a file that is not in pieces: refused too.
    let mut entries = entries_of(&golden_build().file);
    let mut m: serde_json::Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    m["format"] = serde_json::json!(FORMAT_PIECES);
    entries.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&m).unwrap(),
    );
    resign(&mut entries, &signer());
    assert!(matches!(
        open(&repack(&entries), PASS),
        Err(PackageError::Format(_))
    ));
    // And a list of files in the older file.
    let mut entries = entries_of(&golden_build().file);
    let mut m: serde_json::Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    m["files"] = serde_json::json!([{ "sha256": "0".repeat(64), "len": 1 }]);
    entries.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&m).unwrap(),
    );
    resign(&mut entries, &signer());
    assert!(matches!(
        open(&repack(&entries), PASS),
        Err(PackageError::Tampered(_))
    ));
}

#[test]
fn an_older_rfwt_refuses_a_file_in_pieces() {
    // What an RFWT from before packages were written in pieces does with
    // one: its readers are `crypto::decrypt` and `crypto::open_sealed`,
    // unchanged here, and both look at the file version first.
    let c = with_files(&[100]);
    let not_supported = |err: PackageError| {
        assert_eq!(
            err,
            PackageError::format("package format 3 is not supported by this version of RFWT")
        );
        assert_eq!(
            err.to_string(),
            "Not a usable package: package format 3 is not supported by this version of RFWT"
        );
    };
    let pass = with_pass(&c).into_built().unwrap().file;
    not_supported(crypto::decrypt(&pass, PASS).err().unwrap());
    let key = key_file(&c);
    not_supported(crypto::open_sealed(&key, &receiver()).err().unwrap());
    not_supported(crypto::decrypt(&key, PASS).err().unwrap());
    // The version is where the older reader looks for it, and is neither of
    // the two it knows: that reader's `mode`, which the import form asks
    // first, answered "not supported" for anything else.
    for file in [&pass, &key] {
        assert_eq!(&file[..8], b"RFWTPKG\0");
        assert_eq!(u16::from_be_bytes([file[8], file[9]]), 3);
    }
    // The manifest of a package held in memory says what its maker reads,
    // in a field an older RFWT does not know and leaves alone.
    let whole = build_whole(
        &c,
        header(),
        &signer(),
        Seal::Passphrase {
            passphrase: PASS,
            params: FAST,
            random: &Randomness::fresh().unwrap(),
        },
        Extras {
            pairing: None,
            reads: Some(READS),
        },
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(whole.manifest.format, FORMAT);
    assert_eq!(&whole.file[8..10], &[0, 1]);
    let opened = open(&whole.file, PASS).unwrap();
    assert_eq!(opened.manifest.reads, Some(3));
    // Without it the manifest is byte for byte what it was.
    assert_eq!(golden_build().manifest.reads, None);
    assert!(
        !String::from_utf8_lossy(&entries_of(&golden_build().file)["manifest.json"])
            .contains("reads")
    );
}

/// The file version of a package file.
fn version(file: &[u8]) -> u16 {
    u16::from_be_bytes([file[8], file[9]])
}

async fn reads_of(pool: &SqlitePool, peer: &str) -> i64 {
    let (reads,): (i64,) = sqlx::query_as("SELECT package_format FROM peers WHERE instance_id = ?")
        .bind(peer)
        .fetch_one(pool)
        .await
        .unwrap();
    reads
}

#[tokio::test]
async fn the_file_version_follows_what_the_other_side_reads() {
    use collect::{Lock, make_for};

    let hub_dir = TempDir::new("version-hub");
    let field_dir = TempDir::new("version-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;

    // The first file goes to an RFWT nothing is known about: the older
    // version, which every RFWT reads. It says that its maker reads pieces.
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    assert_eq!(version(&handoff.0.file), 1);
    assert_eq!(handoff.0.manifest.format, FORMAT);
    assert_eq!(handoff.0.manifest.reads, Some(READS));
    let (field, eid, tess) = field_copy_from(&handoff, &field_dir.0, "tess").await;
    let field_key = key_of(&field).await;
    let hub_id = handoff.0.manifest.signer.instance_id.clone();
    assert_eq!(reads_of(&field, &hub_id).await, 3);

    // So the field copy answers in pieces, without anyone choosing.
    field_finding(&field, eid, tess, "Stored XSS").await;
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    assert_eq!(version(&ret.file), 3);
    assert_eq!(ret.manifest.format, FORMAT_PIECES);
    // Files the PM holds are left out of it as before.
    assert_eq!(ret.manifest.omitted, vec![sha256_hex(&png(1))]);
    let opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    import::apply(&hub, &hub_dir.0, &opened, false)
        .await
        .unwrap();
    assert!(has_finding(&hub, hub_eid, "Stored XSS").await);
    let field_id = ret.manifest.signer.instance_id.clone();
    assert_eq!(reads_of(&hub, &field_id).await, 3);

    // And the PM's next file for that person is in pieces too.
    let update = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert_eq!(version(&update.file), 3);
    let opened = open_with(&update.file, Unlock::Key(&field_key)).unwrap();
    import::apply(&field, &field_dir.0, &opened, false)
        .await
        .unwrap();

    // A return with a passphrase still goes to the PM's RFWT: in pieces.
    let pass = make(&field, &field_dir.0, eid, Kind::Return, PASS, FAST)
        .await
        .unwrap();
    assert_eq!(version(&pass.file), 3);

    // A field copy that still runs a version from before: its returns do
    // not say what it reads. The PM's RFWT imports them as ever, and writes
    // the next file for it in the version it can read.
    field_finding(&field, eid, tess, "Open redirect").await;
    let ret = make_for(&field, &field_dir.0, eid, Kind::Return, Lock::Manager)
        .await
        .unwrap();
    let mut opened = open_with(&ret.file, Unlock::Key(&hub_key)).unwrap();
    opened.manifest.reads = None;
    import::apply(&hub, &hub_dir.0, &opened, false)
        .await
        .unwrap();
    assert_eq!(reads_of(&hub, &field_id).await, 0);
    let update = make_for(
        &hub,
        &hub_dir.0,
        hub_eid,
        Kind::Issue,
        Lock::Person { user_id: 2 },
    )
    .await
    .unwrap();
    assert_eq!(
        version(&update.file),
        2,
        "encrypted to its key, held in memory"
    );
    assert_eq!(update.manifest.format, FORMAT_LEFT_OUT);
    // A file for nobody in particular is in the older version as well.
    let anyone = make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
        .await
        .unwrap();
    assert_eq!(version(&anyone.file), 1);
}

/// An attached file of `len` bytes on a finding of the field copy.
async fn attach(pool: &SqlitePool, dir: &Path, eid: i64, by: i64, title: &str, data: &[u8]) {
    let finding = field_finding(pool, eid, by, &format!("Finding for {title}")).await;
    files::store_upload(
        pool,
        dir,
        eid,
        EvidenceOwner::Finding(finding),
        by,
        title,
        "capture.pcap",
        data,
    )
    .await
    .unwrap();
}

/// The evidence files in a files folder, by content hash.
fn evidence_files(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| sha256_hex(&std::fs::read(e.path()).unwrap()))
        .collect()
}

#[tokio::test]
async fn a_return_in_pieces_is_unpacked_checked_and_then_imported() {
    use collect::{Lock, Prepared, prepare};

    let hub_dir = TempDir::new("import-hub");
    let field_dir = TempDir::new("import-field");
    let out_dir = TempDir::new("import-out");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (field, eid, tess) = field_copy_from(&handoff, &field_dir.0, "tess").await;

    // Two captures on the field copy, one of them three pieces long, and
    // the same capture attached a second time.
    let capture = bytes_of(2 * CHUNK + 777, 3);
    let small = bytes_of(4000, 4);
    attach(&field, &field_dir.0, eid, tess, "Capture", &capture).await;
    attach(&field, &field_dir.0, eid, tess, "Small capture", &small).await;
    let before = evidence_files(&hub_dir.0);

    // The return is written to a file through one buffer.
    let prepared = prepare(
        &field,
        &field_dir.0,
        eid,
        Kind::Return,
        Lock::Manager,
        false,
    )
    .await
    .unwrap();
    assert!(matches!(prepared, Prepared::Pieces(_)));
    let len = prepared.file_len();
    let path = out_dir.0.join("return.rfwtpkg");
    let mut out = std::fs::File::create(&path).unwrap();
    prepared.write_to(&mut out).unwrap();
    drop(out);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len);

    // The PM's RFWT opens it from disk: the files are unpacked beside the
    // evidence, not among it.
    let opened = open_file(&path, Unlock::Key(&hub_key), &hub_dir.0).unwrap();
    assert!(opened.is_staged());
    assert_eq!(opened.contents.files.len(), 2);
    assert_eq!(
        evidence_files(&hub_dir.0),
        before,
        "nothing is evidence yet"
    );

    // A preview changes nothing on disk.
    let preview = import::preview(&hub, &hub_dir.0, &opened, false)
        .await
        .unwrap();
    assert_eq!(preview.changes.evidence.added, 2);
    assert_eq!(evidence_files(&hub_dir.0), before);

    // The import makes them evidence, in one step with their rows.
    let applied = import::apply(&hub, &hub_dir.0, &opened, false)
        .await
        .unwrap();
    assert_eq!(applied.changes.evidence.added, 2);
    assert_eq!(
        applied.receipt_for,
        Some(2),
        "files arrived: a receipt is due"
    );
    let mut after = before.clone();
    after.extend([sha256_hex(&capture), sha256_hex(&small)]);
    assert_eq!(evidence_files(&hub_dir.0), after);
    let stored = text(
        &hub,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Capture'",
        hub_eid,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(hub_dir.0.join(&stored)).unwrap(), capture);
    // Moved into place, not copied: the unpacked file and the evidence file
    // are one file on disk until the unpacked one goes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let unpacked = &opened.contents.files[&sha256_hex(&capture)].path;
        assert_eq!(
            std::fs::metadata(unpacked).unwrap().ino(),
            std::fs::metadata(hub_dir.0.join(&stored)).unwrap().ino()
        );
    }
    drop(opened);
    assert!(incoming(&hub_dir.0).is_empty(), "nothing temporary is left");
    assert_eq!(std::fs::read(hub_dir.0.join(&stored)).unwrap(), capture);
    assert_eq!(evidence_files(&hub_dir.0), after);

    // The same file again is refused as a replay, and leaves nothing.
    let opened = open_file(&path, Unlock::Key(&hub_key), &hub_dir.0).unwrap();
    assert!(matches!(
        import::apply(&hub, &hub_dir.0, &opened, false).await,
        Err(PackageError::Rejected(_))
    ));
    drop(opened);
    assert_eq!(evidence_files(&hub_dir.0), after);
    assert!(incoming(&hub_dir.0).is_empty());
}

#[tokio::test]
async fn a_refused_package_leaves_nothing_on_disk() {
    use collect::{Lock, prepare};

    let hub_dir = TempDir::new("refused-hub");
    let field_dir = TempDir::new("refused-field");
    let out_dir = TempDir::new("refused-out");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (field, eid, tess) = field_copy_from(&handoff, &field_dir.0, "tess").await;
    attach(
        &field,
        &field_dir.0,
        eid,
        tess,
        "Capture",
        &bytes_of(3 * CHUNK, 5),
    )
    .await;
    attach(
        &field,
        &field_dir.0,
        eid,
        tess,
        "Late capture",
        &bytes_of(CHUNK, 6),
    )
    .await;
    let before = evidence_files(&hub_dir.0);
    let rows = one(
        &hub,
        "SELECT COUNT(*) FROM evidence WHERE engagement_id = ?",
        hub_eid,
    )
    .await;

    let prepared = prepare(
        &field,
        &field_dir.0,
        eid,
        Kind::Return,
        Lock::Manager,
        false,
    )
    .await
    .unwrap();
    let mut file = Vec::new();
    prepared.write_to(&mut file).unwrap();
    let path = out_dir.0.join("return.rfwtpkg");
    let untouched = |what: &str| {
        assert_eq!(
            evidence_files(&hub_dir.0),
            before,
            "{what}: files folder changed"
        );
        assert!(
            incoming(&hub_dir.0).is_empty(),
            "{what}: something was left"
        );
    };

    // Cut short in the last file, after gigabytes could have been unpacked.
    std::fs::write(&path, &file[..file.len() - 40]).unwrap();
    assert!(matches!(
        open_file(&path, Unlock::Key(&hub_key), &hub_dir.0),
        Err(PackageError::Tampered(_))
    ));
    untouched("cut short");
    // One bit changed in the very last piece: every file before it was
    // unpacked and checked by then, and all of it goes.
    let mut bad = file.clone();
    let last = bad.len() - 20;
    bad[last] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    assert!(matches!(
        open_file(&path, Unlock::Key(&hub_key), &hub_dir.0),
        Err(PackageError::Tampered(_))
    ));
    untouched("changed");
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM evidence WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        rows
    );

    // A package that opens but is refused by the import (here: its sender
    // was never confirmed for this engagement) leaves nothing either.
    sqlx::query("DELETE FROM handoff_pairings")
        .execute(&hub)
        .await
        .unwrap();
    std::fs::write(&path, &file).unwrap();
    let opened = open_file(&path, Unlock::Key(&hub_key), &hub_dir.0).unwrap();
    assert!(matches!(
        import::apply(&hub, &hub_dir.0, &opened, false).await,
        Err(PackageError::Unconfirmed(_))
    ));
    drop(opened);
    untouched("unconfirmed");
    assert_eq!(
        one(
            &hub,
            "SELECT COUNT(*) FROM evidence WHERE engagement_id = ?",
            hub_eid
        )
        .await,
        rows
    );
}

#[tokio::test]
async fn what_a_crash_left_is_removed_at_the_next_start() {
    let dir = TempDir::new("crash");
    let pool = instance().await;
    let eid = engagement(&pool, &dir.0).await;
    let kept = text(
        &pool,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND file_name IS NOT NULL",
        eid,
    )
    .await
    .unwrap();

    // An import that stopped before its commit: its list names a file that
    // no row names, and, as it would after a commit, one that a row names.
    // Beside it an upload that never finished and a half-unpacked package.
    let root = disk::incoming(&dir.0);
    std::fs::create_dir_all(root.join("0123abcd")).unwrap();
    std::fs::write(root.join("0123abcd").join("upload"), vec![1u8; 4096]).unwrap();
    std::fs::write(root.join("0123abcd").join("0000001"), vec![2u8; 4096]).unwrap();
    let orphan = "00112233445566778899aabbccddeeff";
    std::fs::write(dir.0.join(orphan), b"evidence of a package never imported").unwrap();
    std::fs::write(
        root.join("import-feedfacefeedfacefeedfacefeedface"),
        format!("{orphan}\n{kept}\n../../outside\nnot-a-name\n"),
    )
    .unwrap();
    // A file RFWT did not put there is not in any list and stays.
    std::fs::write(dir.0.join("ffeeddccbbaa99887766554433221100"), b"other").unwrap();

    import::recover(&pool, &dir.0).await.unwrap();
    assert!(!dir.0.join(orphan).exists(), "the orphan is gone");
    assert!(dir.0.join(&kept).exists(), "a file a row names stays");
    assert!(dir.0.join("ffeeddccbbaa99887766554433221100").exists());
    assert!(incoming(&dir.0).is_empty());
    // With nothing to do it does nothing, also where the folder is missing.
    import::recover(&pool, &dir.0).await.unwrap();
    import::recover(&pool, &dir.0.join("never-made"))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_changed_evidence_file_stops_a_package_in_pieces() {
    use collect::{Lock, prepare};

    let hub_dir = TempDir::new("changed-hub");
    let field_dir = TempDir::new("changed-field");
    let (hub, hub_eid) = hub_with_tester(&hub_dir.0).await;
    let hub_key = key_of(&hub).await;
    let handoff = hand_off(&hub, &hub_dir.0, hub_eid, 2).await;
    let (field, eid, tess) = field_copy_from(&handoff, &field_dir.0, "tess").await;
    attach(
        &field,
        &field_dir.0,
        eid,
        tess,
        "Capture",
        &bytes_of(CHUNK + 5, 7),
    )
    .await;
    let name = text(
        &field,
        "SELECT file_name FROM evidence WHERE engagement_id = ? AND title = 'Capture'",
        eid,
    )
    .await
    .unwrap();
    let on_disk = field_dir.0.join(&name);
    let original = std::fs::read(&on_disk).unwrap();
    let make = || async {
        let prepared = prepare(
            &field,
            &field_dir.0,
            eid,
            Kind::Return,
            Lock::Manager,
            false,
        )
        .await?;
        let mut out = Vec::new();
        prepared.write_to(&mut out).map(|()| out)
    };

    // The same length with one byte changed, one byte shorter, one longer:
    // the package stops, and what was written does not open.
    for (what, bytes) in [
        ("changed", {
            let mut b = original.clone();
            b[CHUNK] ^= 1;
            b
        }),
        ("shorter", original[..original.len() - 1].to_vec()),
        ("longer", [&original[..], &[0u8][..]].concat()),
    ] {
        std::fs::write(&on_disk, &bytes).unwrap();
        let prepared = prepare(
            &field,
            &field_dir.0,
            eid,
            Kind::Return,
            Lock::Manager,
            false,
        )
        .await;
        // A file whose length changed is caught when the package is made, or
        // when it is written; one that only changed inside, when written.
        let mut out = Vec::new();
        let err = match prepared {
            Ok(p) => p.write_to(&mut out).err().unwrap(),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("Capture") && err.to_string().contains("no longer matches"),
            "{what}: {err}"
        );
        assert!(
            open_with(&out, Unlock::Key(&hub_key)).is_err(),
            "{what}: the unfinished file opened"
        );
    }
    // Gone: refused before anything is recorded.
    std::fs::remove_file(&on_disk).unwrap();
    let err = make().await.err().unwrap();
    assert!(
        err.to_string().contains("missing from the files folder"),
        "{err}"
    );
    // Put back, the next package is whole. The ones that stopped while they
    // were written stay recorded as made, so this one is not #1, and the
    // PM's RFWT says so when it imports it.
    std::fs::write(&on_disk, &original).unwrap();
    let file = make().await.unwrap();
    let opened = open_with(&file, Unlock::Key(&hub_key)).unwrap();
    assert!(opened.manifest.seq > 1);
    let applied = import::apply(&hub, &hub_dir.0, &opened, false)
        .await
        .unwrap();
    assert_eq!(applied.changes.evidence.added, 1);
    assert!(
        applied
            .changes
            .warnings
            .iter()
            .any(|w| w.contains("first package received from this signer, but it is #")),
        "{:?}",
        applied.changes.warnings
    );
}

// Memory and time -------------------------------------------------------------

/// Samples this process's resident memory (as `ps` reports it) every 50 ms
/// on a thread of its own and keeps the largest value.
struct Peak {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    peak_kib: std::sync::Arc<std::sync::atomic::AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn resident_kib() -> u64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

impl Peak {
    fn start() -> Self {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicU64, Ordering},
        };
        let stop = Arc::new(AtomicBool::new(false));
        let peak_kib = Arc::new(AtomicU64::new(resident_kib()));
        let (s, p) = (stop.clone(), peak_kib.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                p.fetch_max(resident_kib(), Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        Self {
            stop,
            peak_kib,
            thread: Some(thread),
        }
    }

    /// The largest resident memory seen since the start, in MiB.
    fn stop(mut self) -> u64 {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.peak_kib.fetch_max(resident_kib(), Ordering::Relaxed);
        self.peak_kib.load(Ordering::Relaxed) / 1024
    }
}

/// Runs one step and prints how long it took and the most memory the
/// process held during it.
async fn measured<T>(what: &str, step: impl std::future::Future<Output = T>) -> T {
    let before = resident_kib() / 1024;
    let peak = Peak::start();
    let start = std::time::Instant::now();
    let out = step.await;
    let took = start.elapsed();
    let peak = peak.stop();
    println!(
        "{what:<44} {:>8.2} s   peak {peak:>5} MiB   (before {before} MiB, after {} MiB)",
        took.as_secs_f64(),
        resident_kib() / 1024
    );
    out
}

/// Builds, writes, reads and imports one package with a lot of evidence, and
/// prints the time and the peak resident memory of each step.
///
/// ```text
/// cargo test -p rfwt-app --features ssr --locked [--release] \
///     large_package_memory_and_time -- --ignored --nocapture
/// ```
///
/// `RFWT_LARGE_MB` is the total size of the evidence files (2048 unless
/// set) and `RFWT_LARGE_FILE_MB` the size of each (64). With
/// `RFWT_LARGE_WHOLE=1` the package is made and read the way it was before
/// packages were written in pieces, held in memory, for comparison; that
/// needs a total the older file can carry (at most 480).
///
/// The files are made in the system's temporary folder and removed at the
/// end: about three times the total is needed there for a moment (the
/// evidence, the package file, and the unpacked files, which the import
/// then links into place instead of copying).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "writes gigabytes to the temporary folder; run it by name"]
async fn large_package_memory_and_time() {
    use std::io::Write as _;

    let number = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let total_mb = number("RFWT_LARGE_MB", 2048);
    let each_mb = number("RFWT_LARGE_FILE_MB", 64).clamp(1, total_mb.max(1));
    let whole = std::env::var("RFWT_LARGE_WHOLE").is_ok();
    let count = total_mb / each_mb;

    let hub_dir = TempDir::new("large-hub");
    let field_dir = TempDir::new("large-field");
    let out_dir = TempDir::new("large-out");
    // Databases in files, as a real RFWT has them (one in memory is gone
    // once its connections have sat idle through a long step).
    let (hub, hub_eid) = file_hub(&out_dir.0.join("hub.db"), &hub_dir.0).await;

    // Synthetic evidence, written through a small buffer and never held
    // whole, so that making it does not count towards the memory below.
    let setup = std::time::Instant::now();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut block = vec![0u8; 1024 * 1024];
    for i in 0..count {
        let name = format!("{:032x}", 0xF00D_0000u64 + i as u64);
        let mut file = std::fs::File::create(hub_dir.0.join(&name)).unwrap();
        let mut hash = Sha256::new();
        for _ in 0..each_mb {
            for word in block.as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                word.copy_from_slice(&state.to_le_bytes());
            }
            hash.update(&block);
            file.write_all(&block).unwrap();
        }
        drop(file);
        sqlx::query(
            "INSERT INTO evidence (engagement_id, kind, title, file_name, original_name, mime,
                                   sha256, created_by)
             VALUES (?, 'file', ?, ?, ?, 'application/octet-stream', ?, 1)",
        )
        .bind(hub_eid)
        .bind(format!("Capture {i}"))
        .bind(&name)
        .bind(format!("capture-{i}.pcap"))
        .bind(hex(&hash.finalize()))
        .execute(&hub)
        .await
        .unwrap();
    }
    drop(block);
    println!(
        "\n{count} evidence files of {each_mb} MiB ({} MiB), {} build, package {}",
        count * each_mb,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        if whole {
            "held in memory (file version 1)"
        } else {
            "written in pieces (file version 3)"
        },
    );
    println!(
        "made the evidence in {:.1} s\n",
        setup.elapsed().as_secs_f64()
    );

    let path = out_dir.0.join("large.rfwtpkg");
    let field = SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(out_dir.0.join("field.db"))
            .create_if_missing(true),
    )
    .await
    .unwrap();
    sqlx::migrate!("./migrations").run(&field).await.unwrap();
    let mut conn = field.acquire().await.unwrap();
    crate::backend::identity::ensure(&mut conn).await.unwrap();
    drop(conn);
    let opened = if whole {
        // As before: the whole file in memory on both sides.
        let built = measured("make (collect, sign, encrypt)", async {
            make(&hub, &hub_dir.0, hub_eid, Kind::Issue, PASS, FAST)
                .await
                .unwrap()
        })
        .await;
        assert_eq!(version(&built.file), 1);
        measured("write the file", async {
            std::fs::write(&path, &built.file).unwrap();
        })
        .await;
        drop(built);
        measured("read and open (decrypt, verify)", async {
            let bytes = std::fs::read(&path).unwrap();
            open_typed(&bytes, PASS).unwrap()
        })
        .await
    } else {
        let pieces = measured("prepare (collect, sign, record)", async {
            if count * each_mb * 1024 * 1024 > 480 * 1024 * 1024 {
                // Too large for the older file: written in pieces for
                // anyone, with nothing known about the receiver.
                let prepared = collect::prepare(
                    &hub,
                    &hub_dir.0,
                    hub_eid,
                    Kind::Issue,
                    collect::Lock::Passphrase {
                        passphrase: PASS,
                        params: FAST,
                    },
                    false,
                )
                .await
                .unwrap();
                match prepared {
                    collect::Prepared::Pieces(pieces) => pieces,
                    collect::Prepared::Whole(_) => panic!("expected a package in pieces"),
                }
            } else {
                let contents = collect::collect_on_disk(
                    &hub,
                    &hub_dir.0,
                    hub_eid,
                    Kind::Issue,
                    &BTreeSet::new(),
                )
                .await
                .unwrap();
                build_pieces(
                    &contents,
                    Header {
                        kind: Kind::Issue,
                        ..header()
                    },
                    &key_of(&hub).await,
                    Seal::Passphrase {
                        passphrase: PASS,
                        params: FAST,
                        random: &Randomness::fresh().unwrap(),
                    },
                    Extras::default(),
                    &BTreeSet::new(),
                )
                .unwrap()
            }
        })
        .await;
        let len = pieces.file_len();
        measured("write the file (read, hash, encrypt)", async {
            let mut out = std::io::BufWriter::with_capacity(
                1024 * 1024,
                std::fs::File::create(&path).unwrap(),
            );
            heavy(|| pieces.write_to(&mut out)).unwrap();
        })
        .await;
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        measured("open (decrypt, verify, unpack to disk)", async {
            open_file_typed(&path, PASS, &field_dir.0).unwrap()
        })
        .await
    };
    println!(
        "{:<44} {} MiB",
        "package file",
        std::fs::metadata(&path).unwrap().len() / (1024 * 1024)
    );
    std::fs::remove_file(&path).unwrap();
    if opened.manifest.kind == Kind::Issue {
        let done = measured("import into an empty workspace", async {
            import::import_issue(&field, &field_dir.0, &opened, "tess", true)
                .await
                .unwrap()
        })
        .await;
        // The synthetic files, and what the example engagement had.
        assert!(done.changes.evidence.added as usize > count);
    }
    drop(opened);
    assert!(incoming(&field_dir.0).is_empty());
    println!();
}
