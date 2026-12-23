//! Hostile archives, built here byte by byte: every bomb is stopped after a few megabytes at most (a test that inflated
//! gigabytes would itself be the failure), nothing is ever written outside the folder, and damage is a refusal, not a panic.

use super::*;

pub fn deflate(b: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(b).unwrap();
    z.finish().unwrap()
}

pub fn crc(b: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(b);
    c.sum()
}

/// One entry as it will be written, every field free to lie.
#[derive(Clone)]
pub struct Raw {
    pub name: Vec<u8>,
    pub local_name: Option<Vec<u8>>,
    pub data: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub usize: u32,
    pub made_by: u16,
    pub external: u32,
    /// The extra fields in the directory.
    pub extra: Vec<u8>,
}

impl Raw {
    pub fn file(name: &str, content: &[u8]) -> Raw {
        Raw {
            name: name.as_bytes().to_vec(),
            local_name: None,
            data: deflate(content),
            method: 8,
            flags: 0,
            crc: crc(content),
            usize: content.len() as u32,
            made_by: 0x0314,
            external: 0o100644 << 16,
            extra: vec![],
        }
    }
    pub fn stored(name: &str, content: &[u8]) -> Raw {
        Raw { data: content.to_vec(), method: 0, ..Raw::file(name, content) }
    }
    pub fn dir(name: &str) -> Raw {
        Raw { external: 0o040755 << 16, ..Raw::stored(name, b"") }
    }
}

/// Writes the entries one after the other, then the directory; `offsets` replaces where the directory says each entry is.
pub fn build_at(entries: &[Raw], offsets: Option<&[u32]>) -> Vec<u8> {
    let mut out = vec![];
    let mut at = vec![];
    for e in entries {
        at.push(out.len() as u32);
        let ln = e.local_name.as_ref().unwrap_or(&e.name);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0x21, 0]);
        out.extend_from_slice(&e.crc.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.usize.to_le_bytes());
        out.extend_from_slice(&(ln.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(ln);
        out.extend_from_slice(&e.data);
    }
    let cd_at = out.len() as u32;
    for (i, e) in entries.iter().enumerate() {
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&e.made_by.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0x21, 0]);
        out.extend_from_slice(&e.crc.to_le_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.usize.to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(e.extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 6]);
        out.extend_from_slice(&e.external.to_le_bytes());
        out.extend_from_slice(&offsets.map(|o| o[i]).unwrap_or(at[i]).to_le_bytes());
        out.extend_from_slice(&e.name);
        out.extend_from_slice(&e.extra);
    }
    let cd_len = out.len() as u32 - cd_at;
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

pub fn build(entries: &[Raw]) -> Vec<u8> {
    build_at(entries, None)
}

/// A tar header with a correct checksum.
pub fn tar_header(name: &[u8], size: u64, ty: u8, link: &[u8]) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len().min(100)].copy_from_slice(&name[..name.len().min(100)]);
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0001750");
    h[116..123].copy_from_slice(b"0001750");
    h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[156] = ty;
    h[157..157 + link.len().min(100)].copy_from_slice(&link[..link.len().min(100)]);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    h
}

/// A tar of (name, type, content) entries, with its end blocks.
pub fn tar(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let mut out = vec![];
    for (name, ty, data) in entries {
        out.extend_from_slice(&tar_header(name, data.len() as u64, *ty, b"target"));
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

pub fn gzip(b: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(b).unwrap();
    z.finish().unwrap()
}

fn small() -> Limits {
    Limits {
        total: 8 << 20,
        per_file: 4 << 20,
        entries: 100,
        folders: Some(100),
        ratio: 100,
        entry_allowance: 1 << 20,
        total_allowance: 2 << 20,
    }
}

fn opts() -> Options {
    Options { limits: small(), ..Options::default() }
}

fn dry_zip(z: &[u8], o: &Options) -> Outcome {
    zip(&z, o, &mut Discard)
}

fn dry_tar(t: &[u8], compressed: bool, o: &Options) -> Outcome {
    let mut r: Box<dyn Tape> = if compressed { Box::new(flate2::read::MultiGzDecoder::new(t)) } else { Box::new(t) };
    stream(&mut *r, t.len() as u64, "x.tar", compressed, o, &mut Discard)
}

fn why(o: &Outcome) -> Option<Why> {
    o.refused.as_ref().map(|r| r.why)
}

/// A folder of its own under the temporary folder, with a "sentinel" place beside it where nothing may ever appear.
fn place(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = std::env::temp_dir().join(format!("heimdall-extract-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let out = base.join("out");
    std::fs::create_dir_all(&out).unwrap();
    (base, out)
}

#[test]
fn an_ordinary_zip_is_extracted() {
    let z = build(&[
        Raw::dir("fonts/"),
        Raw::file("fonts/a.ttf", b"\x00\x01\x00\x00font data"),
        Raw::stored("readme.txt", b"hello"),
        Raw::file("deep/er/b.otf", b"OTTOmore"),
    ]);
    let (base, out) = place("ordinary");
    let o = zip(&z.as_slice(), &opts(), &mut Disk::open(&out).unwrap());
    assert_eq!(o.refused, None);
    assert_eq!(o.files.len(), 3);
    assert_eq!(std::fs::read(out.join("fonts/a.ttf")).unwrap(), b"\x00\x01\x00\x00font data");
    assert_eq!(std::fs::read(out.join("deep/er/b.otf")).unwrap(), b"OTTOmore");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(out.join("readme.txt")).unwrap().permissions().mode() & 0o777, 0o600, "never runnable");
    // --only fonts: the text file is skipped, its reason said
    let (base2, out2) = place("only");
    let o = zip(
        &z.as_slice(),
        &Options { only: vec!["ttf".into(), "otf".into()], limits: small(), ..Options::default() },
        &mut Disk::open(&out2).unwrap(),
    );
    assert_eq!(o.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["fonts/a.ttf", "deep/er/b.otf"]);
    assert!(o.skipped.iter().any(|s| s.name == "readme.txt" && s.reason.contains("ttf, otf")));
    assert!(!out2.join("readme.txt").exists());
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&base2);
}

#[test]
fn a_classic_zip_bomb_stops_early() {
    // 16 MiB of zeros deflate to about 16 KiB: refused once it passes 100 times its packed size, a few megabytes in
    let z = build(&[Raw::file("zeros.bin", &vec![0u8; 16 << 20])]);
    let o = dry_zip(&z, &Options::default());
    assert_eq!(why(&o), Some(Why::Bomb), "{o:?}");
    assert!(o.unpacked < 4 << 20, "it stopped early ({} bytes)", o.unpacked);
    // on disk too, and the partial file is the caller's to remove (extract_command removes the folder)
    let (base, out) = place("bomb");
    let o = zip(&z.as_slice(), &Options::default(), &mut Disk::open(&out).unwrap());
    assert_eq!(why(&o), Some(Why::Bomb));
    assert!(std::fs::metadata(out.join("zeros.bin")).map(|m| m.len()).unwrap_or(0) < 4 << 20);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn many_small_bombs_are_caught_by_the_overall_ratio() {
    // 200 entries of 512 KiB of zeros: each under the per-file allowance, together a bomb
    let one = Raw::file("x", &vec![0u8; 512 << 10]);
    let entries: Vec<Raw> = (0..200).map(|i| Raw { name: format!("z{i}.bin").into_bytes(), ..one.clone() }).collect();
    let z = build(&entries);
    let lim = Limits { entries: 1000, ..Limits::default() };
    let o = dry_zip(&z, &Options { limits: lim, ..Options::default() });
    assert_eq!(why(&o), Some(Why::Bomb), "{o:?}");
    assert!(o.unpacked <= 100 * z.len() as u64 + (512 << 10), "bounded: {}", o.unpacked);
}

#[test]
fn overlapping_entries_and_quines_are_bombs() {
    // two directory entries pointing at one local header (a quine points back at itself the same way)
    let a = Raw::file("a.txt", &vec![b'a'; 4096]);
    let z = build_at(&[a.clone(), a.clone()], Some(&[0, 0]));
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::Bomb));
    // Fifield's overlap: the first file's data holds the second file's whole header, so both unpack the same bytes
    let b = Raw::stored("b.txt", b"x");
    let b_bytes = build(std::slice::from_ref(&b))[..36].to_vec();
    let a = Raw::stored("a.txt", &b_bytes);
    let z = build_at(&[a, b], Some(&[0, 35]));
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::Bomb));
    // the second entry's header inside the first's data
    let big = Raw::stored("big.bin", &[7u8; 2000]);
    let z = build_at(&[big, Raw::stored("in.bin", b"x")], Some(&[0, 100]));
    let o = dry_zip(&z, &opts());
    assert!(matches!(why(&o), Some(Why::Bomb) | Some(Why::Damaged)), "{o:?}");
    assert!(o.files.is_empty(), "nothing was unpacked before the check");
}

#[test]
fn too_many_entries_and_too_big_files() {
    let entries: Vec<Raw> = (0..101).map(|i| Raw::stored(&format!("f{i}"), b"")).collect();
    let o = dry_zip(&build(&entries), &opts());
    assert_eq!(why(&o), Some(Why::TooBig));
    assert!(o.refused.unwrap().reason.contains("more than 100 files"));
    // an honest header over the per-file limit: refused before a byte is unpacked
    let o = dry_zip(&build(&[Raw::stored("big", &vec![1u8; 5 << 20])]), &opts());
    assert_eq!(why(&o), Some(Why::TooBig));
    assert_eq!(o.unpacked, 0);
    // a real ratio but over the total: too big, not a bomb (the scan's warning, not a refusal)
    let noise: Vec<u8> = (0..(3u32 << 20)).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let z = build(&[Raw::stored("a", &noise), Raw::stored("b", &noise), Raw::stored("c", &noise)]);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::TooBig));
}

#[test]
fn headers_that_lie_about_sizes() {
    // says 10 bytes, unpacks to 64 KiB: stopped at the 11th
    let mut r = Raw::file("liar.txt", &vec![b'x'; 64 << 10]);
    r.usize = 10;
    let o = dry_zip(&build(&[r]), &opts());
    assert_eq!(why(&o), Some(Why::Bomb));
    // says more than it has: damaged
    let mut r = Raw::file("short.txt", b"tiny");
    r.usize = 1000;
    assert_eq!(why(&dry_zip(&build(&[r]), &opts())), Some(Why::Damaged));
    // a wrong checksum
    let mut r = Raw::file("crc.txt", b"content");
    r.crc ^= 1;
    assert_eq!(why(&dry_zip(&build(&[r]), &opts())), Some(Why::Damaged));
    // two names for one file
    let mut r = Raw::file("shown.txt", b"x");
    r.local_name = Some(b"hidden.exe".to_vec());
    assert_eq!(why(&dry_zip(&build(&[r]), &opts())), Some(Why::Trick));
}

#[test]
fn names_that_escape_are_refused_and_nothing_leaves_the_folder() {
    for bad in [
        "../evil.txt",
        "a/../../evil.txt",
        "/tmp/evil.txt",
        "C:\\evil.txt",
        "..\\evil.txt",
        ".\u{202E}./evil.txt",
        "a/..\u{200B}/../evil.txt",
    ] {
        let z = build(&[Raw::stored("ok.txt", b"fine"), Raw::stored(bad, b"evil")]);
        let (base, out) = place("slip");
        let o = zip(&z.as_slice(), &opts(), &mut Disk::open(&out).unwrap());
        assert_eq!(why(&o), Some(Why::Escape), "{bad}: {o:?}");
        assert!(o.files.is_empty(), "{bad}: refused before anything was written");
        assert!(!base.join("evil.txt").exists() && !Path::new("/tmp/evil.txt").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
    let t = tar(&[(b"../evil.txt", b'0', b"x")]);
    assert_eq!(why(&dry_tar(&t, false, &opts())), Some(Why::Escape));
    let t = tar(&[(b"/etc/evil", b'0', b"x")]);
    assert_eq!(why(&dry_tar(&t, false, &opts())), Some(Why::Escape));
}

#[test]
fn names_are_cleaned() {
    assert_eq!(clean_name(b"a/./b//c.txt").unwrap(), ["a", "b", "c.txt"]);
    assert_eq!(clean_name("in\u{202E}fdp.exe".as_bytes()).unwrap(), ["infdp.exe"]);
    assert_eq!(clean_name(b"bell\x07\nname").unwrap(), ["bell__name"]);
    assert_eq!(clean_name(b"bad\xFFbyte").unwrap(), ["bad_byte"]);
    assert_eq!(clean_name("zero\u{200B}width".as_bytes()).unwrap(), ["zerowidth"]);
    assert_eq!(why(&Outcome { refused: clean_name(&vec![b'a'; 300]).err(), ..Outcome::default() }), Some(Why::Names));
    let deep = (0..70).map(|_| "d").collect::<Vec<_>>().join("/");
    assert_eq!(clean_name(deep.as_bytes()).unwrap_err().why, Why::Names);
}

#[test]
fn duplicates_and_conflicts_are_refused() {
    let z = build(&[Raw::stored("a.txt", b"1"), Raw::stored("a.txt", b"2")]);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::Names));
    let z = build(&[Raw::stored("a", b"1"), Raw::stored("a/b", b"2")]);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::Names));
    // cleaning that makes two names one is a duplicate too
    let z = build(&[Raw::stored("x.txt", b"1"), Raw::stored("x\u{200B}.txt", b"2")]);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::Names));
    // a folder named twice is fine
    let z = build(&[Raw::dir("d/"), Raw::stored("d/f", b"1"), Raw::dir("d/")]);
    assert_eq!(why(&dry_zip(&z, &opts())), None);
    let t = tar(&[(b"a.txt", b'0', b"1"), (b"a.txt", b'0', b"2")]);
    assert_eq!(why(&dry_tar(&t, false, &opts())), Some(Why::Names));
}

#[test]
fn links_devices_and_encrypted_entries_are_left_out() {
    let link = Raw { external: 0o120777 << 16, ..Raw::stored("link", b"/etc/passwd") };
    let fifo = Raw { external: 0o010644 << 16, ..Raw::stored("fifo", b"") };
    let dev = Raw { external: 0o020644 << 16, ..Raw::stored("dev", b"") };
    let enc = Raw { flags: 1, ..Raw::stored("secret.txt", b"xxxx") };
    let z = build(&[link, fifo, dev, enc, Raw::stored("ok.txt", b"ok")]);
    let (base, out) = place("links");
    let o = zip(&z.as_slice(), &opts(), &mut Disk::open(&out).unwrap());
    assert_eq!(o.refused, None);
    assert_eq!(o.files.len(), 1);
    assert_eq!(o.skipped.len(), 4);
    assert!(o.skipped.iter().any(|s| s.name == "secret.txt" && s.reason.starts_with("encrypted")));
    assert!(std::fs::symlink_metadata(out.join("link")).is_err());
    let _ = std::fs::remove_dir_all(&base);
    let t = tar(&[(b"sym", b'2', b""), (b"hard", b'1', b""), (b"fifo", b'6', b""), (b"chr", b'3', b""), (b"f.txt", b'0', b"data")]);
    let (base, out) = place("tarlinks");
    let mut r: &[u8] = &t;
    let o = stream(&mut r, t.len() as u64, "x.tar", false, &opts(), &mut Disk::open(&out).unwrap());
    assert_eq!(o.refused, None, "{o:?}");
    assert_eq!(o.files.len(), 1);
    assert_eq!(o.skipped.len(), 4);
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn archives_inside_are_kept_as_files() {
    // a ZIP inside a ZIP inside a ZIP: one level is unpacked, the next is a file, never opened here
    let inner = build(&[Raw::file("zeros.bin", &vec![0u8; 4 << 20])]);
    let middle = build(&[Raw::stored("inner.zip", &inner)]);
    let outer = build(&[Raw::stored("middle.zip", &middle)]);
    let o = dry_zip(&outer, &opts());
    assert_eq!(o.refused, None);
    assert_eq!(o.files.len(), 1);
    assert_eq!(o.unpacked, middle.len() as u64);
}

#[test]
fn damaged_and_cut_short_archives_are_refused_not_panics() {
    let z = build(&[Raw::file("a.txt", &vec![b'a'; 3000]), Raw::stored("b.txt", b"bbb")]);
    for cut in 0..z.len() {
        let o = dry_zip(&z[..cut], &opts());
        assert!(o.refused.is_some(), "cut at {cut}");
    }
    let t = tar(&[(b"a.txt", b'0', &[b'a'; 3000]), (b"b.txt", b'0', b"bbb")]);
    for cut in (0..t.len()).step_by(7) {
        let o = dry_tar(&t[..cut], false, &opts());
        // cut on a block boundary right after a whole entry is a tar without its end blocks, and one cut inside its end
        // blocks has all its files: both tolerated
        if o.refused.is_none() {
            assert!(cut % 512 == 0 || o.files.len() == 2, "cut at {cut}: {o:?}");
        }
    }
    let g = gzip(&t);
    for cut in (0..g.len()).step_by(5) {
        // the tar can end (its end blocks) before the gzip trailer: then what was unpacked is whole
        let o = dry_tar(&g[..cut], true, &opts());
        assert!(o.refused.is_some() || o.files.iter().map(|f| f.size).sum::<u64>() == 3003, "cut at {cut}: {o:?}");
    }
}

#[test]
fn tar_and_tar_gz() {
    let long = format!("{}/name.txt", "d".repeat(120));
    let mut t = vec![];
    // a GNU long name, then a pax path, then ordinary entries
    t.extend_from_slice(&tar_header(b"././@LongLink", long.len() as u64 + 1, b'L', b""));
    t.extend_from_slice(long.as_bytes());
    t.push(0);
    t.resize(t.len().div_ceil(512) * 512, 0);
    t.extend_from_slice(&tar_header(b"short", 2, b'0', b""));
    t.extend_from_slice(b"L1");
    t.resize(t.len().div_ceil(512) * 512, 0);
    let pax = b"26 path=pax/long/name.txt\n";
    t.extend_from_slice(&tar_header(b"PaxHeader", pax.len() as u64, b'x', b""));
    t.extend_from_slice(pax);
    t.resize(t.len().div_ceil(512) * 512, 0);
    t.extend_from_slice(&tar_header(b"ignored", 2, b'0', b""));
    t.extend_from_slice(b"P2");
    t.resize(t.len().div_ceil(512) * 512, 0);
    t.extend_from_slice(&tar(&[(b"dir/", b'5', b""), (b"dir/f.txt", b'0', b"hello")]));
    for compressed in [false, true] {
        let data = if compressed { gzip(&t) } else { t.clone() };
        let (base, out) = place(if compressed { "targz" } else { "tar" });
        let mut r: Box<dyn Tape> = if compressed { Box::new(flate2::read::MultiGzDecoder::new(&data[..])) } else { Box::new(&data[..]) };
        let o = stream(&mut *r, data.len() as u64, "x.tar.gz", compressed, &opts(), &mut Disk::open(&out).unwrap());
        assert_eq!(o.refused, None, "{o:?}");
        assert_eq!(std::fs::read(out.join(&long)).unwrap(), b"L1");
        assert_eq!(std::fs::read(out.join("pax/long/name.txt")).unwrap(), b"P2");
        assert_eq!(std::fs::read(out.join("dir/f.txt")).unwrap(), b"hello");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[test]
fn a_tar_gz_bomb_and_a_single_compressed_file() {
    let t = tar(&[(b"zeros.bin", b'0', &vec![0u8; 16 << 20])]);
    let g = gzip(&t);
    let o = dry_tar(&g, true, &Options::default());
    assert_eq!(why(&o), Some(Why::Bomb), "{o:?}");
    assert!(o.unpacked < 8 << 20, "stopped early: {}", o.unpacked);
    // notes.txt.gz holds one file, named without .gz
    let g = gzip(b"just some notes\n");
    let mut r = flate2::read::MultiGzDecoder::new(&g[..]);
    let o = stream(&mut r, g.len() as u64, &single_name("notes.txt.gz"), true, &opts(), &mut Discard);
    assert_eq!(o.refused, None);
    assert_eq!(o.files[0].path, "notes.txt");
    assert_eq!(o.files[0].size, 16);
    assert_eq!(single_name("a.tgz"), "a.tar");
    // a plain file that is not a tar: not an archive
    assert_eq!(why(&dry_tar(&[b'x'; 2000], false, &opts())), Some(Why::Unsupported));
    // a huge size in base-256: too big, refused at the header
    let mut h = tar_header(b"huge", 0, b'0', b"");
    h[124..136].fill(0);
    h[124] = 0x80;
    h[131] = 0x10;
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    assert_eq!(why(&dry_tar(&h, false, &opts())), Some(Why::TooBig));
}

#[test]
fn kinds_are_told_apart() {
    assert_eq!(detect(&build(&[Raw::stored("a", b"x")])), Ok(Some(Format::Zip)));
    assert_eq!(detect(&gzip(b"x")), Ok(Some(Format::Tar(Compression::Gzip))));
    assert_eq!(detect(&tar(&[(b"a", b'0', b"x")])), Ok(Some(Format::Tar(Compression::None))));
    assert_eq!(detect(b"\xFD7zXZ\x00\x00\x04"), Ok(Some(Format::Tar(Compression::Xz))));
    assert_eq!(detect(b"\x28\xB5\x2F\xFD\x00"), Ok(Some(Format::Tar(Compression::Zstd))));
    assert_eq!(detect(b"BZh91AY&SY"), Ok(Some(Format::Tar(Compression::Bzip2))));
    assert_eq!(detect(b"7z\xBC\xAF\x27\x1C\x00\x04"), Err("7z"));
    assert_eq!(detect(b"Rar!\x1A\x07\x01\x00"), Err("RAR"));
    assert_eq!(detect(b"hello"), Ok(None));
    assert_eq!(detect(&[0u8; 1024]), Ok(None));
}

#[test]
fn the_systems_decompressors_stream_under_the_limits() {
    // xz, zstd and bzip2 run as programs: where one is not installed the test says so and passes
    let t = tar(&[(b"f.txt", b'0', b"hello"), (b"zeros.bin", b'0', &vec![0u8; 16 << 20])]);
    for (prog, args, c) in [
        ("/usr/bin/xz", &["-zc"][..], Compression::Xz),
        ("/usr/bin/zstd", &["-qc", "-19"][..], Compression::Zstd),
        ("/usr/bin/bzip2", &["-zc"][..], Compression::Bzip2),
    ] {
        if !Path::new(prog).exists() {
            eprintln!("{prog} is not installed: not tested here");
            continue;
        }
        let mut ch = std::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = ch.stdin.take().unwrap();
        let data = t.clone();
        let w = std::thread::spawn(move || stdin.write_all(&data));
        let packed = ch.wait_with_output().unwrap().stdout;
        w.join().unwrap().unwrap();
        let (base, _) = place(&format!("prog-{c:?}"));
        let f = base.join("a.tar.x");
        std::fs::write(&f, &packed).unwrap();
        let file = crate::intake::open_archive(&f).unwrap();
        assert_eq!(crate::intake::kind_of(&file), Ok(Some(Format::Tar(c))));
        let o = crate::intake::engine(file, "a.tar.x", Format::Tar(c), &Options::default(), &mut Discard);
        assert_eq!(why(&o), Some(Why::Bomb), "{prog}: {o:?}");
        assert!(o.unpacked < 8 << 20, "{prog} stopped early: {}", o.unpacked);
        let o = crate::intake::engine(
            crate::intake::open_archive(&f).unwrap(),
            "a.tar.x",
            Format::Tar(c),
            &Options { only: vec!["txt".into()], limits: Limits { ratio: u64::MAX, ..Limits::default() }, ..Options::default() },
            &mut Discard,
        );
        assert_eq!(o.refused, None, "{prog}: {o:?}");
        assert_eq!(o.files.len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }
}

fn over(o: &Outcome) -> Option<(&'static str, u64, u64)> {
    o.refused.as_ref().and_then(|r| r.over).map(|v| (v.limit, v.value, v.max))
}

#[test]
fn a_limit_refusal_carries_which_limit_and_its_numbers() {
    // ratio: 16 MiB of zeros packed into about 16 KiB
    let o = dry_zip(&build(&[Raw::file("zeros.bin", &vec![0u8; 16 << 20])]), &Options::default());
    let (limit, value, max) = over(&o).expect("numbers");
    assert_eq!((why(&o), limit, max), (Some(Why::Bomb), "ratio", 100));
    assert!(value > 100, "{value}");
    // size: three 3 MiB files of noise over a total of 8 MiB, and one file over the per-file limit
    let noise: Vec<u8> = (0..(3u32 << 20)).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let z = build(&[Raw::stored("a", &noise), Raw::stored("b", &noise), Raw::stored("c", &noise)]);
    assert_eq!((why(&dry_zip(&z, &opts())), over(&dry_zip(&z, &opts()))), (Some(Why::TooBig), Some(("size", 9 << 20, 8 << 20))));
    let o = dry_zip(&build(&[Raw::stored("big", &vec![1u8; 5 << 20])]), &opts());
    assert_eq!(over(&o), Some(("file-size", 5 << 20, 4 << 20)));
    // one file over the per-file limit in a tar is "file-size" too; "size" is only ever the archive in all
    let big = vec![1u8; 5 << 20];
    assert_eq!(over(&dry_tar(&tar(&[(&b"big"[..], b'0', &big[..])]), false, &opts())), Some(("file-size", 5 << 20, 4 << 20)));
    // entries
    let entries: Vec<Raw> = (0..101).map(|i| Raw::stored(&format!("f{i}"), b"")).collect();
    assert_eq!(over(&dry_zip(&build(&entries), &opts())), Some(("entries", 101, 100)));
    // the same for a tar stream
    let names: Vec<Vec<u8>> = (0..101).map(|i| format!("f{i}").into_bytes()).collect();
    let t = tar(&names.iter().map(|n| (n.as_slice(), b'0', &b""[..])).collect::<Vec<_>>());
    assert_eq!(over(&dry_tar(&t, false, &opts())), Some(("entries", 101, 100)));
    // refusals that are no limit carry none
    let a = Raw::file("a.txt", &vec![b'a'; 4096]);
    let o = dry_zip(&build_at(&[a.clone(), a], Some(&[0, 0])), &opts());
    assert_eq!((why(&o), over(&o)), (Some(Why::Bomb), None));
}

#[test]
fn large_lifts_the_size_and_ratio_limits_and_nothing_else() {
    let large = |total, entries| Options { limits: Limits::lifted(total, entries), ..Options::default() };
    // big at a low ratio: refused by the ordinary limits, unpacked with the lifted ones
    let noise: Vec<u8> = (0..(3u32 << 20)).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let z = build(&[Raw::stored("a", &noise), Raw::stored("b", &noise), Raw::stored("c", &noise)]);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::TooBig));
    let (base, out) = place("large");
    let o = zip(&z.as_slice(), &large(64 << 20, 100), &mut Disk::open(&out).unwrap());
    assert!(o.refused.is_none(), "{o:?}");
    assert_eq!((o.files.len(), o.unpacked), (3, 9 << 20));
    assert_eq!(std::fs::metadata(out.join("c")).unwrap().len(), 3 << 20);
    let _ = std::fs::remove_dir_all(&base);
    // a high ratio under the cap is let through too
    let bomb = build(&[Raw::file("zeros.bin", &vec![0u8; 16 << 20])]);
    assert_eq!(why(&dry_zip(&bomb, &Options::default())), Some(Why::Bomb));
    assert!(dry_zip(&bomb, &large(64 << 20, 100)).refused.is_none());
    // the absolute caps hold: a tiny archive that unpacks past them is refused, so are too many entries
    let o = dry_zip(&bomb, &large(8 << 20, 100));
    let (limit, value, max) = over(&o).expect("numbers");
    assert_eq!((why(&o), limit, max), (Some(Why::TooBig), "file-size", 8 << 20), "{o:?}");
    assert!(value > max);
    let five = vec![0u8; 5 << 20];
    let o = dry_zip(&build(&[Raw::file("a", &five), Raw::file("b", &five)]), &large(8 << 20, 100));
    assert_eq!(over(&o), Some(("size", 10 << 20, 8 << 20)), "{o:?}");
    let entries: Vec<Raw> = (0..101).map(|i| Raw::stored(&format!("f{i}"), b"")).collect();
    assert_eq!(over(&dry_zip(&build(&entries), &large(64 << 20, 100))), Some(("entries", 101, 100)));
    assert!(dry_zip(&build(&entries), &large(64 << 20, 101)).refused.is_none());
    // the reader opens no ZIP with more than 100,000 entries: that is said as the cap it is, not as damage, by a plain ZIP's
    // number and by a ZIP64's
    let mut zip64 =
        [&b"PK\x06\x06"[..], &[0; 28], &100_001u64.to_le_bytes(), &[0; 16], b"PK\x06\x07", &[0; 16], b"PK\x05\x06", &[0; 6]].concat();
    zip64.extend([0xFF; 12]);
    zip64.extend([0; 2]);
    let o = dry_zip(&zip64, &Options { limits: Limits::large(), ..Options::default() });
    assert_eq!((why(&o), over(&o)), (Some(Why::TooBig), Some(("entries", 100_001, 100_000))), "{o:?}");
    // the real constants are what the documentation says
    let l = Limits::large();
    assert_eq!((l.total, l.per_file, l.entries, l.ratio), (1 << 40, 1 << 40, 100_000, u64::MAX));
    // names, tricks and shared bytes are refused all the same, before anything is written
    let (base, out) = place("large-names");
    let slip = build(&[Raw::stored("ok.txt", b"fine"), Raw::stored("../evil.txt", b"evil")]);
    let o = zip(&slip.as_slice(), &large(64 << 20, 100), &mut Disk::open(&out).unwrap());
    assert_eq!((why(&o), o.files.len()), (Some(Why::Escape), 0));
    let _ = std::fs::remove_dir_all(&base);
    let mut r = Raw::file("shown.txt", b"x");
    r.local_name = Some(b"hidden.exe".to_vec());
    assert_eq!(why(&dry_zip(&build(&[r]), &large(64 << 20, 100))), Some(Why::Trick));
    let a = Raw::file("a.txt", &vec![b'a'; 4096]);
    let o = dry_zip(&build_at(&[a.clone(), a], Some(&[0, 0])), &large(64 << 20, 100));
    assert_eq!(why(&o), Some(Why::Bomb));
    // a header that says less than the data holds is still a lie
    let mut r = Raw::file("lie.bin", &vec![0u8; 1 << 20]);
    r.usize = 10;
    assert_eq!(why(&dry_zip(&build(&[r]), &large(64 << 20, 100))), Some(Why::Bomb));
}

/// A disk with little room that remembers what was made on it.
struct Small {
    room: u64,
    made: Vec<String>,
}

impl Sink for Small {
    fn dir(&mut self, _: &[String]) -> io::Result<()> {
        Ok(())
    }
    fn file(&mut self, parts: &[String]) -> io::Result<Box<dyn Write + '_>> {
        self.made.push(parts.join("/"));
        Ok(Box::new(io::sink()))
    }
    fn room(&self) -> Option<u64> {
        Some(self.room)
    }
}

/// HEI-100: what an archive says it unpacks to is held against the free space before a byte is written.
#[test]
fn what_does_not_fit_is_refused_before_anything_is_written() {
    let large = |only: &[&str]| Options {
        only: only.iter().map(|s| s.to_string()).collect(),
        limits: Limits::lifted(64 << 20, 100),
        ..Options::default()
    };
    let small = |room| Small { room, made: vec![] };
    let mib = vec![7u8; 1 << 20];
    let secret = Raw { flags: 1, ..Raw::file("secret.bin", &mib) };
    let z = build(&[Raw::file("a.txt", b"small"), Raw::file("b.bin", &mib), secret, Raw::file("c.bin", &mib)]);
    let mut disk = small((2 << 20) + 4);
    let o = zip(&z.as_slice(), &large(&[]), &mut disk);
    assert_eq!((why(&o), disk.made.len(), o.unpacked), (Some(Why::Write), 0, 0), "{o:?}");
    assert_eq!(o.refused.unwrap().reason, "the files could not be written: it unpacks to 3 MiB and there is room for 2 MiB on that disk");
    // the encrypted file is left out, so it needs no room; nor do the files --only leaves out
    assert_eq!(why(&zip(&z.as_slice(), &large(&[]), &mut small((2 << 20) + 5))), None);
    assert_eq!(why(&zip(&z.as_slice(), &large(&["txt"]), &mut small(5))), None);
    // a plain tar: its own size
    let t = tar(&[(b"a.txt", b'0', b"small"), (b"b.bin", b'0', &mib)]);
    let mut disk = small(1 << 20);
    let o = stream(&mut &t[..], t.len() as u64, "x.tar", false, &large(&[]), &mut disk);
    assert_eq!((why(&o), disk.made.len()), (Some(Why::Write), 0), "{o:?}");
    assert_eq!(o.refused.unwrap().reason, "the files could not be written: it is 2 MiB and there is room for 1 MiB on that disk");
    assert_eq!(why(&stream(&mut &t[..], t.len() as u64, "x.tar", false, &large(&["txt"]), &mut small(5))), None);
    // a compressed tar says nothing in front: each file is held against the room when its header comes
    let g = gzip(&t);
    let mut disk = small(1 << 19);
    let o = stream(&mut flate2::read::MultiGzDecoder::new(&g[..]), g.len() as u64, "x.tar.gz", true, &large(&[]), &mut disk);
    assert_eq!((why(&o), disk.made), (Some(Why::Write), vec!["a.txt".to_string()]), "{o:?}");
    // a small one is said in KiB
    let o = zip(&build(&[Raw::file("a.txt", b"small")]).as_slice(), &large(&[]), &mut small(4));
    assert_eq!(o.refused.unwrap().reason, "the files could not be written: it unpacks to 1 KiB and there is room for 0 KiB on that disk");
}

/// HEI-100: what is over a cap no flag lifts is a bomb with its limit, however little room there is: freeing space would not
/// help. A run without `--allow-large` still finds a bomb in front of a file that is too big.
#[test]
fn a_cap_comes_before_the_free_space() {
    let large = Options { limits: Limits::lifted(64 << 20, 100), ..Options::default() };
    let claims = |name: &str, mib: u32| Raw { usize: mib << 20, ..Raw::file(name, b"x") };
    let mut disk = Small { room: 1 << 20, made: vec![] };
    let o = zip(&build(&[claims("a", 40), claims("b", 40)]).as_slice(), &large, &mut disk);
    assert_eq!((why(&o), over(&o)), (Some(Why::TooBig), Some(("size", 80 << 20, 64 << 20))), "{o:?}");
    let o = zip(&build(&[claims("a", 1), claims("b", 65)]).as_slice(), &large, &mut disk);
    assert_eq!((why(&o), over(&o)), (Some(Why::TooBig), Some(("file-size", 65 << 20, 64 << 20))), "{o:?}");
    let t = tar(&[(b"a", b'0', &[7u8; 4096])]);
    let o = stream(&mut &t[..], 65 << 20, "x.tar", false, &large, &mut disk);
    assert_eq!((why(&o), over(&o)), (Some(Why::TooBig), Some(("size", 65 << 20, 64 << 20))), "{o:?}");
    assert!(disk.made.is_empty(), "nothing was written: {:?}", disk.made);
    let zeros = Raw::file("zeros", &vec![0u8; 3 << 20]);
    assert_eq!(why(&dry_zip(&build(&[zeros, claims("b", 65)]), &opts())), Some(Why::Bomb));
}

/// HEI-100: a folder and an empty file take room as well: many of them stop at the room, and the free space is looked at
/// again after enough of them (here the disk is always below its reserve).
#[test]
fn folders_and_empty_files_count_against_the_free_space() {
    let large = Options { limits: Limits::lifted(1 << 30, 10_000), ..Options::default() };
    // 40 folders in each of 125 entries, and 5,000 files
    let deep: Vec<String> = (0..125).map(|i| format!("{i:03}{}", "/d".repeat(39))).collect();
    let flat: Vec<String> = (0..5_000).map(|i| format!("{i:04}")).collect();
    let packed = |names: &[String], ty: u8| gzip(&tar(&names.iter().map(|n| (n.as_bytes(), ty, &b""[..])).collect::<Vec<_>>()));
    for (kind, names, ty) in [("folders", &deep, b'5'), ("files", &flat, b'0')] {
        let g = packed(names, ty);
        for (what, room, most) in [
            ("room", Room { left: 1_000 * EACH, reserve: 0, since_look: 0, each: EACH }, 1_000),
            ("reserve", Room { left: 1 << 40, reserve: u64::MAX, since_look: 0, each: EACH }, LOOK_EVERY / EACH),
            // an exFAT stick gives each one 32 KiB
            ("stick", Room { left: 1_000 * EACH, reserve: 0, since_look: 0, each: 8 * EACH }, 125),
            ("stick-reserve", Room { left: 1 << 40, reserve: u64::MAX, since_look: 0, each: 8 * EACH }, LOOK_EVERY / EACH / 8),
        ] {
            let (base, out) = place(&format!("many-{kind}-{what}"));
            let mut disk = Disk::open(&out).unwrap();
            disk.room = Some(room);
            let o = stream(&mut flate2::read::MultiGzDecoder::new(&g[..]), g.len() as u64, "x.tar.gz", true, &large, &mut disk);
            assert_eq!(why(&o), Some(Why::Write), "{kind}, {what}: {o:?}");
            assert!(o.refused.unwrap().reason.starts_with("the files could not be written: the disk is nearly full ("), "{kind}, {what}");
            let made = count(&out);
            assert!(made >= most && made <= most + 1, "{kind}, {what}: stopped after {made}");
            let _ = std::fs::remove_dir_all(&base);
        }
    }
}

/// HEI-115: an ordinary run makes only so many folders, also of those an archive names in a file's path and lists nowhere.
#[test]
fn an_ordinary_run_makes_only_so_many_folders() {
    // `n` files, each `deep` folders down, and no folder listed
    let names = |n: usize, deep: usize| (0..n).map(|i| format!("{i:03}{}/f.txt", "/d".repeat(deep - 1))).collect::<Vec<_>>();
    let zipped = |names: &[String]| build(&names.iter().map(|n| Raw::stored(n, b"x")).collect::<Vec<_>>());
    let tarred = |names: &[String]| gzip(&tar(&names.iter().map(|n| (n.as_bytes(), b'0', &b"x"[..])).collect::<Vec<_>>()));
    let run = |what: &str, archive: &[u8], o: &Options| {
        let (base, out) = place(&format!("folders-{what}"));
        let mut disk = Disk::open(&out).unwrap();
        let got = match archive.starts_with(b"PK") {
            true => zip(&archive, o, &mut disk),
            false => stream(&mut flate2::read::MultiGzDecoder::new(archive), archive.len() as u64, "x.tar.gz", true, o, &mut disk),
        };
        let made = count(&out);
        let _ = std::fs::remove_dir_all(&base);
        (got, made)
    };
    let many = names(4, 40);
    for (what, archive) in [("zip", zipped(&many)), ("tar", tarred(&many))] {
        let (o, made) = run(what, &archive, &opts());
        assert_eq!((why(&o), over(&o)), (Some(Why::TooBig), Some(("entries", 120, 100))), "{what}: {o:?}");
        assert_eq!(o.refused.unwrap().reason, "it holds more than 100 folders");
        // a ZIP's directory tells it before anything is written; a tar comes one entry after the other
        assert_eq!(made, if what == "zip" { 0 } else { 2 * 41 }, "{what}");
        // a run that is allowed to be large makes them, against the free space
        let (o, made) = run(what, &archive, &Options { limits: Limits::lifted(8 << 20, 100), ..Options::default() });
        assert_eq!((why(&o), made), (None, 4 * 41), "{what}: {o:?}");
        // --only makes the folders of the files it keeps, and only those count
        let (o, made) = run(what, &archive, &Options { only: vec!["ttf".into()], limits: small(), ..Options::default() });
        assert_eq!((why(&o), made, o.skipped.len()), (None, 0, 4), "{what}: {o:?}");
        // a folder is counted once, however many files name it, and as many as the limit are fine
        let shared: Vec<String> = (0..50).flat_map(|i| [format!("a/{i:02}/f.txt"), format!("a/{i:02}/g.txt")]).collect();
        let (o, made) = run(what, &if what == "zip" { zipped(&shared) } else { tarred(&shared) }, &opts());
        assert_eq!((why(&o), made), (None, 1 + 50 + 100), "{what}: {o:?}");
    }
    // listed folders count as well, with what is above them, and --only makes none of them
    let dirs: Vec<String> = (0..4).map(|i| format!("{i}{}/", "/d".repeat(39))).collect();
    let listed = [
        build(&dirs.iter().map(|n| Raw::dir(n)).collect::<Vec<_>>()),
        gzip(&tar(&dirs.iter().map(|n| (n.as_bytes(), b'5', &b""[..])).collect::<Vec<_>>())),
    ];
    for archive in listed {
        assert_eq!(over(&run("listed", &archive, &opts()).0), Some(("entries", 120, 100)));
        assert_eq!(why(&run("listed", &archive, &Options { only: vec!["ttf".into()], limits: small(), ..Options::default() }).0), None);
    }
    // exactly the limit, and one more
    for (deep, want) in [(50, None), (51, Some(("entries", 102, 100)))] {
        assert_eq!(over(&run("edge", &zipped(&names(2, deep)), &opts()).0), want);
    }
    // the dry run of `scan` makes no folder: it goes on and finds the bomb behind them
    let mut hidden: Vec<Raw> = many.iter().map(|n| Raw::stored(n, b"x")).collect();
    hidden.push(Raw::file("zeros.bin", &vec![0u8; 3 << 20]));
    assert_eq!(why(&dry_zip(&build(&hidden), &opts())), Some(Why::Bomb));
    // as many as the entries, so an archive that lists its folders is never refused for them
    let l = Limits::default();
    assert_eq!((l.folders, l.entries, Limits::large().folders), (Some(10_000), 10_000, None));
}

/// How many files and folders are in a folder, at any depth.
fn count(dir: &Path) -> u64 {
    let inside = |e: std::fs::DirEntry| if e.file_type().unwrap().is_dir() { count(&e.path()) } else { 0 };
    std::fs::read_dir(dir).unwrap().map(|e| 1 + inside(e.unwrap())).sum()
}

/// HEI-100: writing stops on its own when the room is used up (what no header told, or told wrong), or when the disk is down
/// to its reserve because something else fills it.
#[test]
fn writing_stops_when_space_runs_low() {
    let large = Options { limits: Limits::lifted(1 << 30, 100), ..Options::default() };
    let g = gzip(&vec![7u8; 40 << 20]);
    for (name, room, most) in [
        ("room", Room { left: 3 << 20, reserve: 0, since_look: 0, each: EACH }, 3 << 20),
        ("reserve", Room { left: 1 << 40, reserve: u64::MAX, since_look: 0, each: EACH }, LOOK_EVERY),
    ] {
        let (base, out) = place(&format!("low-{name}"));
        let mut disk = Disk::open(&out).unwrap();
        disk.room = Some(room);
        let o = stream(&mut flate2::read::MultiGzDecoder::new(&g[..]), g.len() as u64, "sevens", true, &large, &mut disk);
        assert_eq!(why(&o), Some(Why::Write), "{name}: {o:?}");
        assert!(o.refused.unwrap().reason.starts_with("the files could not be written: the disk is nearly full ("), "{name}");
        let written = std::fs::metadata(out.join("sevens")).unwrap().len();
        assert!(written >= most && written <= most + (128 << 10), "{name}: stopped after {written} bytes");
        let _ = std::fs::remove_dir_all(&base);
    }
    // an ordinary run, 512 MiB at most, counts nothing; a large one knows its room, less than what is free
    let (base, out) = place("low-none");
    assert_eq!(Disk::open(&out).unwrap().room(), None);
    let sparing = Disk::open_sparing(&out).unwrap();
    let r = sparing.room.as_ref().expect("this filesystem says what is free");
    let (_, size, block) = space(&sparing.root).unwrap();
    assert_eq!((r.reserve, r.each), ((1 << 30).min(size / 20), EACH.max(block)));
    let _ = std::fs::remove_dir_all(&base);
}

// ---- one file out of an archive (HEI-118) ----

/// Keeps what a run writes, by name (a folder's ends in "/").
#[derive(Default, Debug, PartialEq)]
struct Kept(Vec<(String, Vec<u8>)>);

impl Sink for Kept {
    fn dir(&mut self, parts: &[String]) -> io::Result<()> {
        self.0.push((format!("{}/", parts.join("/")), vec![]));
        Ok(())
    }
    fn file(&mut self, parts: &[String]) -> io::Result<Box<dyn Write + '_>> {
        self.0.push((parts.join("/"), vec![]));
        Ok(Box::new(&mut self.0.last_mut().unwrap().1))
    }
}

fn one(file: &str) -> Options {
    Options { file: Some(clean_name(file.as_bytes()).unwrap()), limits: small().one_file(), ..Options::default() }
}

/// `o` on the same entries (a name ending in "/" is a folder) as a ZIP, a tar and a tar.gz: what was written, what came of it.
fn each_kind(entries: &[(&str, &[u8])], o: &Options) -> Vec<(&'static str, Kept, Outcome)> {
    let raw: Vec<Raw> = entries.iter().map(|(n, b)| if n.ends_with('/') { Raw::dir(n) } else { Raw::file(n, b) }).collect();
    let t: Vec<(&[u8], u8, &[u8])> = entries.iter().map(|(n, b)| (n.as_bytes(), if n.ends_with('/') { b'5' } else { b'0' }, *b)).collect();
    let (z, t) = (build(&raw), tar(&t));
    let g = gzip(&t);
    let mut kept = Kept::default();
    let said = zip(&z.as_slice(), o, &mut kept);
    let mut out = vec![("zip", kept, said)];
    let mut kept = Kept::default();
    let said = stream(&mut &t[..], t.len() as u64, "x.tar.out", false, o, &mut kept);
    out.push(("tar", kept, said));
    let mut kept = Kept::default();
    let said = stream(&mut flate2::read::MultiGzDecoder::new(&g[..]), g.len() as u64, "x.tar", true, o, &mut kept);
    out.push(("tar.gz", kept, said));
    out
}

#[test]
fn one_file_is_written_and_nothing_else() {
    let entries: [(&str, &[u8]); 4] = [("docs/", b""), ("docs/readme.txt", b"read me"), ("docs/deep/er.txt", b"deep"), ("top.txt", b"top")];
    // however the path is written that the archive's own cleaned name is
    for asked in ["docs/readme.txt", "docs\\readme.txt", "./docs//readme.txt", "do\u{200B}cs/readme.txt"] {
        for (kind, kept, o) in each_kind(&entries, &one(asked)) {
            assert_eq!(o.refused, None, "{kind} {asked}");
            assert_eq!(kept, Kept(vec![("docs/readme.txt".into(), b"read me".to_vec())]), "{kind} {asked}");
            assert_eq!(o.files, [Written { name: "docs/readme.txt".into(), path: "docs/readme.txt".into(), size: 7 }], "{kind}");
            assert_eq!(o.skipped, [], "{kind}: nothing is said about the others");
        }
    }
    // a name in an old code page: asked for as a listing shows it (the byte it cannot read replaced), or as it was cleaned
    let z = build(&[Raw { name: b"M\x81ller.txt".to_vec(), ..Raw::file("", b"hi") }]);
    for asked in ["M\u{FFFD}ller.txt", "M_ller.txt"] {
        assert_eq!(dry_zip(&z, &one(asked)).files.len(), 1, "{asked}");
    }
}

#[test]
fn a_file_that_cannot_be_given_is_an_error_about_the_question() {
    type Entries<'a> = &'a [(&'a str, &'a [u8])];
    let cases: [(Entries, &str, &str); 6] = [
        (&[("docs/a.txt", b"x")], "docs/none.txt", "docs/none.txt is not in the archive"),
        (&[("docs/a.txt", b"x")], "a.txt", "a.txt is not in the archive"),
        (&[("docs/", b""), ("docs/a.txt", b"x")], "docs", "docs is a folder, not a file"),
        (&[("docs/a.txt", b"x")], "docs", "docs is a folder, not a file"),
        (&[], "a.txt", "a.txt is not in the archive"),
        (
            &[("a.txt", b"1"), ("b.txt", b"2"), ("a.txt", b"3")],
            "a.txt",
            "a.txt is in the archive twice, and which of the two is meant cannot be told",
        ),
    ];
    for (entries, asked, says) in cases {
        for (kind, _, o) in each_kind(entries, &one(asked)) {
            assert_eq!((why(&o), o.refused.unwrap().reason.as_str()), (Some(Why::Asked), says), "{kind}");
        }
    }
    // what is never unpacked is not when it is asked for either, and nothing is written
    let never = [
        (Raw { external: 0o120777 << 16, ..Raw::stored("x", b"/etc/passwd") }, "x cannot be taken out: a link (links are never made"),
        (Raw { external: 0o010644 << 16, ..Raw::stored("x", b"") }, "x cannot be taken out: a FIFO"),
        (Raw { flags: 1, ..Raw::stored("x", b"xxxx") }, "x cannot be taken out: encrypted: Heimdall cannot look inside"),
        (Raw { method: 12, ..Raw::stored("x", b"xxxx") }, "x cannot be taken out: packed with a method Heimdall does not read (12)"),
    ];
    for (entry, says) in never {
        let mut kept = Kept::default();
        let o = zip(&build(&[Raw::stored("ok.txt", b"ok"), entry]).as_slice(), &one("x"), &mut kept);
        assert_eq!((why(&o), &kept), (Some(Why::Asked), &Kept::default()));
        assert!(o.refused.as_ref().unwrap().reason.starts_with(says), "{o:?}");
    }
    for ty in *b"12346S" {
        let t = tar(&[(b"ok.txt", b'0', b"ok"), (b"x", ty, b"")]);
        let mut kept = Kept::default();
        let o = stream(&mut &t[..], t.len() as u64, "x.tar.out", false, &one("x"), &mut kept);
        assert_eq!((why(&o), kept), (Some(Why::Asked), Kept::default()), "{}", ty as char);
        assert!(o.refused.unwrap().reason.starts_with("x cannot be taken out: a"));
    }
}

/// An archive that is refused is refused whatever is asked of it: the names and the bytes shared are looked at in all of it.
#[test]
fn the_other_names_are_checked_for_one_file_too() {
    for (others, expected) in [
        ([("../evil.txt", b"x"), ("b.txt", b"x")], Why::Escape),
        ([("/evil.txt", b"x"), ("b.txt", b"x")], Why::Escape),
        ([("b.txt", b"x"), ("b.txt", b"x")], Why::Names),
        ([("b", b"x"), ("b/c", b"x")], Why::Names),
    ] {
        let mut entries: Vec<(&str, &[u8])> = vec![("ok.txt", b"ok")];
        entries.extend(others.iter().map(|(n, b)| (*n, &b[..])));
        for (kind, _, o) in each_kind(&entries, &one("ok.txt")) {
            assert_eq!(why(&o), Some(expected), "{kind} {others:?}");
        }
    }
    let ok = Raw::stored("ok.txt", b"ok");
    let trick = Raw { local_name: Some(b"hidden.exe".to_vec()), ..Raw::file("shown.txt", b"x") };
    assert_eq!(why(&dry_zip(&build(&[ok.clone(), trick]), &one("ok.txt"))), Some(Why::Trick));
    let a = Raw::file("a.txt", &vec![b'a'; 4096]);
    let at = build(std::slice::from_ref(&ok)).windows(4).position(|w| w == b"PK\x01\x02").unwrap() as u32;
    let z = build_at(&[ok, a.clone(), Raw { name: b"b.txt".to_vec(), ..a }], Some(&[0, at, at]));
    assert_eq!(why(&dry_zip(&z, &one("ok.txt"))), Some(Why::Bomb));
}

/// The limits count what a run unpacks. The others of a ZIP are never unpacked, so what they hold, or say they hold, is
/// nothing to one small file beside them; the stream of a compressed tar is unpacked on the way to it, and counts.
#[test]
fn the_limits_count_what_is_unpacked_for_one_file() {
    let zeros = vec![0u8; 16 << 20];
    let mut entries: Vec<Raw> = (0..150).map(|i| Raw::stored(&format!("d{i}/f"), b"x")).collect();
    entries.push(Raw::file("zeros.bin", &zeros));
    entries.push(Raw { usize: u32::MAX - 1, ..Raw::file("liar.bin", b"x") });
    entries.push(Raw::stored("ok.txt", b"ok"));
    let z = build(&entries);
    assert_eq!(why(&dry_zip(&z, &opts())), Some(Why::TooBig), "153 entries are too many for all of it");
    let o = dry_zip(&z, &one("ok.txt"));
    assert_eq!((o.refused, o.files.len(), o.unpacked), (None, 1, 2));
    // the file asked for has the limits any file has
    let o = dry_zip(&z, &one("zeros.bin"));
    assert_eq!(over(&o).map(|v| v.0), Some("file-size"), "{o:?}");
    let ratio = Options { limits: Limits { per_file: 64 << 20, total: 64 << 20, ..small() }.one_file(), ..one("zeros.bin") };
    assert_eq!((why(&dry_zip(&z, &ratio)), over(&dry_zip(&z, &ratio)).map(|v| v.0)), (Some(Why::Bomb), Some("ratio")));
    let o = dry_zip(&build(&[Raw { usize: 10, ..Raw::file("liar.txt", &vec![b'x'; 64 << 10]) }]), &one("liar.txt"));
    assert_eq!(why(&o), Some(Why::Bomb), "more than its header says");
    assert_eq!(small().one_file(), Limits { entries: ABSOLUTE_ENTRIES, folders: None, ..small() }, "no other limit moves");
    // a tar.gz: a bomb on the way to the file is stopped as in any run, and can be allowed
    let g = gzip(&tar(&[(b"zeros.bin", b'0', &zeros), (b"ok.txt", b'0', b"ok")]));
    let o = dry_tar(&g, true, &one("ok.txt"));
    assert_eq!((why(&o), over(&o).map(|v| v.0)), (Some(Why::Bomb), Some("ratio")), "{o:?}");
    let o = dry_tar(&g, true, &Options { limits: Limits::large().one_file(), ..one("ok.txt") });
    assert_eq!((o.refused, o.files.len()), (None, 1));
}

/// A plain tar is a file on disk: what is not asked for is jumped over, so one file comes fast out of a tar of any size.
#[test]
fn a_plain_tar_is_jumped_through_to_one_file() {
    let t = tar(&[(b"big.bin", b'0', &vec![7u8; 9 << 20]), (b"ok.txt", b'0', b"ok"), (b"more.bin", b'0', &vec![7u8; 9 << 20])]);
    let (base, _) = place("jump");
    let f = base.join("a.tar");
    let run = |bytes: &[u8], asked: &str| {
        std::fs::write(&f, bytes).unwrap();
        crate::intake::engine(crate::intake::open_archive(&f).unwrap(), "a.tar", Format::Tar(Compression::None), &one(asked), &mut Discard)
    };
    let o = run(&t, "ok.txt");
    assert_eq!((&o.refused, o.files.len()), (&None, 1), "18 MiB of others under a limit of 8 MiB");
    assert!(o.unpacked < 64 << 10, "only the headers and the file were read: {}", o.unpacked);
    assert_eq!(why(&run(&t, "none.txt")), Some(Why::Asked));
    // cut short inside a file that is jumped over: noticed all the same
    let o = run(&t[..t.len() - (2 << 20)], "ok.txt");
    assert_eq!((why(&o), o.refused.unwrap().reason.as_str()), (Some(Why::Damaged), "it is cut short"));
    let _ = std::fs::remove_dir_all(&base);
}

/// What 7-Zip and others list in a compressed archive is one file, the archive's name without the compression's extension:
/// asked for by that name it comes out unpacked once, also when it is a tar.
#[test]
fn a_compressed_archive_is_one_file_by_its_own_name() {
    let t = tar(&[(b"a.txt", b'0', b"a"), (b"x.tar", b'0', b"another x.tar")]);
    for (inside, name) in [(&t[..], "x.tar"), (b"just some notes\n", "notes.txt")] {
        let g = gzip(inside);
        let run = |asked: &str| {
            let mut kept = Kept::default();
            let o = stream(&mut flate2::read::MultiGzDecoder::new(&g[..]), g.len() as u64, name, true, &one(asked), &mut kept);
            (o, kept)
        };
        let (o, kept) = run(name);
        assert_eq!((o.refused, kept), (None, Kept(vec![(name.into(), inside.to_vec())])), "{name}");
        assert_eq!(why(&run("other.txt").0), Some(Why::Asked), "{name}");
    }
}

/// Archives made on Windows with a name in an old code page often give it in Unicode too (WinZip, WinRAR, Info-ZIP): that is
/// the name 7-Zip lists, so it is the one to ask for, and the one the file gets.
#[test]
fn a_name_given_in_unicode_too_is_the_name() {
    let field = |of: &[u8], name: &str| {
        let mut x = vec![0x75, 0x70];
        x.extend_from_slice(&(5 + name.len() as u16).to_le_bytes());
        x.push(1);
        x.extend_from_slice(&crc(of).to_le_bytes());
        x.extend_from_slice(name.as_bytes());
        x
    };
    let raw = b"docs/M\x81ller.txt";
    let entry = |extra: Vec<u8>| build(&[Raw { name: raw.to_vec(), extra, ..Raw::file("", b"hi") }]);
    let z = entry(field(raw, "docs/M\u{fc}ller.txt"));
    for o in [opts(), one("docs/M\u{fc}ller.txt")] {
        let mut kept = Kept::default();
        let said = zip(&z.as_slice(), &o, &mut kept);
        assert_eq!((said.refused, kept), (None, Kept(vec![("docs/M\u{fc}ller.txt".into(), b"hi".to_vec())])));
        assert_eq!(said.files[0].name, "docs/M\u{fc}ller.txt");
    }
    // it is a name like any other: checked, and both are
    assert_eq!(why(&dry_zip(&entry(field(raw, "../M\u{fc}ller.txt")), &opts())), Some(Why::Escape));
    let slip = Raw { name: b"../a".to_vec(), extra: field(b"../a", "a"), ..Raw::file("", b"hi") };
    assert_eq!(why(&dry_zip(&build(&[slip]), &opts())), Some(Why::Escape));
    // one that belongs to another name (its checksum says of which) does not count
    assert_eq!(dry_zip(&entry(field(b"old.txt", "docs/other.txt")), &opts()).files[0].path, "docs/M_ller.txt");
}
