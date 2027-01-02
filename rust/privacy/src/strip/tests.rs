use super::*;
use crate::samples;
use crate::zip;

fn has(r: &Removed, s: &str) -> bool {
    r.iter().any(|x| x.contains(s))
}

fn no_secret(b: &[u8]) {
    for s in [&b"Jane Roe"[..], b"FakeCam", b"Example Corp", b"jroe", b"SN0042", b"Paris"] {
        assert!(!b.windows(s.len()).any(|w| w == s), "{} is still in it", String::from_utf8_lossy(s));
    }
}

/// Every part of a ZIP-based file, unpacked, joined: for looking for what must be gone.
fn unpacked(z: &[u8]) -> Vec<u8> {
    let a = zip::read(&z).unwrap();
    let mut all = vec![];
    let mut budget = 1 << 30;
    for e in &a.entries {
        all.extend(zip::content(&z, e, 1 << 26, &mut budget).unwrap());
    }
    all
}

#[test]
fn jpeg_loses_gps_camera_xmp_iptc_comment_and_keeps_its_look() {
    let mut r = vec![];
    let out = clean(Kind::Jpeg, &samples::jpeg(), &mut r).unwrap();
    for w in [
        "GPS position",
        "Camera make and model",
        "Maker notes",
        "serial numbers",
        "XMP metadata",
        "IPTC",
        "Comment",
        "Data after the picture",
    ] {
        assert!(has(&r, w), "{w}: {r:?}");
    }
    no_secret(&out);
    assert!(out.windows(12).any(|w| w == b"ICC_PROFILE\0"), "the colour profile stays");
    assert!(out.windows(5).any(|w| w == b"JFIF\0"));
    assert!(out.ends_with(b"\xFF\xD9"));
    // the picture is turned (orientation 6): a tiny EXIF says so, and nothing else
    let (what, o) = exif::describe(&out[out.windows(6).position(|w| w == b"Exif\0\0").unwrap() + 6..]);
    assert_eq!(o, 6);
    assert!(what.is_empty());
    let mut again = vec![];
    clean(Kind::Jpeg, &out, &mut again).unwrap();
    assert!(again.is_empty(), "a clean copy has nothing more to remove: {again:?}");
}

#[test]
fn png_loses_text_xmp_exif_time_and_private_chunks() {
    let mut r = vec![];
    let out = clean(Kind::Png, &samples::png(), &mut r).unwrap();
    for w in ["XMP metadata", "Text fields", "GPS position", "Time it was last changed", "Private data (prVt)"] {
        assert!(has(&r, w), "{w}: {r:?}");
    }
    no_secret(&out);
    assert!(out.windows(4).any(|w| w == b"gAMA"));
    assert!(out.windows(4).any(|w| w == b"eXIf"), "the orientation stays");
    let mut again = vec![];
    clean(Kind::Png, &out, &mut again).unwrap();
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn webp_loses_exif_and_xmp_and_its_flags_say_so() {
    let mut r = vec![];
    let out = clean(Kind::Webp, &samples::webp(), &mut r).unwrap();
    assert!(has(&r, "GPS position") && has(&r, "XMP metadata"), "{r:?}");
    no_secret(&out);
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize, out.len() - 8);
    assert_eq!(out[20] & 0x04, 0, "no XMP flag");
    assert_eq!(out[20] & 0x08, 0x08, "the EXIF flag stays for the orientation chunk");
    assert!(!out.windows(4).any(|w| w == b"XMP "));
}

#[test]
fn tiff_keeps_its_picture_and_loses_the_rest() {
    let mut r = vec![];
    let out = clean(Kind::Tiff, &samples::tiff(), &mut r).unwrap();
    for w in ["Camera make and model", "GPS position", "Author and copyright", "Software"] {
        assert!(has(&r, w), "{w}: {r:?}");
    }
    no_secret(&out);
    let mut again = vec![];
    let out2 = clean(Kind::Tiff, &out, &mut again).unwrap();
    assert!(again.is_empty(), "{again:?}");
    assert_eq!(out, out2, "cleaning a clean TIFF changes nothing");
    assert!(out.contains(&0x80), "the pixel is there");
}

#[test]
fn heif_items_are_blanked_in_place() {
    let src = samples::heic();
    let mut r = vec![];
    let out = clean(Kind::Heif, &src, &mut r).unwrap();
    assert!(has(&r, "GPS position") && has(&r, "XMP metadata"), "{r:?}");
    assert_eq!(out.len(), src.len(), "nothing moves, so every offset stays right");
    no_secret(&out);
    assert!(out.windows(16).any(|w| w == [0xAA; 16]), "the picture item is untouched");
}

#[test]
fn pdf_loses_its_information_xmp_and_id_and_still_reads() {
    let mut r = vec![];
    let out = clean(Kind::Pdf, &samples::pdf(false), &mut r).unwrap();
    assert!(has(&r, "Document information (Author, Producer, CreationDate, Title)"), "{r:?}");
    assert!(has(&r, "XMP metadata") && has(&r, "Document id"), "{r:?}");
    no_secret(&out);
    let d = crate::pdf::Doc::scan(&out);
    let root = d.trailer_ref(b"Root").unwrap();
    assert!(d.objs.contains_key(&root) && d.objs.contains_key(&3), "the catalogue and the page are there");
    assert!(!d.trailer_has(b"Info") && !d.trailer_has(b"ID"));
    verify_pdf(&out).unwrap();
    let mut again = vec![];
    clean(Kind::Pdf, &out, &mut again).unwrap();
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn encrypted_and_damaged_pdfs_are_left_alone() {
    let enc = samples::pdf_from(&["<< /Type /Catalog >>"], "/Encrypt << /Filter /Standard >>");
    assert!(clean(Kind::Pdf, &enc, &mut vec![]).unwrap_err().contains("encrypted"));
    assert!(clean(Kind::Pdf, b"%PDF-1.4 nothing", &mut vec![]).is_err());
}

#[test]
fn office_loses_author_company_template_and_rsids() {
    let mut r = vec![];
    let out = clean(Kind::Office, &samples::docx(false), &mut r).unwrap();
    for w in [
        "Author",
        "Last modified by",
        "Revision number",
        "Company",
        "Template name",
        "Template path",
        "Editing time",
        "Editing session IDs",
        "Program and version",
    ] {
        assert!(has(&r, w), "{w}: {r:?}");
    }
    let all = unpacked(&out);
    no_secret(&all);
    assert!(all.windows(5).any(|w| w == b"Hello"), "the text stays");
    let a = zip::read(&out).unwrap();
    assert!(a.entries.iter().all(|e| e.date == zip::DOS_DATE && e.extra_len == 0));
    let mut again = vec![];
    clean(Kind::Office, &out, &mut again).unwrap();
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn opendocument_loses_meta_and_printer_and_keeps_mimetype_first() {
    let mut r = vec![];
    let out = clean(Kind::OpenDocument, &samples::odt(false), &mut r).unwrap();
    for w in ["Author", "Revision count", "Program and version", "Printer name and setup"] {
        assert!(has(&r, w), "{w}: {r:?}");
    }
    let all = unpacked(&out);
    no_secret(&all);
    assert!(!all.windows(17).any(|w| w == b"Office-Printer-3F"));
    assert!(all.windows(10).any(|w| w == b"EmbedFonts"), "other settings stay");
    let a = zip::read(&out).unwrap();
    assert_eq!(a.entries[0].name, b"mimetype");
    assert_eq!(a.entries[0].method, 0);
    assert!(out[30..38] == *b"mimetype", "its name is right after the first header");
}

#[test]
fn zip_archives_lose_comments_and_times() {
    let mut src = samples::plain_zip();
    // real times on every entry, as a zip tool would write them
    let mut i = 0;
    while let Some(p) = crate::pdf::find(&src, i, b"PK\x01\x02") {
        src[p + 14] = 0x5A;
        i = p + 4;
    }
    let mut r = vec![];
    let out = clean(Kind::Zip, &src, &mut r).unwrap();
    assert!(has(&r, "Archive comments") && has(&r, "File times"), "{r:?}");
    no_secret(&out);
    assert_eq!(unpacked(&out), b"hello");
}

#[test]
fn mp3_flac_wav_lose_their_tags_and_keep_their_sound() {
    let mut r = vec![];
    let out = clean(Kind::Mp3, &samples::mp3(), &mut r).unwrap();
    assert!(has(&r, "ID3 tags (title, artist, comment, cover picture)") && has(&r, "ID3v1") && has(&r, "APE tag"), "{r:?}");
    assert!(out.starts_with(&[0xFF, 0xFB]) && out.len() == 2 * 417);
    no_secret(&out);

    let mut r = vec![];
    let out = clean(Kind::Flac, &samples::flac(), &mut r).unwrap();
    assert!(has(&r, "Tags (ARTIST, LOCATION)") && has(&r, "Cover picture"), "{r:?}");
    no_secret(&out);
    assert_eq!(&out[..4], b"fLaC");
    assert_eq!(out[4], 0, "STREAMINFO first, not last");
    assert_eq!(out[4 + 4 + 34], 0x83, "the seek table is the last block now");
    assert!(out.ends_with(&[0xFF, 0xF8, 0x69, 0x08, 0, 0, 0, 0]));

    let mut r = vec![];
    let out = clean(Kind::Wav, &samples::wav(), &mut r).unwrap();
    assert!(has(&r, "Broadcast extension") && has(&r, "Tags (INFO") && has(&r, "ID3 tags"), "{r:?}");
    no_secret(&out);
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize, out.len() - 8);
    assert!(out.windows(4).any(|w| w == b"data") && out.windows(4).any(|w| w == b"fmt "));
}

#[test]
fn kinds_are_read_from_content() {
    let k = |d: &[u8]| kind(d, || zip_kind_of(&d.to_vec()), false);
    assert_eq!(k(&samples::jpeg()), Some(Kind::Jpeg));
    assert_eq!(k(&samples::png()), Some(Kind::Png));
    assert_eq!(k(&samples::webp()), Some(Kind::Webp));
    assert_eq!(k(&samples::tiff()), Some(Kind::Tiff));
    assert_eq!(k(&samples::heic()), Some(Kind::Heif));
    assert_eq!(k(&samples::pdf(false)), Some(Kind::Pdf));
    assert_eq!(k(&samples::docx(false)), Some(Kind::Office));
    assert_eq!(k(&samples::odt(false)), Some(Kind::OpenDocument));
    assert_eq!(k(&samples::plain_zip()), Some(Kind::Zip));
    assert_eq!(k(&samples::mp3()), Some(Kind::Mp3));
    assert_eq!(k(&samples::flac()), Some(Kind::Flac));
    assert_eq!(k(&samples::wav()), Some(Kind::Wav));
    assert_eq!(k(b"just text"), Some(Kind::Text));
    assert_eq!(kind(b"\0\0\0\x18ftypisom\0\0\0\0", || None, true), Some(Kind::Media("mp4")));
    assert_eq!(kind(b"\0\0\0\x18ftypisom\0\0\0\0", || None, false), None, "without ffmpeg");
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("heimdall-strip-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_copy_never_replaces_anything_and_the_original_stays() {
    let d = scratch("names");
    let input = d.join("holiday.jpg");
    let jpeg = samples::jpeg();
    std::fs::write(&input, &jpeg).unwrap();
    std::fs::write(d.join("holiday (clean).jpg"), b"someone else's").unwrap();
    let o = run(&input, None, false).unwrap();
    assert_eq!(o.wrote.as_deref(), Some(d.join("holiday (clean 2).jpg").as_path()));
    assert_eq!(std::fs::read(&input).unwrap(), jpeg, "the original is unchanged");
    assert_eq!(std::fs::read(d.join("holiday (clean).jpg")).unwrap(), b"someone else's");
    assert!(run(&input, Some(&d.join("holiday (clean).jpg")), false).unwrap_err().contains("exists"));
    assert!(run(&input, Some(&input), false).is_err(), "never over the original");
    // a dry run writes nothing
    let o = run(&input, Some(&d.join("dry.jpg")), true).unwrap();
    assert!(o.wrote.is_none() && !o.removed.is_empty() && !d.join("dry.jpg").exists());
    // nothing hidden: no copy
    let clean_one = d.join("holiday (clean 2).jpg");
    let o = run(&clean_one, Some(&d.join("again.jpg")), false).unwrap();
    assert!(o.wrote.is_none() && o.removed.is_empty());
    // no temporary file is left behind
    let names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(!names.iter().any(|n| n.contains("heimdall-strip")), "{names:?}");
    let _ = std::fs::remove_dir_all(&d);
}

fn tool(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

/// With ffmpeg here: a real picture with the made-up metadata still decodes after cleaning, and exiftool (when here too) finds
/// no GPS in it.
#[test]
fn a_real_jpeg_still_decodes() {
    if !tool("ffmpeg") {
        eprintln!("ffmpeg is not installed: skipped");
        return;
    }
    let d = scratch("real-jpeg");
    let plain = d.join("plain.jpg");
    let st = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=32x32:rate=1", "-frames:v", "1"])
        .arg(&plain)
        .status()
        .unwrap();
    assert!(st.success());
    let mut j = std::fs::read(&plain).unwrap();
    let segs = samples::jpeg_segments();
    j.splice(2..2, segs);
    let input = d.join("tagged.jpg");
    std::fs::write(&input, &j).unwrap();
    let o = run(&input, None, false).unwrap();
    let out = o.wrote.unwrap();
    let st = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-i"])
        .arg(&out)
        .args(["-f", "null", "-"])
        .status()
        .unwrap();
    assert!(st.success(), "the cleaned picture decodes");
    if tool("exiftool") {
        let o = std::process::Command::new("exiftool").arg("-a").arg("-G1").arg(&out).output().unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(!text.contains("GPS") && !text.contains("FakeCam") && !text.contains("Jane Roe"), "{text}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// With ffmpeg here: a video with a location (©xyz) and a title loses both; its picture is copied, not encoded again.
#[test]
fn video_loses_its_location() {
    if !media::available() {
        eprintln!("ffmpeg/ffprobe are not installed: skipped");
        return;
    }
    let d = scratch("video");
    let input = d.join("clip.mp4");
    let st = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=32x32:rate=5:duration=1", "-c:v", "mpeg4"])
        .args(["-metadata", "location=+48.8584+002.2945/", "-metadata", "title=Secret place"])
        .arg(&input)
        .status()
        .unwrap();
    assert!(st.success());
    let o = run(&input, None, false).unwrap();
    assert!(has(&o.removed, "Location") && has(&o.removed, "Title"), "{:?}", o.removed);
    let out = o.wrote.unwrap();
    let p = std::process::Command::new("ffprobe")
        .args(["-v", "error", "-show_format", "-show_streams", "-of", "json"])
        .arg(&out)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&p.stdout);
    assert!(!text.contains("48.8584") && !text.contains("Secret"), "{text}");
    assert!(text.contains("mpeg4"), "the same picture stream");
    let _ = std::fs::remove_dir_all(&d);
}

/// A text cleaned as a file, and what the list says.
fn text(s: &str) -> (String, String) {
    let mut r = vec![];
    let out = clean(Kind::Text, s.as_bytes(), &mut r).unwrap();
    let mut again = vec![];
    assert_eq!(clean(Kind::Text, &out, &mut again).unwrap(), out);
    assert!(again.is_empty(), "a clean copy has nothing more to remove: {again:?}");
    (String::from_utf8(out).unwrap(), r.join("; "))
}

#[test]
fn a_text_loses_what_nobody_sees_and_keeps_every_word() {
    let (out, said) =
        text("The\u{200B} quick\u{200B} bro\u{200D}wn\u{2060} fox\u{FEFF}, co\u{AD}operative\u{FE0F}.\r\n\tNext\u{A0}line \u{2009}\r\n");
    assert_eq!(out, "The quick brown fox, cooperative.\r\n\tNext\u{A0}line \u{2009}\r\n");
    assert_eq!(
        said,
        "Invisible characters in the text (2 zero-width spaces, 1 zero-width joiner, 1 word joiner, 1 byte order mark inside the text, \
         1 soft hyphen, 1 variation selector)"
    );
    // a message written in tags, and one in selectors behind an ordinary letter or an emoji
    let hidden: String = "copy 4711".bytes().map(|b| char::from_u32(0xE0000 + b as u32).unwrap()).collect();
    assert_eq!(text(&format!("Hello{hidden} there")), ("Hello there".into(), "Invisible characters in the text (9 tags)".into()));
    let (out, said) = text("a\u{E0101}\u{E0120}\u{FE03} 😀\u{FE0F}\u{FE01}\u{E0155}");
    assert_eq!((out.as_str(), said.contains("5 variation selectors")), ("a 😀\u{FE0F}", true), "{said}");
    // nothing there: the same bytes, and no word about it
    let plain = "Ünïcode — “quotes”, 1 000 €\n";
    assert_eq!(text(plain), (plain.into(), String::new()));
}

#[test]
fn what_a_script_or_an_emoji_needs_stays() {
    for (what, s) in [
        ("Persian", "می\u{200C}خواهم کتاب\u{200C}ها را بخوانم، PDF\u{200C}ها"),
        ("Arabic with a mark for the direction", "النص C++\u{200E} هنا\u{200F}!"),
        ("Hindi", "क्\u{200D}ष और क्\u{200C}ष"),
        ("Sinhala", "ශ්\u{200D}රී ලංකා"),
        ("Bengali", "র\u{200D}্যাব"),
        ("Hebrew", "שלום \u{200E}(abc)\u{200F} וגם בְּ\u{34F}ֽ"),
        ("Thai", "ภาษา\u{200B}ไทย"),
        ("Khmer", "ភាសា\u{200B}ខ្មែរ"),
        ("Mongolian", "ᠮᠣᠩᠭᠣᠯ\u{180E}ᠠ ᠨ\u{180B}"),
        (
            "a family, a flag, a heart",
            "👩\u{200D}👩\u{200D}👧 🏳\u{FE0F}\u{200D}🌈 ❤\u{FE0F}\u{200D}🔥 👩🏽\u{200D}💻 1\u{FE0F}\u{20E3} ☎\u{FE0E}",
        ),
        ("England", "🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}"),
        ("a Japanese name's own form", "葛\u{E0100}城市"),
        ("a script letter and a slashed zero", "\u{1D49C}\u{FE00} 0\u{FE00} ∩\u{FE00}"),
        ("old Korean", "\u{115F}\u{1161}\u{11AB}"),
    ] {
        assert_eq!(text(s), (s.to_string(), String::new()), "{what}");
    }
    // one is enough, and only where it has a part
    assert_eq!(text("می\u{200C}\u{200C}\u{200D}خواهم").0, "می\u{200C}خواهم");
    assert_eq!(text("👩\u{200D}💻\u{200D} and\u{200D} so").0, "👩\u{200D}💻 and so");
    assert_eq!(text("ภาษา\u{200B}ไทย and\u{200B} so").0, "ภาษา\u{200B}ไทย and so");
    // more tags than a region has, or without their end: a message behind a flag
    assert_eq!(text("🏴\u{E0067}\u{E0062}\u{E0065}!").0, "🏴!");
    assert_eq!(text(&format!("🏴{}\u{E007F}!", "\u{E0061}".repeat(7))).0, "🏴!");
    // direction marks go from the lines that have nothing to turn, not from the others
    assert_eq!(text("if access\u{202E} level\u{2066} {\nשלום\u{200F}!\n").0, "if access level {\nשלום\u{200F}!\n");
}

#[test]
fn a_text_file_comes_back_the_way_it_was_written() {
    // the mark at the start stays, one inside goes
    let mut r = vec![];
    assert_eq!(clean(Kind::Text, "\u{FEFF}a\u{FEFF}b".as_bytes(), &mut r).unwrap(), "\u{FEFF}ab".as_bytes());
    // UTF-16 in both orders, with a character of two units
    for little in [true, false] {
        let write =
            |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(|u| if little { u.to_le_bytes() } else { u.to_be_bytes() }).collect() };
        let d = write("\u{FEFF}Hal\u{200B}lo 😀\r\n");
        assert_eq!(kind(&d, || None, false), Some(Kind::Text));
        assert_eq!(kind(&d[..15], || None, false), Some(Kind::Text), "cut in the middle of a character");
        assert_eq!(clean(Kind::Text, &d, &mut vec![]).unwrap(), write("\u{FEFF}Hallo 😀\r\n"));
        assert!(clean(Kind::Text, &d[..d.len() - 1], &mut vec![]).is_err());
    }
    // what is no plain text, or keeps its maker somewhere else
    let k = |d: &[u8]| kind(d, || None, false);
    assert_eq!(k("grün".as_bytes()), Some(Kind::Text));
    assert_eq!(k(&"grün".as_bytes()[..3]), Some(Kind::Text), "cut in the middle of a character");
    for d in [&b""[..], b"gr\xFCn", b"a\0b", b"{\\rtf1 {\\info {\\author x}}}", b"%!PS-Adobe-3.0", b"<?xml version=\"1.0\"?>\n<svg x=\"\">"]
    {
        assert_eq!(k(d), None, "{d:?}");
    }
    assert!(clean(Kind::Text, b"text, then \xFF\xFE", &mut vec![]).unwrap_err().contains("isn't UTF-8"));
}

/// A ZIP-based sample with other words in one part.
fn with_part(z: &[u8], name: &str, body: &str) -> Vec<u8> {
    let a = zip::read(&z).unwrap();
    let mut w = zip::Writer::new(vec![]);
    let mut budget = 1 << 30;
    for e in a.entries.iter().filter(|e| e.name != name.as_bytes()) {
        w.file(&e.name, &zip::content(&z, e, 1 << 26, &mut budget).unwrap(), e.name == b"mimetype").unwrap();
    }
    w.file(name.as_bytes(), body.as_bytes(), false).unwrap();
    w.finish().unwrap()
}

fn part(z: &[u8], name: &str) -> String {
    let a = zip::read(&z).unwrap();
    String::from_utf8(zip::content(&z, a.find(name).unwrap(), 1 << 26, &mut { 1 << 30 }).unwrap()).unwrap()
}

#[test]
fn documents_lose_invisible_characters_in_their_text_only() {
    // Word: a Persian word over two runs keeps its joiner, a name and a field code stay as they are
    let doc = "<?xml version=\"1.0\"?><w:document><w:body><w:p><w:r><w:t>He\u{200B}llo &amp;&#x200B;&#8203; </w:t></w:r><w:r><w:t>می</w:t></w:r>\
               <w:r><w:rPr><w:b/></w:rPr><w:t>\u{200C}خواهم</w:t></w:r></w:p><w:p><w:bookmarkStart w:name=\"a\u{200B}b\"/>\
               <w:instrText>REF a\u{200B}b</w:instrText><m:t>sin\u{2061}x</m:t><w:t xml:space=\"preserve\"> b\u{202E}c</w:t></w:p></w:body></w:document>";
    let mut r = vec![];
    let out = clean(Kind::Office, &with_part(&samples::docx(false), "word/document.xml", doc), &mut r).unwrap();
    assert!(has(&r, "Invisible characters in the text (3 zero-width spaces, 1 direction mark)"), "{r:?}");
    let want = doc.replace("He\u{200B}llo &amp;&#x200B;&#8203; ", "Hello &amp; ").replace("b\u{202E}c", "bc");
    assert_eq!(part(&out, "word/document.xml"), want);
    let mut again = vec![];
    clean(Kind::Office, &out, &mut again).unwrap();
    assert!(again.is_empty(), "{again:?}");

    // Excel: the words, not the formula that names a sheet
    let sheet = "<worksheet><c><f>'A\u{200B}'!B1</f><v>1</v></c><c><is><t>in\u{200B}line</t></is></c></worksheet>";
    let mut r = vec![];
    let out = clean(Kind::Office, &with_part(&samples::docx(false), "xl/worksheets/sheet1.xml", sheet), &mut r).unwrap();
    assert_eq!(part(&out, "xl/worksheets/sheet1.xml"), sheet.replace("in\u{200B}line", "inline"));

    // OpenDocument
    let content = "<?xml version=\"1.0\"?><office:text><text:p text:style-name=\"x\u{200B}\">On<text:span>\u{200B}e</text:span>\
                   <text:s/>ภาษา\u{200B}ไทย<!-- a\u{200B} --></text:p></office:text>";
    let mut r = vec![];
    let out = clean(Kind::OpenDocument, &with_part(&samples::odt(false), "content.xml", content), &mut r).unwrap();
    assert!(has(&r, "(1 zero-width space)"), "{r:?}");
    assert_eq!(part(&out, "content.xml"), content.replace("<text:span>\u{200B}e", "<text:span>e"));
}

#[test]
fn content_credentials_are_named_and_gone() {
    let store = {
        let mut b = b"\0\0\0\x40jumb\0\0\0\x20jumdc2pa\0\x11\0\x10".to_vec();
        b.extend_from_slice(b"signed by Jane Roe with FakeCam");
        b
    };
    let check = |k: Kind, d: &[u8]| {
        let mut r = vec![];
        let out = clean(k, d, &mut r).unwrap();
        assert!(r.iter().any(|x| x == CREDENTIALS), "{k:?}: {r:?}");
        no_secret(&out);
        let mut again = vec![];
        clean(k, &out, &mut again).unwrap();
        assert!(!has(&again, "Content credentials"), "{k:?}: {again:?}");
        out
    };
    // JPEG: an APP11 segment of JPEG's box kind, its number and place in the row before the box
    let mut j = samples::jpeg();
    let mut seg = vec![0xFF, 0xEB];
    seg.extend_from_slice(&((2 + 8 + store.len()) as u16).to_be_bytes());
    seg.extend_from_slice(b"JP\0\x01\0\0\0\x01");
    seg.extend_from_slice(&store);
    j.splice(2..2, seg);
    check(Kind::Jpeg, &j);
    // PNG: a chunk of its own, before the picture data
    let mut p = samples::png();
    p.splice(33..33, image::png_chunk(b"caBX", &store));
    check(Kind::Png, &p);
    // WebP
    let mut w = samples::webp();
    w.extend_from_slice(b"C2PA");
    w.extend_from_slice(&(store.len() as u32).to_le_bytes());
    w.extend_from_slice(&store);
    w.resize(w.len().next_multiple_of(2), 0);
    let n = (w.len() - 8) as u32;
    w[4..8].copy_from_slice(&n.to_le_bytes());
    check(Kind::Webp, &w);
    // HEIF: a box of its own at the end, with a short and with a long size; nothing moves
    let mut body = CREDENTIALS_BOX.to_vec();
    body.extend_from_slice(b"\0\0\0\0manifest\0\0\0\0\0\0\0\0\0");
    body.extend_from_slice(&store);
    let mut short = (8 + body.len() as u32).to_be_bytes().to_vec();
    short.extend_from_slice(b"uuid");
    let mut long = b"\0\0\0\x01uuid".to_vec();
    long.extend_from_slice(&(16 + body.len() as u64).to_be_bytes());
    for head in [short.clone(), long] {
        let mut h = samples::heic();
        h.extend_from_slice(&head);
        h.extend_from_slice(&body);
        let out = check(Kind::Heif, &h);
        assert_eq!(out.len(), h.len());
        assert_eq!(kind(&out, || None, false), Some(Kind::Heif));
    }
    // PDF: an attached file, found by its name for it and by how it begins
    let bytes = String::from_utf8(store.clone()).unwrap();
    for relation in ["/AFRelationship /C2PA_Manifest", ""] {
        let file = format!("<< /Type /EmbeddedFile /Length {} >>\nstream\n{bytes}\nendstream", bytes.len());
        let d = samples::pdf_from(
            &[
                "<< /Type /Catalog /Pages 2 0 R /AF [4 0 R] >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
                &format!("<< /Type /Filespec {relation} /F (manifest.c2pa) /EF << /F 5 0 R >> >>"),
                &file,
            ],
            "",
        );
        verify_pdf(&check(Kind::Pdf, &d)).unwrap();
    }
    // MP4
    if !media::available() {
        eprintln!("ffmpeg/ffprobe are not installed: skipped");
        return;
    }
    let d = scratch("credentials");
    let input = d.join("clip.mp4");
    let st = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=32x32:rate=5:duration=1", "-c:v", "mpeg4"])
        .args(["-fflags", "+bitexact", "-flags:v", "+bitexact"])
        .arg(&input)
        .status()
        .unwrap();
    assert!(st.success());
    let mut m = std::fs::read(&input).unwrap();
    m.extend_from_slice(&short);
    m.extend_from_slice(&body);
    std::fs::write(&input, &m).unwrap();
    let o = run(&input, None, false).unwrap();
    assert!(o.removed.iter().any(|x| x == CREDENTIALS), "{:?}", o.removed);
    no_secret(&std::fs::read(o.wrote.unwrap()).unwrap());
    let _ = std::fs::remove_dir_all(&d);
}
