//! Embed icon.ico into the Windows exe as RT_ICON/RT_GROUP_ICON
//! resources so Explorer, the taskbar and shortcuts show the shark
//! icon. Pure std: a COFF object with a .rsrc section (the same shape
//! windres produces) is generated here — no windres/rc needed — and
//! handed to the linker, which merges .rsrc and fills the PE resource
//! directory. Non-Windows targets: no-op.

use std::path::PathBuf;

fn u16b(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn u32b(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn set_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn set_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}


/// VS_VERSIONINFO blob: ProductName/FileDescription = SharkDisk so
/// the UAC consent prompt and Explorer properties name the app.
fn build_version_info() -> Vec<u8> {
    fn align4(buf: &mut Vec<u8>) {
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }
    fn utf16z(buf: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            u16b(buf, u);
        }
        u16b(buf, 0);
    }
    // One String: wLength, wValueLength(chars), wType=1, key, pad, value
    fn string_entry(key: &str, value: &str) -> Vec<u8> {
        let mut b: Vec<u8> = Vec::new();
        u16b(&mut b, 0); // length patched
        u16b(&mut b, (value.encode_utf16().count() + 1) as u16);
        u16b(&mut b, 1);
        utf16z(&mut b, key);
        align4(&mut b);
        utf16z(&mut b, value);
        align4(&mut b);
        let len = b.len() as u16;
        set_u16(&mut b, 0, len);
        b
    }
    fn node(key: &str, value_len: u16, wtype: u16, value: &[u8],
            children: &[Vec<u8>]) -> Vec<u8> {
        let mut b: Vec<u8> = Vec::new();
        u16b(&mut b, 0);
        u16b(&mut b, value_len);
        u16b(&mut b, wtype);
        utf16z(&mut b, key);
        align4(&mut b);
        b.extend_from_slice(value);
        if !value.is_empty() {
            align4(&mut b);
        }
        for c in children {
            b.extend_from_slice(c);
        }
        align4(&mut b);
        let len = b.len() as u16;
        set_u16(&mut b, 0, len);
        b
    }
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "FX1921"),
        ("FileDescription", "SharkDisk"),
        ("FileVersion", "1.0.0.0"),
        ("InternalName", "SharkDisk"),
        ("LegalCopyright", "Copyright (C) FX1921"),
        ("OriginalFilename", "SharkDisk.exe"),
        ("ProductName", "SharkDisk"),
        ("ProductVersion", "1.0.0.0"),
    ]
    .iter()
    .map(|(k, v)| string_entry(k, v))
    .collect();
    let table = node("040904b0", 0, 1, &[], &strings);
    let sfi = node("StringFileInfo", 0, 1, &[], &[table]);
    // Var: Translation = lang 0x0409, codepage 0x04b0 (1200)
    let mut var_val: Vec<u8> = Vec::new();
    u16b(&mut var_val, 0x0409);
    u16b(&mut var_val, 0x04b0);
    let var = node("Translation", 4, 0, &var_val, &[]);
    let vfi = node("VarFileInfo", 0, 1, &[], &[var]);
    // VS_FIXEDFILEINFO (52 bytes)
    let mut fixed: Vec<u8> = Vec::new();
    for v in [
        0xFEEF_04BDu32, // dwSignature
        0x0001_0000,    // dwStrucVersion
        0x0001_0000,    // dwFileVersionMS 1.0
        0x0000_0000,    // dwFileVersionLS
        0x0001_0000,    // dwProductVersionMS
        0x0000_0000,    // dwProductVersionLS
        0x0000_003F,    // dwFileFlagsMask
        0x0000_0000,    // dwFileFlags
        0x0004_0004,    // dwFileOS: NT/Win32
        0x0000_0001,    // dwFileType: APP
        0x0000_0000,    // dwFileSubtype
        0, 0,           // dwFileDateMS/LS
    ] {
        u32b(&mut fixed, v);
    }
    node("VS_VERSION_INFO", 52, 0, &fixed, &[sfi, vfi])
}

/// Build the .rsrc section bytes plus relocation offsets (the
/// OffsetToData fields, which the linker patches to RVAs).
fn build_rsrc(ico: &[u8]) -> (Vec<u8>, Vec<u32>) {
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    // Data blobs: one per icon image + the group directory.
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut group: Vec<u8> = Vec::new();
    group.extend_from_slice(&ico[0..6]);
    for i in 0..count {
        let e = 6 + i * 16;
        let size = u32::from_le_bytes(ico[e + 8..e + 12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(ico[e + 12..e + 16].try_into().unwrap()) as usize;
        blobs.push(ico[offset..offset + size].to_vec());
        group.extend_from_slice(&ico[e..e + 12]);
        u16b(&mut group, (i + 1) as u16); // nID replaces dwImageOffset
    }
    blobs.push(group);
    blobs.push(build_version_info());
    let n_blobs = blobs.len(); // count icons + group + version

    // Layout (offsets within .rsrc):
    //  root dir (16) + 3 entries (24)                = 40
    //  icon name dir (16) + count entries (8 each)
    //  group name dir (16) + 1 entry (8)
    //  version name dir (16) + 1 entry (8)
    //  language dirs: n_blobs * (16 + 8)
    //  data entries: n_blobs * 16
    //  blobs (8-byte aligned)
    let root = 0usize;
    let icon_names = root + 40;
    let group_names = icon_names + 16 + count * 8;
    let version_names = group_names + 16 + 8;
    let lang_dirs = version_names + 16 + 8;
    let data_entries = lang_dirs + n_blobs * 24;
    let mut blob_at = data_entries + n_blobs * 16;
    let mut blob_offsets = Vec::new();
    for b in &blobs {
        blob_at = (blob_at + 7) & !7;
        blob_offsets.push(blob_at);
        blob_at += b.len();
    }
    let mut sec = vec![0u8; blob_at];
    let mut relocs = Vec::new();

    fn dir(sec: &mut [u8], at: usize, named: u16, id_entries: u16) {
        set_u16(sec, at + 12, named);
        set_u16(sec, at + 14, id_entries);
    }
    fn entry(sec: &mut [u8], at: usize, name: u32, target: u32, is_dir: bool) {
        set_u32(sec, at, name);
        set_u32(sec, at + 4, target | if is_dir { 0x8000_0000 } else { 0 });
    }

    // Root: RT_ICON (3), RT_GROUP_ICON (14), RT_VERSION (16).
    dir(&mut sec, root, 0, 3);
    entry(&mut sec, root + 16, 3, icon_names as u32, true);
    entry(&mut sec, root + 24, 14, group_names as u32, true);
    entry(&mut sec, root + 32, 16, version_names as u32, true);
    // Icon names 1..=count -> language dirs 0..count
    dir(&mut sec, icon_names, 0, count as u16);
    for i in 0..count {
        entry(
            &mut sec,
            icon_names + 16 + i * 8,
            (i + 1) as u32,
            (lang_dirs + i * 24) as u32,
            true,
        );
    }
    // Group name 1 -> last language dir
    dir(&mut sec, group_names, 0, 1);
    entry(
        &mut sec,
        group_names + 16,
        1,
        (lang_dirs + count * 24) as u32,
        true,
    );
    // Version name 1 -> last language dir
    dir(&mut sec, version_names, 0, 1);
    entry(
        &mut sec,
        version_names + 16,
        1,
        (lang_dirs + (count + 1) * 24) as u32,
        true,
    );
    // Language dirs + data entries + blobs
    for i in 0..n_blobs {
        let ld = lang_dirs + i * 24;
        dir(&mut sec, ld, 0, 1);
        entry(&mut sec, ld + 16, 0x0409, (data_entries + i * 16) as u32, false);
        let de = data_entries + i * 16;
        set_u32(&mut sec, de, blob_offsets[i] as u32); // OffsetToData (relocated)
        relocs.push(de as u32);
        set_u32(&mut sec, de + 4, blobs[i].len() as u32); // Size
        // CodePage + Reserved stay 0.
        sec[blob_offsets[i]..blob_offsets[i] + blobs[i].len()].copy_from_slice(&blobs[i]);
    }
    (sec, relocs)
}

/// Wrap the .rsrc section in a minimal COFF object (one section, one
/// section symbol, ADDR32NB relocations for the data-entry RVAs).
fn build_coff(sec: &[u8], relocs: &[u32]) -> Vec<u8> {
    let mut obj: Vec<u8> = Vec::new();
    // COFF header (20 bytes)
    u16b(&mut obj, 0x8664); // Machine: AMD64
    u16b(&mut obj, 1); // NumberOfSections
    u32b(&mut obj, 0); // TimeDateStamp
    let symtab_ptr_at = obj.len();
    u32b(&mut obj, 0); // PointerToSymbolTable (patched)
    u32b(&mut obj, 1); // NumberOfSymbols
    u16b(&mut obj, 0); // SizeOfOptionalHeader
    u16b(&mut obj, 0); // Characteristics
    // Section header (40 bytes)
    let sec_hdr = obj.len();
    obj.extend_from_slice(b".rsrc\0\0\0");
    u32b(&mut obj, 0); // VirtualSize
    u32b(&mut obj, 0); // VirtualAddress
    u32b(&mut obj, sec.len() as u32); // SizeOfRawData
    let raw_ptr_at = obj.len();
    u32b(&mut obj, 0); // PointerToRawData (patched)
    let reloc_ptr_at = obj.len();
    u32b(&mut obj, 0); // PointerToRelocations (patched)
    u32b(&mut obj, 0); // PointerToLinenumbers
    u16b(&mut obj, relocs.len() as u16); // NumberOfRelocations
    u16b(&mut obj, 0); // NumberOfLinenumbers
    u32b(&mut obj, 0x4000_0040); // INITIALIZED_DATA | MEM_READ
    let _ = sec_hdr;
    // Raw section data
    let raw_ptr = obj.len();
    set_u32(&mut obj, raw_ptr_at, raw_ptr as u32);
    obj.extend_from_slice(sec);
    // Relocations (10 bytes each): VA offset, symbol index 0, ADDR32NB
    let reloc_ptr = obj.len();
    set_u32(&mut obj, reloc_ptr_at, reloc_ptr as u32);
    for &r in relocs {
        u32b(&mut obj, r);
        u32b(&mut obj, 0);
        u16b(&mut obj, 0x0003); // IMAGE_REL_AMD64_ADDR32NB
    }
    // Symbol table: one static section symbol ".rsrc"
    let symtab_ptr = obj.len();
    set_u32(&mut obj, symtab_ptr_at, symtab_ptr as u32);
    obj.extend_from_slice(b".rsrc\0\0\0"); // Name
    u32b(&mut obj, 0); // Value
    u16b(&mut obj, 1); // SectionNumber
    u16b(&mut obj, 0); // Type
    obj.push(3); // StorageClass: STATIC
    obj.push(0); // NumberOfAuxSymbols
    // String table (just its size)
    u32b(&mut obj, 4);
    obj
}

fn main() {
    println!("cargo:rerun-if-changed=icon.ico");
    println!("cargo:rerun-if-changed=native/WebView2Loader.dll");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = std::fs::read("icon.ico").expect("icon.ico readable");
    assert!(ico.len() > 6, "icon.ico too small");
    let (sec, relocs) = build_rsrc(&ico);
    let obj = build_coff(&sec, &relocs);
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let obj_path = out_dir.join("sharkdisk-icon.o");
    std::fs::write(&obj_path, &obj).expect("write icon object");
    println!("cargo:rustc-link-arg={}", obj_path.display());
}
