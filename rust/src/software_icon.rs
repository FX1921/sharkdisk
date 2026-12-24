//! Real app icons for the installed-software list (Windows).
//! DisplayIcon path,index -> ExtractIconExW -> GetDIBits -> PNG
//! (stored-zlib, std only). Cached. Letter tile = UI fallback only.

use std::collections::HashMap;
use std::sync::Mutex;

static CACHE: Mutex<Option<HashMap<(String, i32), Option<Vec<u8>>>>> =
    Mutex::new(None);

pub fn parse_icon_ref(raw: &str, install_location: &str,
                      uninstall_string: &str) -> (String, i32) {
    let mut candidates: Vec<(String, i32)> = Vec::new();
    let raw = raw.trim();
    if !raw.is_empty() {
        if let Some((p, idx)) = raw.rsplit_once(',') {
            if let Ok(i) = idx.trim().parse::<i32>() {
                candidates.push((p.trim().trim_matches('"').to_string(), i));
            } else {
                candidates.push((raw.trim_matches('"').to_string(), 0));
            }
        } else {
            candidates.push((raw.trim_matches('"').to_string(), 0));
        }
    }
    let loc = install_location.trim().trim_matches('"');
    if !loc.is_empty() {
        if let Ok(rd) = std::fs::read_dir(loc) {
            let mut exes: Vec<(u64, String)> = rd.flatten()
                .filter_map(|e| {
                    let p = e.path();
                    if p.extension().map(|x| x.eq_ignore_ascii_case("exe"))
                        .unwrap_or(false) {
                        Some((e.metadata().map(|m| m.len()).unwrap_or(0),
                              p.to_string_lossy().into_owned()))
                    } else { None }
                }).collect();
            exes.sort_by(|a, b| b.0.cmp(&a.0));
            candidates.extend(exes.into_iter().take(3).map(|(_, p)| (p, 0)));
        }
    }
    let un = uninstall_string.trim();
    if !un.is_empty() {
        let p = if let Some(rest) = un.strip_prefix('"') {
            rest.split('"').next().unwrap_or("")
        } else {
            un.split(' ').next().unwrap_or("")
        };
        let low = p.to_lowercase();
        if low.ends_with(".exe") || low.ends_with(".dll") {
            candidates.push((p.to_string(), 0));
        }
    }
    for (path, idx) in candidates {
        let expanded = expand_env(&path);
        let low = expanded.to_lowercase();
        if (low.ends_with(".exe") || low.ends_with(".dll")
            || low.ends_with(".ico"))
            && std::path::Path::new(&expanded).is_file() {
            return (expanded, idx);
        }
    }
    (String::new(), 0)
}

fn expand_env(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let name = &after[..end];
            match std::env::var(name) {
                Ok(v) => out.push_str(&v),
                Err(_) => {
                    out.push('%');
                    out.push_str(name);
                    out.push('%');
                }
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

pub fn png_rgba(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut crc_data = tag.to_vec();
        crc_data.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    }
    let mut raw: Vec<u8> = Vec::new();
    for y in 0..h as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * w as usize * 4..(y + 1) * w as usize * 4]);
    }
    // zlib stream of stored (uncompressed) deflate blocks
    let mut idat: Vec<u8> = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65535).peekable();
    while let Some(c) = chunks.next() {
        idat.push(if chunks.peek().is_none() { 1 } else { 0 });
        idat.extend_from_slice(&(c.len() as u16).to_le_bytes());
        idat.extend_from_slice(&(!(c.len() as u16)).to_le_bytes());
        idat.extend_from_slice(c);
    }
    idat.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out: Vec<u8> = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr: Vec<u8> = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &idat);
    chunk(&mut out, b"IEND", &[]);
    out
}

pub fn icon_png(path: &str, index: i32) -> Option<Vec<u8>> {
    if path.is_empty() {
        return None;
    }
    let key = (path.to_lowercase(), index);
    {
        let guard = CACHE.lock().ok()?;
        if let Some(map) = guard.as_ref() {
            if let Some(v) = map.get(&key) {
                return v.clone();
            }
        }
    }
    let result = extract(path, index);
    if let Ok(mut guard) = CACHE.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() > 512 {
            map.clear();
        }
        map.insert(key, result.clone());
    }
    result
}

#[cfg(not(windows))]
fn extract(_path: &str, _index: i32) -> Option<Vec<u8>> {
    None
}

#[cfg(windows)]
fn extract(path: &str, index: i32) -> Option<Vec<u8>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    type Handle = *mut core::ffi::c_void;
    #[repr(C)]
    struct IconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: Handle,
        hbm_color: Handle,
    }
    #[repr(C)]
    struct Bitmap {
        bm_type: i32,
        bm_width: i32,
        bm_height: i32,
        bm_width_bytes: i32,
        bm_planes: u16,
        bm_bits_pixel: u16,
        bm_bits: Handle,
    }
    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels: i32,
        bi_y_pels: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(file: *const u16, index: i32,
                          large: *mut Handle, small: *mut Handle,
                          n: u32) -> u32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(obj: Handle, size: i32, buf: *mut core::ffi::c_void)
            -> i32;
        fn GetDIBits(dc: Handle, bmp: Handle, start: u32, lines: u32,
                     bits: *mut u8, info: *mut BitmapInfoHeader,
                     usage: u32) -> i32;
        fn DeleteObject(obj: Handle) -> i32;
    }
    extern "system" {
        fn GetIconInfo(icon: Handle, info: *mut IconInfo) -> i32;
        fn DestroyIcon(icon: Handle) -> i32;
        fn GetDC(hwnd: Handle) -> Handle;
        fn ReleaseDC(hwnd: Handle, dc: Handle) -> i32;
    }
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain([0]).collect();
    let (mut large, mut small): (Handle, Handle) =
        (core::ptr::null_mut(), core::ptr::null_mut());
    let n = unsafe {
        ExtractIconExW(wide.as_ptr(), index, &mut large, &mut small, 1)
    };
    let hicon = if !large.is_null() { large } else { small };
    if n == 0 || hicon.is_null() {
        return None;
    }
    let result = unsafe {
        let mut info = IconInfo {
            f_icon: 0, x_hotspot: 0, y_hotspot: 0,
            hbm_mask: core::ptr::null_mut(),
            hbm_color: core::ptr::null_mut(),
        };
        if GetIconInfo(hicon, &mut info) == 0 {
            None
        } else {
            let r = (|| {
                let mut bmp = Bitmap {
                    bm_type: 0, bm_width: 0, bm_height: 0,
                    bm_width_bytes: 0, bm_planes: 0, bm_bits_pixel: 0,
                    bm_bits: core::ptr::null_mut(),
                };
                if GetObjectW(info.hbm_color,
                              core::mem::size_of::<Bitmap>() as i32,
                              &mut bmp as *mut _ as *mut _) == 0 {
                    return None;
                }
                let (w, h) = (bmp.bm_width, bmp.bm_height);
                if !(0 < w && w <= 256 && 0 < h && h <= 256) {
                    return None;
                }
                let mut hdr = BitmapInfoHeader {
                    bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: w, bi_height: -h, bi_planes: 1,
                    bi_bit_count: 32, bi_compression: 0, bi_size_image: 0,
                    bi_x_pels: 0, bi_y_pels: 0, bi_clr_used: 0,
                    bi_clr_important: 0,
                };
                let mut bgra = vec![0u8; (w * h * 4) as usize];
                let dc = GetDC(core::ptr::null_mut());
                let got = GetDIBits(dc, info.hbm_color, 0, h as u32,
                                    bgra.as_mut_ptr(), &mut hdr, 0);
                ReleaseDC(core::ptr::null_mut(), dc);
                if got == 0 {
                    return None;
                }
                let any_alpha = bgra.chunks(4).any(|p| p[3] != 0);
                let mut rgba = vec![0u8; bgra.len()];
                for (i, p) in bgra.chunks(4).enumerate() {
                    rgba[i * 4] = p[2];
                    rgba[i * 4 + 1] = p[1];
                    rgba[i * 4 + 2] = p[0];
                    rgba[i * 4 + 3] = if any_alpha { p[3] } else { 255 };
                }
                Some(png_rgba(w as u32, h as u32, &rgba))
            })();
            if !info.hbm_mask.is_null() {
                DeleteObject(info.hbm_mask);
            }
            if !info.hbm_color.is_null() {
                DeleteObject(info.hbm_color);
            }
            r
        }
    };
    unsafe {
        DestroyIcon(hicon);
        let other = if hicon == large { small } else { large };
        if !other.is_null() {
            DestroyIcon(other);
        }
    }
    result
}
