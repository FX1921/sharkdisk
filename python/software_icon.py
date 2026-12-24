#!/usr/bin/env python3
"""Extract a real app icon (DisplayIcon exe/dll/ico) as PNG, Windows.

ExtractIconExW + GetIconInfo + GetDIBits via ctypes, PNG encoded with
stdlib zlib. Cached in-process. Letter tile is the UI fallback only
when this returns None. Read-only.
"""
import os
import struct
import threading
import zlib

_CACHE = {}
_LOCK = threading.Lock()


def parse_icon_ref(raw, install_location="", uninstall_string=""):
    """DisplayIcon 'path,index' -> (path, index); fallbacks."""
    candidates = []
    raw = str(raw or "").strip()
    if raw:
        if "," in raw and raw.rsplit(",", 1)[1].strip().lstrip("-").isdigit():
            p, idx = raw.rsplit(",", 1)
            candidates.append((p.strip().strip('"'), int(idx)))
        else:
            candidates.append((raw.strip('"'), 0))
    loc = str(install_location or "").strip().strip('"')
    if loc and os.path.isdir(loc):
        try:
            exes = sorted(
                (os.path.join(loc, f) for f in os.listdir(loc)
                 if f.lower().endswith(".exe")),
                key=lambda p: -os.path.getsize(p))
            candidates += [(p, 0) for p in exes[:3]]
        except OSError:
            pass
    un = str(uninstall_string or "").strip()
    if un:
        p = un[1:].split('"')[0] if un.startswith('"') else un.split(" ")[0]
        if p.lower().endswith((".exe", ".dll")):
            candidates.append((p, 0))
    for path, idx in candidates:
        path = os.path.expandvars(path)
        if path.lower().endswith((".exe", ".dll", ".ico")) \
                and os.path.isfile(path):
            return path, idx
    return "", 0


def _png_rgba(w, h, rgba):
    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + rgba[y * w * 4:(y + 1) * w * 4]
                   for y in range(h))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 6))
            + chunk(b"IEND", b""))


def icon_png(path, index=0):
    """PNG bytes for icon at path,index or None. Cached."""
    if os.name != "nt" or not path:
        return None
    key = (path.lower(), index)
    with _LOCK:
        if key in _CACHE:
            return _CACHE[key]
    result = _extract(path, index)
    with _LOCK:
        if len(_CACHE) > 512:
            _CACHE.clear()
        _CACHE[key] = result
    return result


def _extract(path, index):
    import ctypes
    from ctypes import wintypes
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    user = ctypes.WinDLL("user32", use_last_error=True)
    gdi = ctypes.WinDLL("gdi32", use_last_error=True)
    large = ctypes.c_void_p()
    small = ctypes.c_void_p()
    n = shell.ExtractIconExW(path, index, ctypes.byref(large),
                             ctypes.byref(small), 1)
    hicon = large.value or small.value
    if not n or not hicon:
        return None
    try:
        class ICONINFO(ctypes.Structure):
            _fields_ = [("fIcon", wintypes.BOOL),
                        ("xHotspot", wintypes.DWORD),
                        ("yHotspot", wintypes.DWORD),
                        ("hbmMask", ctypes.c_void_p),
                        ("hbmColor", ctypes.c_void_p)]

        class BITMAP(ctypes.Structure):
            _fields_ = [("bmType", wintypes.LONG),
                        ("bmWidth", wintypes.LONG),
                        ("bmHeight", wintypes.LONG),
                        ("bmWidthBytes", wintypes.LONG),
                        ("bmPlanes", wintypes.WORD),
                        ("bmBitsPixel", wintypes.WORD),
                        ("bmBits", ctypes.c_void_p)]

        info = ICONINFO()
        if not user.GetIconInfo(hicon, ctypes.byref(info)):
            return None
        try:
            bmp = BITMAP()
            if not gdi.GetObjectW(info.hbmColor, ctypes.sizeof(bmp),
                                  ctypes.byref(bmp)):
                return None
            w, h = bmp.bmWidth, bmp.bmHeight
            if not (0 < w <= 256 and 0 < h <= 256):
                return None

            class BITMAPINFOHEADER(ctypes.Structure):
                _fields_ = [("biSize", wintypes.DWORD),
                            ("biWidth", wintypes.LONG),
                            ("biHeight", wintypes.LONG),
                            ("biPlanes", wintypes.WORD),
                            ("biBitCount", wintypes.WORD),
                            ("biCompression", wintypes.DWORD),
                            ("biSizeImage", wintypes.DWORD),
                            ("biXPelsPerMeter", wintypes.LONG),
                            ("biYPelsPerMeter", wintypes.LONG),
                            ("biClrUsed", wintypes.DWORD),
                            ("biClrImportant", wintypes.DWORD)]

            hdr = BITMAPINFOHEADER()
            hdr.biSize = ctypes.sizeof(hdr)
            hdr.biWidth = w
            hdr.biHeight = -h  # top-down
            hdr.biPlanes = 1
            hdr.biBitCount = 32
            buf = ctypes.create_string_buffer(w * h * 4)
            hdc = user.GetDC(None)
            try:
                got = gdi.GetDIBits(hdc, info.hbmColor, 0, h, buf,
                                    ctypes.byref(hdr), 0)
            finally:
                user.ReleaseDC(None, hdc)
            if not got:
                return None
            bgra = bytearray(buf.raw)
            rgba = bytearray(w * h * 4)
            any_alpha = any(bgra[i + 3] for i in range(0, len(bgra), 4))
            for i in range(0, len(bgra), 4):
                rgba[i] = bgra[i + 2]
                rgba[i + 1] = bgra[i + 1]
                rgba[i + 2] = bgra[i]
                rgba[i + 3] = bgra[i + 3] if any_alpha else 255
            return _png_rgba(w, h, bytes(rgba))
        finally:
            if info.hbmMask:
                gdi.DeleteObject(info.hbmMask)
            if info.hbmColor:
                gdi.DeleteObject(info.hbmColor)
    finally:
        user.DestroyIcon(hicon)
        other = small.value if hicon == large.value else large.value
        if other:
            user.DestroyIcon(other)
