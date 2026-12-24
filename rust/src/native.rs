//! Native Windows window shell (no browser): a real Win32 window hosting
//! an embedded WebView2 control that shows the same SharkDisk page the
//! local server serves. All features (scan/clean, health, partition,
//! super cleanup) work unchanged; the page server runs on a background
//! thread on a random 127.0.0.1 port and dies with the process.
//!
//! Zero crates: Win32 + WebView2 COM are called through hand-written FFI
//! (vtable layouts verified against Microsoft's WebView2.h, SDK
//! 1.0.4402.50). WebView2Loader.dll (Microsoft, BSD-style license in
//! native/WebView2-LICENSE.txt) is embedded in the exe and extracted
//! next to it on first run, so the deliverable stays a single exe.
//! The WebView2 user-data folder also lives next to the exe
//! (sharkdisk-data/webview2) so nothing spills onto C: when the exe
//! sits on D:.

#[cfg(not(windows))]
pub fn run_native_window(_url: &str) -> Result<(), String> {
    Err("native window is Windows-only".to_string())
}

#[cfg(windows)]
pub use win::run_native_window;

#[cfg(windows)]
mod win {
    #![allow(non_snake_case, dead_code)]
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicU32, Ordering};

    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hicon = *mut c_void;
    type Hcursor = *mut c_void;
    type Hbrush = *mut c_void;
    type Hmenu = *mut c_void;
    type Lresult = isize;
    type Wparam = usize;
    type Lparam = isize;
    type Hresult = i32;
    type Bool = i32;

    const S_OK: Hresult = 0;
    const E_NOINTERFACE: Hresult = -2147467262; // 0x80004002

    #[repr(C)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }
    const IID_IUNKNOWN: Guid = Guid {
        d1: 0x00000000,
        d2: 0x0000,
        d3: 0x0000,
        d4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
    };
    // From WebView2.h (SDK 1.0.4402.50)
    const IID_ENV_HANDLER: Guid = Guid {
        d1: 0x4e8a3389,
        d2: 0xc9d8,
        d3: 0x4bd2,
        d4: [0xb6, 0xb5, 0x12, 0x4f, 0xee, 0x6c, 0xc1, 0x4d],
    };
    const IID_CTRL_HANDLER: Guid = Guid {
        d1: 0x6c4819f3,
        d2: 0xc9b7,
        d3: 0x4260,
        d4: [0x81, 0x27, 0xc9, 0xf5, 0xbd, 0xe7, 0xf6, 0x8c],
    };
    const IID_NEWWINDOW_HANDLER: Guid = Guid {
        d1: 0xd4c185fe,
        d2: 0xc81c,
        d3: 0x4989,
        d4: [0x97, 0xaf, 0x2d, 0x3f, 0xa7, 0xab, 0x56, 0x51],
    };

    fn guid_eq(a: &Guid, b: &Guid) -> bool {
        a.d1 == b.d1 && a.d2 == b.d2 && a.d3 == b.d3 && a.d4 == b.d4
    }

    // ---- COM object plumbing for the three callback handlers ----
    // Vtable: QueryInterface, AddRef, Release, Invoke.
    #[repr(C)]
    struct HandlerVtbl {
        query_interface:
            unsafe extern "system" fn(*mut Handler, *const Guid, *mut *mut c_void) -> Hresult,
        add_ref: unsafe extern "system" fn(*mut Handler) -> u32,
        release: unsafe extern "system" fn(*mut Handler) -> u32,
        invoke: unsafe extern "system" fn(*mut Handler, Hresult, *mut c_void) -> Hresult,
    }

    #[repr(C)]
    struct Handler {
        vtbl: *const HandlerVtbl,
        refs: AtomicU32,
        iid: Guid,
        kind: u8, // 0=env created, 1=controller created, 2=new window
    }

    unsafe extern "system" fn handler_qi(
        this: *mut Handler,
        riid: *const Guid,
        out: *mut *mut c_void,
    ) -> Hresult {
        if out.is_null() || riid.is_null() {
            return E_NOINTERFACE;
        }
        let want = &*riid;
        if guid_eq(want, &IID_IUNKNOWN) || guid_eq(want, &(*this).iid) {
            (*this).refs.fetch_add(1, Ordering::SeqCst);
            *out = this as *mut c_void;
            S_OK
        } else {
            *out = std::ptr::null_mut();
            E_NOINTERFACE
        }
    }
    unsafe extern "system" fn handler_addref(this: *mut Handler) -> u32 {
        (*this).refs.fetch_add(1, Ordering::SeqCst) + 1
    }
    unsafe extern "system" fn handler_release(this: *mut Handler) -> u32 {
        let n = (*this).refs.fetch_sub(1, Ordering::SeqCst) - 1;
        if n == 0 {
            drop(Box::from_raw(this));
        }
        n
    }
    unsafe extern "system" fn handler_invoke(
        this: *mut Handler,
        hr: Hresult,
        arg: *mut c_void,
    ) -> Hresult {
        match (*this).kind {
            0 => on_environment(hr, arg),
            1 => on_controller(hr, arg),
            _ => on_new_window(arg),
        }
    }

    static HANDLER_VTBL: HandlerVtbl = HandlerVtbl {
        query_interface: handler_qi,
        add_ref: handler_addref,
        release: handler_release,
        invoke: handler_invoke,
    };

    fn new_handler(kind: u8, iid: Guid) -> *mut Handler {
        Box::into_raw(Box::new(Handler {
            vtbl: &HANDLER_VTBL,
            refs: AtomicU32::new(1),
            iid,
            kind,
        }))
    }

    // ---- Generic COM call helper: vtable slot index -> fn ptr ----
    unsafe fn slot<T>(obj: *mut c_void, index: usize) -> T {
        let vtbl = *(obj as *const *const usize);
        std::mem::transmute_copy(&*vtbl.add(index))
    }
    unsafe fn com_release(obj: *mut c_void) {
        if !obj.is_null() {
            let f: unsafe extern "system" fn(*mut c_void) -> u32 = slot(obj, 2);
            f(obj);
        }
    }

    // Vtable indices (WebView2.h):
    // Environment: 3=CreateCoreWebView2Controller
    // Controller: 4=put_IsVisible 6=put_Bounds 24=Close 25=get_CoreWebView2
    // CoreWebView2: 3=get_Settings 5=Navigate 42=add_NewWindowRequested
    // Settings: 10=put_AreDevToolsEnabled 12=put_AreDefaultContextMenusEnabled
    //           8=put_IsStatusBarEnabled
    // NewWindowRequestedEventArgs: 6=put_Handled

    struct App {
        hwnd: Hwnd,
        controller: *mut c_void,
        url: Vec<u16>,
        failed: Option<String>,
    }
    // Single UI thread only; raw pointers never leave it.
    static mut APP: Option<App> = None;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    unsafe fn resize_webview() {
        let app = match &*(&raw const APP) {
            Some(a) => a,
            None => return,
        };
        if app.controller.is_null() || app.hwnd.is_null() {
            return;
        }
        let mut rc = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        GetClientRect(app.hwnd, &mut rc);
        let put_bounds: unsafe extern "system" fn(*mut c_void, Rect) -> Hresult =
            slot(app.controller, 6);
        put_bounds(app.controller, rc);
    }

    unsafe fn on_environment(hr: Hresult, env: *mut c_void) -> Hresult {
        if hr < 0 || env.is_null() {
            set_failed(format!(
                "WebView2 环境创建失败 (HRESULT {:#010x})。请确认已安装 Microsoft Edge WebView2 运行时。",
                hr as u32
            ));
            return S_OK;
        }
        let hwnd = match &*(&raw const APP) {
            Some(a) => a.hwnd,
            None => return S_OK,
        };
        let create_ctrl: unsafe extern "system" fn(
            *mut c_void,
            Hwnd,
            *mut Handler,
        ) -> Hresult = slot(env, 3);
        let handler = new_handler(1, IID_CTRL_HANDLER);
        let hr2 = create_ctrl(env, hwnd, handler);
        com_release(handler as *mut c_void);
        if hr2 < 0 {
            set_failed(format!(
                "WebView2 控制器创建失败 (HRESULT {:#010x})。",
                hr2 as u32
            ));
        }
        S_OK
    }

    unsafe fn on_controller(hr: Hresult, controller: *mut c_void) -> Hresult {
        if hr < 0 || controller.is_null() {
            set_failed(format!(
                "WebView2 控制器创建失败 (HRESULT {:#010x})。",
                hr as u32
            ));
            return S_OK;
        }
        // Keep the controller alive for the window's lifetime.
        let addref: unsafe extern "system" fn(*mut c_void) -> u32 = slot(controller, 1);
        addref(controller);
        if let Some(app) = &mut *(&raw mut APP) {
            app.controller = controller;
        }
        let mut webview: *mut c_void = std::ptr::null_mut();
        let get_wv: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult =
            slot(controller, 25);
        if get_wv(controller, &mut webview) >= 0 && !webview.is_null() {
            // Native-app feel: no devtools, no browser context menu,
            // no status bar; popups stay inside this window.
            let mut settings: *mut c_void = std::ptr::null_mut();
            let get_settings: unsafe extern "system" fn(
                *mut c_void,
                *mut *mut c_void,
            ) -> Hresult = slot(webview, 3);
            if get_settings(webview, &mut settings) >= 0 && !settings.is_null() {
                for idx in [8usize, 10, 12] {
                    let put: unsafe extern "system" fn(*mut c_void, Bool) -> Hresult =
                        slot(settings, idx);
                    put(settings, 0);
                }
                com_release(settings);
            }
            let mut token: i64 = 0;
            let add_nw: unsafe extern "system" fn(
                *mut c_void,
                *mut Handler,
                *mut i64,
            ) -> Hresult = slot(webview, 42);
            let handler = new_handler(2, IID_NEWWINDOW_HANDLER);
            add_nw(webview, handler, &mut token);
            com_release(handler as *mut c_void);

            let url_ptr = match &*(&raw const APP) {
                Some(a) => a.url.as_ptr(),
                None => return S_OK,
            };
            let navigate: unsafe extern "system" fn(*mut c_void, *const u16) -> Hresult =
                slot(webview, 5);
            navigate(webview, url_ptr);
            com_release(webview);
        }
        let put_visible: unsafe extern "system" fn(*mut c_void, Bool) -> Hresult =
            slot(controller, 4);
        put_visible(controller, 1);
        resize_webview();
        S_OK
    }

    unsafe fn on_new_window(args: *mut c_void) -> Hresult {
        // Mark handled so no external browser window ever opens.
        if !args.is_null() {
            let put_handled: unsafe extern "system" fn(*mut c_void, Bool) -> Hresult =
                slot(args, 6);
            put_handled(args, 1);
        }
        S_OK
    }

    fn set_failed(msg: String) {
        unsafe {
            if let Some(app) = &mut *(&raw mut APP) {
                app.failed = Some(msg);
            }
        }
    }

    // ---- Win32 ----
    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        wnd_proc: Option<unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult>,
        cls_extra: i32,
        wnd_extra: i32,
        instance: Hinstance,
        icon: Hicon,
        cursor: Hcursor,
        background: Hbrush,
        menu_name: *const u16,
        class_name: *const u16,
        icon_sm: Hicon,
    }
    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: Wparam,
        lparam: Lparam,
        time: u32,
        pt_x: i32,
        pt_y: i32,
        private: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(cls: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: Hwnd,
            menu: Hmenu,
            instance: Hinstance,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, wp: Wparam, lp: Lparam) -> Lresult;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
        fn UpdateWindow(hwnd: Hwnd) -> Bool;
        fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> Bool;
        fn TranslateMessage(msg: *const Msg) -> Bool;
        fn DispatchMessageW(msg: *const Msg) -> Lresult;
        fn PostQuitMessage(code: i32);
        fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> Bool;
        fn LoadCursorW(instance: Hinstance, name: *const u16) -> Hcursor;
        fn LoadIconW(instance: Hinstance, name: *const u16) -> Hicon;
        fn MessageBoxW(hwnd: Hwnd, text: *const u16, caption: *const u16, ty: u32) -> i32;
        fn SetProcessDPIAware() -> Bool;
        fn GetDpiForWindow(hwnd: Hwnd) -> u32;
        fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> Bool;
        fn CreateIconFromResourceEx(
            bits: *const u8,
            size: u32,
            is_icon: Bool,
            version: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> Hicon;
        fn LookupIconIdFromDirectoryEx(
            bits: *const u8,
            is_icon: Bool,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FreeConsole() -> Bool;
        fn GetModuleHandleW(name: *const u16) -> Hinstance;
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, coinit: u32) -> Hresult;
    }

    const WM_DESTROY: u32 = 0x0002;
    const WM_SIZE: u32 = 0x0005;
    const WM_CLOSE: u32 = 0x0010;
    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF0000;
    const WS_VISIBLE: u32 = 0x10000000;
    const CW_USEDEFAULT: i32 = -2147483648;
    const IDC_ARROW: usize = 32512;
    const LR_DEFAULTCOLOR: u32 = 0;

    unsafe extern "system" fn wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        wp: Wparam,
        lp: Lparam,
    ) -> Lresult {
        match msg {
            WM_SIZE => {
                resize_webview();
                0
            }
            WM_CLOSE => {
                // Close the WebView2 controller cleanly, then quit;
                // process exit takes the page server with it.
                if let Some(app) = &*(&raw const APP) {
                    if !app.controller.is_null() {
                        let close: unsafe extern "system" fn(*mut c_void) -> Hresult =
                            slot(app.controller, 24);
                        close(app.controller);
                    }
                }
                DefWindowProcW(hwnd, msg, wp, lp)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    const ICON_ICO: &[u8] = include_bytes!("../icon.ico");
    const LOADER_DLL: &[u8] = include_bytes!("../native/WebView2Loader.dll");

    /// Pick the best icon image out of the embedded .ico and build an
    /// HICON from it (window + taskbar icon).
    unsafe fn embedded_icon(size: i32) -> Hicon {
        let id = LookupIconIdFromDirectoryEx(
            ICON_ICO.as_ptr(),
            1,
            size,
            size,
            LR_DEFAULTCOLOR,
        );
        if id <= 0 {
            return std::ptr::null_mut();
        }
        // ICONDIR: reserved u16, type u16, count u16, then entries of
        // 16 bytes; entry id is its 1-based index.
        let entry = 6 + (id as usize - 1) * 16;
        if entry + 16 > ICON_ICO.len() {
            return std::ptr::null_mut();
        }
        let bytes_in_res =
            u32::from_le_bytes(ICON_ICO[entry + 8..entry + 12].try_into().unwrap());
        let image_offset =
            u32::from_le_bytes(ICON_ICO[entry + 12..entry + 16].try_into().unwrap());
        let start = image_offset as usize;
        let end = start.saturating_add(bytes_in_res as usize);
        if end > ICON_ICO.len() {
            return std::ptr::null_mut();
        }
        CreateIconFromResourceEx(
            ICON_ICO[start..end].as_ptr(),
            bytes_in_res,
            1,
            0x00030000,
            size,
            size,
            LR_DEFAULTCOLOR,
        )
    }

    /// Extract the embedded WebView2Loader.dll next to the exe (or to
    /// temp if that folder is not writable) and load it.
    fn load_webview2_loader() -> Result<*mut c_void, String> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(std::env::temp_dir);
        let data_dir = exe_dir.join("sharkdisk-data");
        let _ = std::fs::create_dir_all(&data_dir);
        let candidates = [
            data_dir.join("WebView2Loader.dll"),
            std::env::temp_dir().join("sharkdisk-WebView2Loader.dll"),
        ];
        for path in &candidates {
            let need_write = std::fs::metadata(path)
                .map(|m| m.len() != LOADER_DLL.len() as u64)
                .unwrap_or(true);
            if need_write && std::fs::write(path, LOADER_DLL).is_err() {
                continue;
            }
            let w = wide(&path.to_string_lossy());
            let module = unsafe { LoadLibraryW(w.as_ptr()) };
            if !module.is_null() {
                return Ok(module);
            }
        }
        Err("无法加载 WebView2Loader.dll".to_string())
    }

    pub fn run_native_window(url: &str) -> Result<(), String> {
        unsafe {
            // Native app: no console window behind the GUI. (CLI/MCP
            // modes never reach here, so their stdout stays intact.)
            FreeConsole();
            SetProcessDPIAware();
            // STA for WebView2.
            CoInitializeEx(std::ptr::null_mut(), 0x2); // COINIT_APARTMENTTHREADED

            let instance = GetModuleHandleW(std::ptr::null());
            let class_name = wide("SharkDiskNativeWindow");
            let title = wide("SharkDisk");
            let cls = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as u32,
                style: 0x0002 | 0x0001, // CS_HREDRAW | CS_VREDRAW
                wnd_proc: Some(wnd_proc),
                cls_extra: 0,
                wnd_extra: 0,
                instance,
                // RT_GROUP_ICON id 1 embedded by build.rs; fall back to
                // building an HICON from the .ico bytes directly.
                icon: {
                    let h = LoadIconW(instance, 1 as *const u16);
                    if h.is_null() {
                        embedded_icon(32)
                    } else {
                        h
                    }
                },
                cursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW as *const u16),
                background: (5 + 1) as Hbrush, // COLOR_WINDOW + 1
                menu_name: std::ptr::null(),
                class_name: class_name.as_ptr(),
                icon_sm: {
                    let h = LoadIconW(instance, 1 as *const u16);
                    if h.is_null() {
                        embedded_icon(16)
                    } else {
                        h
                    }
                },
            };
            if RegisterClassExW(&cls) == 0 {
                return Err("窗口类注册失败".to_string());
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                1180,
                820,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                return Err("窗口创建失败".to_string());
            }
            APP = Some(App {
                hwnd,
                controller: std::ptr::null_mut(),
                url: wide(url),
                failed: None,
            });
            // Scale the design size (1180x820 CSS px) by display DPI so
            // the layout fits at 125%/150% scaling instead of overflowing.
            let dpi = GetDpiForWindow(hwnd);
            if dpi > 96 {
                let w = 1180 * dpi as i32 / 96;
                let h = (820 * dpi as i32 / 96).min(980);
                SetWindowPos(hwnd, std::ptr::null_mut(), 60, 10, w, h, 0x0004);
            }
            ShowWindow(hwnd, 1); // SW_SHOWNORMAL
            UpdateWindow(hwnd);

            // WebView2 environment -> controller -> navigate (async,
            // completed on this thread's message loop).
            let loader = load_webview2_loader()?;
            let create_env: unsafe extern "system" fn(
                *const u16,
                *const u16,
                *mut c_void,
                *mut Handler,
            ) -> Hresult = {
                let p = GetProcAddress(
                    loader,
                    b"CreateCoreWebView2EnvironmentWithOptions\0".as_ptr(),
                );
                if p.is_null() {
                    return Err("WebView2Loader 缺少 CreateCoreWebView2EnvironmentWithOptions".into());
                }
                std::mem::transmute(p)
            };
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_else(std::env::temp_dir);
            let user_data = exe_dir.join("sharkdisk-data").join("webview2");
            let _ = std::fs::create_dir_all(&user_data);
            let user_data_w = wide(&user_data.to_string_lossy());
            let handler = new_handler(0, IID_ENV_HANDLER);
            let hr = create_env(
                std::ptr::null(),
                user_data_w.as_ptr(),
                std::ptr::null_mut(),
                handler,
            );
            com_release(handler as *mut c_void);
            if hr < 0 {
                return Err(format!(
                    "WebView2 初始化失败 (HRESULT {:#010x})。请确认已安装 Microsoft Edge WebView2 运行时。",
                    hr as u32
                ));
            }

            let mut msg = Msg {
                hwnd: std::ptr::null_mut(),
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt_x: 0,
                pt_y: 0,
                private: 0,
            };
            loop {
                let r = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                if r == 0 || r == -1 {
                    break;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
                if let Some(app) = &*(&raw const APP) {
                    if let Some(err) = &app.failed {
                        let text = wide(err);
                        let cap = wide("SharkDisk");
                        MessageBoxW(hwnd, text.as_ptr(), cap.as_ptr(), 0x10);
                        return Err(err.clone());
                    }
                }
            }
            Ok(())
        }
    }
}
