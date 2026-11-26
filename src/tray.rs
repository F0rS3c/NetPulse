use crate::etw::stop_etw_session;
use crate::state::AppState;
use eframe::egui;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_CONTROL, MOD_SHIFT,
};
use windows::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON, MF_SEPARATOR, MF_STRING, MSG,
    SW_SHOWNORMAL, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WINDOW_EX_STYLE, WM_COMMAND, WM_DESTROY,
    WM_HOTKEY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WM_USER, WNDCLASSW,
    WS_OVERLAPPEDWINDOW,
};

const WM_TRAYICON: u32 = WM_USER + 1;
const HOTKEY_BOOST_ID: i32 = 1;
const CMD_OPEN_NATIVE: usize = 1001;
const CMD_BOOST_PC: usize = 1002;
const CMD_OPEN_WEB: usize = 1003;
const CMD_QUIT: usize = 1004;

static TRAY_STATE: OnceLock<Arc<AppState>> = OnceLock::new();
static EGUI_CTX: OnceLock<egui::Context> = OnceLock::new();

pub fn register_egui_ctx(ctx: egui::Context) {
    let _ = EGUI_CTX.set(ctx);
}

pub fn show_native_window() {
    if let Some(ctx) = EGUI_CTX.get() {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        ctx.request_repaint();
    }
}

pub fn spawn_tray_thread(state: Arc<AppState>) {
    std::thread::Builder::new()
        .name("netpulse-tray".to_string())
        .spawn(move || run_tray_loop(state))
        .expect("Failed to spawn tray thread");
}

fn run_tray_loop(state: Arc<AppState>) {
    let _ = TRAY_STATE.set(state.clone());

    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None).unwrap_or_default().into();
        let class_name = to_wide_null("NetPulseTrayWindow");

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(to_wide_null("NetPulse").as_ptr()),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            0,
            0,
            None,
            None,
            hinstance,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                crate::log_line(&state.data_dir, &format!("CreateWindowExW failed: {:?}", e));
                HWND::default()
            }
        };

        let hk_ok = RegisterHotKey(hwnd, HOTKEY_BOOST_ID, MOD_CONTROL | MOD_SHIFT, 0x42).is_ok();
        crate::log_line(&state.data_dir, &format!("hwnd={:?}, hotkey_ok={}", hwnd.0, hk_ok));

        let hicon = create_pulse_icon(hinstance);
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
            uCallbackMessage: WM_TRAYICON,
            hIcon: hicon,
            ..Default::default()
        };
        let tip = "NetPulse - Network Watcher & Optimizer";
        for (i, ch) in tip.encode_utf16().take(127).enumerate() {
            nid.szTip[i] = ch;
        }
        let tray_ok = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
        crate::log_line(&state.data_dir, &format!("Shell_NotifyIconW(NIM_ADD)={}", tray_ok));

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = UnregisterHotKey(hwnd, HOTKEY_BOOST_ID);
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        if !hicon.is_invalid() {
            let _ = DestroyIcon(hicon);
        }
    }

    state.shutdown.store(true, Ordering::Relaxed);
    stop_etw_session();
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAYICON => {
            let event = lparam.0 as u32;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                show_native_window();
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd = wparam.0 & 0xffff;
            match cmd {
                CMD_OPEN_NATIVE => show_native_window(),
                CMD_BOOST_PC => trigger_boost(),
                CMD_OPEN_WEB => open_web_dashboard(),
                CMD_QUIT => {
                    if let Some(state) = TRAY_STATE.get() {
                        state.shutdown.store(true, Ordering::Relaxed);
                        state.web_server.stop();
                    }
                    if let Some(ctx) = EGUI_CTX.get() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        ctx.request_repaint();
                    }
                    PostQuitMessage(0);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_HOTKEY => {
            if wparam.0 as i32 == HOTKEY_BOOST_ID {
                trigger_boost();
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(hmenu) = CreatePopupMenu() else {
        return;
    };
    let _ = AppendMenuW(
        hmenu,
        MF_STRING,
        CMD_OPEN_NATIVE,
        PCWSTR(to_wide_null("Open NetPulse").as_ptr()),
    );
    let _ = AppendMenuW(
        hmenu,
        MF_STRING,
        CMD_BOOST_PC,
        PCWSTR(to_wide_null("Boost PC (Ctrl+Shift+B)").as_ptr()),
    );
    let _ = AppendMenuW(
        hmenu,
        MF_STRING,
        CMD_OPEN_WEB,
        PCWSTR(to_wide_null("Open Web Dashboard (127.0.0.1:3009)").as_ptr()),
    );
    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(
        hmenu,
        MF_STRING,
        CMD_QUIT,
        PCWSTR(to_wide_null("Quit NetPulse").as_ptr()),
    );

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        hmenu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(hmenu);
}

fn open_web_dashboard() {
    if let Some(state) = TRAY_STATE.get() {
        state.web_server.start(state.clone());
    }
    let url = to_wide_null("http://127.0.0.1:3009");
    let verb = to_wide_null("open");
    unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(url.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn trigger_boost() {
    if let Some(state) = TRAY_STATE.get() {
        let _ = crate::optimizer::run_boost_pipeline(state);
    }
}

unsafe fn create_pulse_icon(hinstance: HINSTANCE) -> HICON {
    const W: usize = 32;
    const H: usize = 32;
    let png_bytes = include_bytes!("../assets/icon.png");
    let mut bgra = vec![0u8; W * H * 4];
    let mut and_mask = vec![0u8; (W / 8) * H];

    if let Ok(img) = image::load_from_memory(png_bytes) {
        let rgba = img
            .resize_exact(W as u32, H as u32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        let raw = rgba.as_raw();
        for i in 0..(W * H) {
            let r = raw[i * 4];
            let g = raw[i * 4 + 1];
            let b = raw[i * 4 + 2];
            let a = raw[i * 4 + 3];
            bgra[i * 4] = b;
            bgra[i * 4 + 1] = g;
            bgra[i * 4 + 2] = r;
            bgra[i * 4 + 3] = a;
            if a == 0 {
                let y = i / W;
                let x = i % W;
                let byte_idx = y * (W / 8) + (x / 8);
                let bit_idx = 7 - (x % 8);
                and_mask[byte_idx] |= 1 << bit_idx;
            }
        }
    }

    CreateIcon(
        hinstance,
        W as i32,
        H as i32,
        1,
        32,
        and_mask.as_ptr(),
        bgra.as_ptr(),
    )
    .unwrap_or_default()
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
