// Always-on-top popup companion window (Windows, native Win32, zero deps).
//
// A small floating window that stays on screen showing what Muse is
// doing right now, the trust status with remaining time, and — when an
// approval is pending — the request summary, its risk score, and
// Approve / Deny / Request-correction buttons wired to the exact same
// approval flow as the panel (Shared::resolve_pending). It raises itself
// (without stealing keyboard focus) when a new approval arrives, can be
// dragged by its title strip, minimized to the tray, and has an
// emergency-stop button. Text follows the panel language (fa/en).
//
// On non-Windows this is a no-op stub so headless builds/tests work.

use std::sync::Arc;

use crate::state::{ApprovalOutcome, Shared, Tier};

/// Snapshot of everything the popup renders, taken under one lock.
#[derive(Clone, Debug, PartialEq)]
pub struct PopupSnapshot {
    pub language: String,
    pub paused: bool,
    pub trust_remaining_ms: u64,
    pub trust_fallback: Tier,
    pub pending_id: Option<String>,
    pub pending_count: usize,
    pub summary: String,
    pub risk_score: u8,
    pub risk_level: String,
    pub activity: String,
}

pub fn snapshot(shared: &Arc<Shared>, now: u64) -> PopupSnapshot {
    shared.enforce_trust_expiry();
    let st = shared.inner.lock().unwrap();
    // Oldest pending first (earliest expiry), same order as the panel.
    let mut pending: Vec<_> = st.pending.values().collect();
    pending.sort_by_key(|p| p.expires_at);
    let first = pending.first();
    let activity = st
        .audit_tail
        .last()
        .map(|e| {
            let method = e.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let decision = e.get("decision").and_then(|v| v.as_str()).unwrap_or("");
            let detail = e.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            format!("{} · {} · {}", method, decision, detail)
        })
        .unwrap_or_default();
    PopupSnapshot {
        language: st.language.clone(),
        paused: st.paused,
        trust_remaining_ms: st.trust_until.saturating_sub(now),
        trust_fallback: st.trust_fallback,
        pending_id: first.map(|p| p.id.clone()),
        pending_count: pending.len(),
        summary: first.map(|p| p.summary.clone()).unwrap_or_default(),
        risk_score: first.map(|p| p.risk_score).unwrap_or(0),
        risk_level: first.map(|p| p.risk_level.clone()).unwrap_or_default(),
        activity,
    }
}

/// "2h 05m" / "12m 30s" / "45s" — compact remaining-trust label.
pub fn format_remaining(ms: u64) -> String {
    let secs = ms / 1000;
    if secs >= 3600 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

pub struct Texts {
    pub title: &'static str,
    pub paused: &'static str,
    pub idle: &'static str,
    pub trust_on: &'static str,
    pub trust_off: &'static str,
    pub fallback: &'static str,
    pub approve: &'static str,
    pub deny: &'static str,
    pub correction: &'static str,
    pub correction_hint: &'static str,
    pub send: &'static str,
    pub stop: &'static str,
    pub resume: &'static str,
    pub minimize: &'static str,
    pub risk: &'static str,
    pub waiting: &'static str,
    pub activity: &'static str,
}

pub fn texts(language: &str) -> Texts {
    if language == "en" {
        Texts {
            title: "Muse Desk",
            paused: "Access stopped (emergency stop)",
            idle: "No pending approval",
            trust_on: "Trust active, remaining:",
            trust_off: "Trust window off",
            fallback: "then falls back to",
            approve: "Approve",
            deny: "Deny",
            correction: "Request correction",
            correction_hint: "Write what Muse should fix...",
            send: "Send correction",
            stop: "Emergency stop",
            resume: "Resume access",
            minimize: "Minimize to tray",
            risk: "Risk",
            waiting: "approval(s) waiting",
            activity: "Latest activity:",
        }
    } else {
        Texts {
            title: "Muse Desk",
            paused: "دسترسی متوقف است (توقف اضطراری)",
            idle: "درخواست تأییدی در انتظار نیست",
            trust_on: "اعتماد فعال است، باقی‌مانده:",
            trust_off: "پنجره اعتماد خاموش است",
            fallback: "سپس برمی‌گردد به",
            approve: "تأیید",
            deny: "رد",
            correction: "درخواست اصلاح",
            correction_hint: "بنویس Muse چه چیزی را اصلاح کند…",
            send: "ارسال اصلاح",
            stop: "توقف اضطراری",
            resume: "فعال‌سازی دسترسی",
            minimize: "کوچک کردن به سینی",
            risk: "خطر",
            waiting: "درخواست در انتظار",
            activity: "آخرین فعالیت:",
        }
    }
}

/// Decide a pending approval from the popup. Correction requires
/// non-empty feedback (same rule as the panel API).
pub fn decide(shared: &Arc<Shared>, id: &str, kind: &str, feedback: &str) -> bool {
    let outcome = match kind {
        "approve" => ApprovalOutcome::Approved,
        "deny" => ApprovalOutcome::Denied,
        "correction" => {
            let fb = feedback.trim();
            if fb.is_empty() || fb.chars().count() > 4000 {
                return false;
            }
            ApprovalOutcome::Correction(fb.to_string())
        }
        _ => return false,
    };
    shared.resolve_pending(id, outcome)
}

/// Lighten a COLORREF (0x00BBGGRR) by ~8% per channel (hover state).
/// Pure so it is unit-testable on Linux; used by the Windows painter.
#[cfg(any(windows, test))]
pub fn lighten_color(color: u32) -> u32 {
    let mut out = 0u32;
    for shift in [0, 8, 16] {
        let c = (color >> shift) & 0xff;
        let c = (c + (255 - c) * 8 / 100).min(255);
        out |= c << shift;
    }
    out
}

/// Risk pill palette: (text color, tinted pill background) per score
/// band. Text colors are the ones the popup already used; backgrounds
/// are the same hues blended dark over the card color.
#[cfg(any(windows, test))]
pub fn risk_colors(score: u32) -> (u32, u32) {
    match score {
        0..=24 => (0x006A_E03F, 0x001C_2E1E),   // green
        25..=49 => (0x0032_A8E0, 0x0016_2A33),  // amber
        50..=74 => (0x002E_7AE0, 0x0016_2533),  // orange
        _ => (0x003E_48E0, 0x001C_1E33),        // red
    }
}

#[cfg(not(windows))]
pub fn start(_shared: Arc<Shared>) {}

#[cfg(not(windows))]
pub fn toggle() {}

#[cfg(windows)]
pub use win::{start, toggle};

#[cfg(windows)]
mod win {
    use super::{decide, format_remaining, lighten_color, risk_colors, snapshot, texts};
    use crate::state::{Shared, Tier};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    type Hwnd = *mut c_void;

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(cls: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex: u32, class: *const u16, title: *const u16, style: u32,
            x: i32, y: i32, w: i32, h: i32, parent: Hwnd, menu: *mut c_void,
            instance: *mut c_void, param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(h: Hwnd, msg: u32, w: usize, l: isize) -> isize;
        fn GetMessageW(msg: *mut Msg, h: Hwnd, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> isize;
        fn PostMessageW(h: Hwnd, msg: u32, w: usize, l: isize) -> i32;
        fn SetWindowTextW(h: Hwnd, text: *const u16) -> i32;
        fn GetWindowTextW(h: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn ShowWindow(h: Hwnd, cmd: i32) -> i32;
        fn IsWindowVisible(h: Hwnd) -> i32;
        fn SetWindowPos(h: Hwnd, after: Hwnd, x: i32, y: i32, cx: i32, cy: i32, flags: u32) -> i32;
        fn SetTimer(h: Hwnd, id: usize, ms: u32, cb: *mut c_void) -> usize;
        fn GetSystemMetrics(i: i32) -> i32;
        fn LoadIconW(instance: *mut c_void, name: *const u16) -> *mut c_void;
        fn LoadCursorW(instance: *mut c_void, name: *const u16) -> *mut c_void;
        fn SendMessageW(h: Hwnd, msg: u32, w: usize, l: isize) -> isize;
        fn EnableWindow(h: Hwnd, enable: i32) -> i32;
        fn InvalidateRect(h: Hwnd, rect: *const c_void, erase: i32) -> i32;
        fn FlashWindow(h: Hwnd, invert: i32) -> i32;
        fn GetWindowRect(h: Hwnd, rect: *mut [i32; 4]) -> i32;
        fn FillRect(dc: *mut c_void, rect: *const [i32; 4], brush: *mut c_void) -> i32;
        fn DrawTextW(dc: *mut c_void, text: *const u16, len: i32, rect: *mut [i32; 4], format: u32) -> i32;
        fn BeginPaint(h: Hwnd, ps: *mut c_void) -> *mut c_void;
        fn EndPaint(h: Hwnd, ps: *const c_void) -> i32;
        fn SetWindowRgn(h: Hwnd, rgn: *mut c_void, redraw: i32) -> i32;
        fn GetWindowLongPtrW(h: Hwnd, index: i32) -> isize;
        fn SetWindowLongPtrW(h: Hwnd, index: i32, value: isize) -> isize;
        fn CallWindowProcW(proc_: isize, h: Hwnd, msg: u32, w: usize, l: isize) -> isize;
        fn GetDlgCtrlID(h: Hwnd) -> i32;
        fn TrackMouseEvent(ev: *mut TrackMouseEvent) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        // HRESULT; fails on pre-Win11, caller ignores and falls back.
        fn DwmSetWindowAttribute(h: Hwnd, attr: u32, value: *const c_void, size: u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> *mut c_void;
        fn CreateFontW(
            h: i32, w: i32, esc: i32, orient: i32, weight: i32, italic: u32,
            underline: u32, strike: u32, charset: u32, out_prec: u32,
            clip_prec: u32, quality: u32, pitch_family: u32, face: *const u16,
        ) -> *mut c_void;
        fn SetTextColor(dc: *mut c_void, color: u32) -> u32;
        fn SetBkColor(dc: *mut c_void, color: u32) -> u32;
        fn SetBkMode(dc: *mut c_void, mode: i32) -> i32;
        fn SelectObject(dc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> *mut c_void;
        fn FillRgn(dc: *mut c_void, rgn: *mut c_void, brush: *mut c_void) -> i32;
        fn FrameRgn(dc: *mut c_void, rgn: *mut c_void, brush: *mut c_void, w: i32, h: i32) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
    }

    #[repr(C)]
    struct TrackMouseEvent {
        cb_size: u32,
        flags: u32,
        hwnd_track: Hwnd,
        hover_time: u32,
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        wnd_proc: Option<extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
        cls_extra: i32,
        wnd_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u16,
        class_name: *const u16,
    }

    #[repr(C)]
    struct Point { x: i32, y: i32 }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
        private: u32,
    }

    #[repr(C)]
    struct DrawItemStruct {
        ctl_type: u32,
        ctl_id: u32,
        item_id: u32,
        item_action: u32,
        item_state: u32,
        hwnd_item: Hwnd,
        dc: *mut c_void,
        rect: [i32; 4],
        item_data: usize,
    }

    const WM_DESTROY: u32 = 0x0002;
    const WM_CLOSE: u32 = 0x0010;
    const WM_PAINT: u32 = 0x000F;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const TME_LEAVE: u32 = 0x0000_0002;
    const GWLP_WNDPROC: i32 = -4;
    const DWMWA_WINDOW_CORNER_ATTRIBUTE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    const WM_TIMER: u32 = 0x0113;
    const WM_COMMAND: u32 = 0x0111;
    const WM_DRAWITEM: u32 = 0x002B;
    const WM_CTLCOLOREDIT: u32 = 0x0133;
    const WM_CTLCOLORBTN: u32 = 0x0135;
    const WM_CTLCOLORSTATIC: u32 = 0x0138;
    const WM_NCHITTEST: u32 = 0x0084;
    const WM_APP_TOGGLE: u32 = 0x8000 + 7;
    const WM_SETFONT: u32 = 0x0030;
    const EM_SETCUEBANNER: u32 = 0x1501;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CLIPCHILDREN: u32 = 0x0200_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    const WS_BORDER: u32 = 0x0080_0000;
    const BS_OWNERDRAW: u32 = 0x0000_000B;
    const SS_LEFT: u32 = 0x0000_0000;
    const SS_RIGHT: u32 = 0x0000_0002;
    const SS_EDITCONTROL: u32 = 0x0000_2000;
    const ES_MULTILINE: u32 = 0x0004;
    const ES_AUTOVSCROLL: u32 = 0x0040;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYOUTRTL: u32 = 0x0040_0000;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const SW_HIDE: i32 = 0;
    const HWND_TOPMOST: isize = -1;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const HTCAPTION: isize = 2;
    const SW_SHOW: i32 = 5;
    const ODS_DISABLED: u32 = 0x0004;
    const ODS_SELECTED: u32 = 0x0001;
    const ODS_FOCUS: u32 = 0x0010;
    const DT_CENTER: u32 = 0x0001;
    const DT_VCENTER: u32 = 0x0004;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_END_ELLIPSIS: u32 = 0x8000;

    const ID_APPROVE: usize = 101;
    const ID_DENY: usize = 102;
    const ID_CORRECTION: usize = 103;
    const ID_SEND: usize = 104;
    const ID_STOP: usize = 105;
    const ID_MINIMIZE: usize = 106;

    const W: i32 = 390;
    // Taller than the old 356: 16px padding + 12px row gaps (spec 2.2.5)
    // do not fit the summary/activity/edit rows in 356px.
    const H: i32 = 408;
    const PAD: i32 = 16;
    const GAP: i32 = 12;
    const INNER_W: i32 = W - 2 * PAD;
    // Row layout, top to bottom (y, height). Card rows are painted by
    // the parent as rounded rects; the child control sits inset inside
    // with a matching background so its square corners blend in.
    const TITLE_Y: i32 = 10;
    const TITLE_H: i32 = 24;
    const MIN_W: i32 = 34;
    // Drag strip: title row plus the gap below it, minus minimize.
    const TITLE_STRIP_H: i32 = TITLE_Y + TITLE_H + 6;
    const STATUS_Y: i32 = TITLE_Y + TITLE_H + GAP; // 46
    const STATUS_H: i32 = 22;
    const SUMMARY_Y: i32 = STATUS_Y + STATUS_H + GAP; // 80
    const SUMMARY_H: i32 = 80;
    const RISK_Y: i32 = SUMMARY_Y + SUMMARY_H + GAP; // 172
    const RISK_H: i32 = 28;
    const ACTIVITY_Y: i32 = RISK_Y + RISK_H + GAP; // 212
    const ACTIVITY_H: i32 = 44;
    const EDIT_Y: i32 = ACTIVITY_Y + ACTIVITY_H + GAP; // 268
    const EDIT_H: i32 = 40;
    const BUTTONS_Y: i32 = EDIT_Y + EDIT_H + GAP; // 320
    const BUTTONS_H: i32 = 32;
    const STOP_Y: i32 = BUTTONS_Y + BUTTONS_H + GAP; // 364
    const STOP_H: i32 = 28; // ends 392, + PAD = H
    // Corner radii: buttons 10, cards 14, edit 12, risk pill = half height.
    const RADIUS_BUTTON: i32 = 10;
    const RADIUS_CARD: i32 = 14;
    const RADIUS_EDIT: i32 = 12;

    // COLORREF values are 0x00BBGGRR. Palette matches the panel:
    // charcoal #16130f, card #211d18, accent #c75b26, cream #f3ead9.
    const COL_BG: u32 = 0x000F_1316;
    const COL_CARD: u32 = 0x0018_1D21;
    const COL_CARD2: u32 = 0x001E_2429;
    const COL_BORDER: u32 = 0x002A_333A;
    const COL_TEXT: u32 = 0x00D9_EAF3;
    const COL_MUTED: u32 = 0x00A3_B8C4;
    const COL_ACCENT: u32 = 0x0026_5BC7;
    const COL_RED: u32 = 0x002B_33B9;

    #[derive(Clone, Copy)]
    struct Controls {
        title: isize,
        status: isize,
        summary: isize,
        risk: isize,
        activity: isize,
        edit: isize,
        approve: isize,
        deny: isize,
        correction: isize,
        send: isize,
        stop: isize,
        minimize: isize,
    }

    struct PopupState {
        shared: Arc<Shared>,
        last_pending_id: Option<String>,
        correction_open: bool,
        last_rendered: String,
    }

    static STATE: OnceLock<Mutex<PopupState>> = OnceLock::new();
    static CONTROLS: OnceLock<Controls> = OnceLock::new();
    static POPUP_HWND: AtomicIsize = AtomicIsize::new(0);
    static RISK_HWND: AtomicIsize = AtomicIsize::new(0);
    static SUMMARY_HWND: AtomicIsize = AtomicIsize::new(0);
    static ACTIVITY_HWND: AtomicIsize = AtomicIsize::new(0);
    static EDIT_HWND: AtomicIsize = AtomicIsize::new(0);
    static RISK_SCORE: AtomicU32 = AtomicU32::new(0);
    static RISK_VISIBLE: AtomicBool = AtomicBool::new(false);
    // Button id under the mouse (0 = none), for the hover state.
    static HOVER_ID: AtomicIsize = AtomicIsize::new(0);
    // Original BUTTON class proc, saved when subclassing for hover.
    static ORIG_BUTTON_PROC: AtomicIsize = AtomicIsize::new(0);
    // Corner radius actually clipping the window (8 = DWM round,
    // 16 = SetWindowRgn fallback, 0 = square). WM_ERASEBKGND paints
    // a matching rounded background so corners are never left bare.
    static WINDOW_RADIUS: AtomicU32 = AtomicU32::new(0);
    static BRUSH_BG: AtomicIsize = AtomicIsize::new(0);
    static BRUSH_CARD: AtomicIsize = AtomicIsize::new(0);
    static BRUSH_BORDER: AtomicIsize = AtomicIsize::new(0);
    static BRUSH_MUTED: AtomicIsize = AtomicIsize::new(0);
    static BRUSH_RISK: [AtomicIsize; 4] = [
        AtomicIsize::new(0),
        AtomicIsize::new(0),
        AtomicIsize::new(0),
        AtomicIsize::new(0),
    ];
    static FONT: AtomicIsize = AtomicIsize::new(0);
    static IS_FA: AtomicBool = AtomicBool::new(true);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn brush(slot: &AtomicIsize, color: u32) -> isize {
        let mut b = slot.load(Ordering::SeqCst);
        if b == 0 {
            b = unsafe { CreateSolidBrush(color) } as isize;
            slot.store(b, Ordering::SeqCst);
        }
        b
    }

    /// Cached tinted brush for the risk pill background of a score band.
    fn risk_brush(score: u32) -> isize {
        let band = match score {
            0..=24 => 0,
            25..=49 => 1,
            50..=74 => 2,
            _ => 3,
        };
        brush(&BRUSH_RISK[band], risk_colors(score).1)
    }

    /// Fill (and optionally 1px-frame) a rounded rect. Lock-free:
    /// atomics + GDI only, safe from paint handlers. `rect` is
    /// [left, top, right, bottom]; CreateRoundRectRgn takes the
    /// ellipse size, i.e. twice the corner radius.
    unsafe fn fill_rounded(dc: *mut c_void, rect: [i32; 4], radius: i32, fill: isize, frame: isize) {
        let rgn = CreateRoundRectRgn(
            rect[0], rect[1], rect[2], rect[3], radius * 2, radius * 2,
        );
        if rgn.is_null() {
            FillRect(dc, &rect, fill as *mut c_void);
            return;
        }
        FillRgn(dc, rgn, fill as *mut c_void);
        if frame != 0 {
            FrameRgn(dc, rgn, frame as *mut c_void, 1, 1);
        }
        DeleteObject(rgn);
    }

    pub fn start(shared: Arc<Shared>) {
        if let Ok(st) = shared.inner.lock() {
            IS_FA.store(st.language != "en", Ordering::SeqCst);
        }
        let _ = STATE.set(Mutex::new(PopupState {
            shared,
            last_pending_id: None,
            correction_open: false,
            last_rendered: String::new(),
        }));
        std::thread::spawn(|| unsafe { run() });
    }

    /// Show/hide from the tray menu (any thread). PostMessage only:
    /// never block the tray thread on the popup thread.
    pub fn toggle() {
        let hwnd = POPUP_HWND.load(Ordering::SeqCst) as Hwnd;
        if !hwnd.is_null() {
            unsafe { PostMessageW(hwnd, WM_APP_TOGGLE, 0, 0) };
        }
    }

    unsafe fn make_child(
        parent: Hwnd, class: &str, text: &str, style: u32,
        x: i32, y: i32, w: i32, h: i32, id: usize, font: *mut c_void,
    ) -> isize {
        let class_w = wide(class);
        let text_w = wide(text);
        let ex = if IS_FA.load(Ordering::SeqCst) && class != "BUTTON" {
            WS_EX_LAYOUTRTL
        } else {
            0
        };
        let hwnd = CreateWindowExW(
            ex, class_w.as_ptr(), text_w.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x, y, w, h, parent, id as *mut c_void,
            GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        if !hwnd.is_null() && !font.is_null() {
            SendMessageW(hwnd, WM_SETFONT, font as usize, 0);
        }
        hwnd as isize
    }

    unsafe fn set_text(hwnd: isize, text: &str) {
        if hwnd != 0 {
            let w = wide(text);
            SetWindowTextW(hwnd as Hwnd, w.as_ptr());
        }
    }

    unsafe fn get_text(hwnd: isize) -> String {
        let mut buf = vec![0u16; 4096];
        let n = GetWindowTextW(hwnd as Hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }

    fn tier_label(tier: Tier, en: bool) -> &'static str {
        match (tier, en) {
            (Tier::Observe, true) => "Observe",
            (Tier::Act, true) => "Act",
            (Tier::Trusted, true) => "Trusted",
            (Tier::Observe, false) => "مشاهده",
            (Tier::Act, false) => "اقدام روزمره",
            (Tier::Trusted, false) => "مورد اعتماد",
        }
    }

    // IMPORTANT (freeze root cause): never hold the popup STATE lock
    // while calling Win32. SetWindowText/EnableWindow synchronously
    // send WM_CTLCOLOR* to this window; a handler that also locks
    // STATE deadlocks the popup thread, and a tray SendMessage then
    // hangs the whole app. All paint handlers below are lock-free
    // (atomics only) and refresh drops every lock before Win32 calls.
    unsafe fn refresh(hwnd: Hwnd) {
        let Some(state) = STATE.get() else { return };
        let shared = state.lock().unwrap().shared.clone();
        let snap = snapshot(&shared, crate::state::now_ms());
        let (is_new_pending, correction_open) = {
            let mut guard = state.lock().unwrap();
            let is_new = snap.pending_id.is_some() && snap.pending_id != guard.last_pending_id;
            guard.last_pending_id = snap.pending_id.clone();
            (is_new, guard.correction_open)
        };
        RISK_SCORE.store(snap.risk_score as u32, Ordering::SeqCst);
        if is_new_pending {
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            SetWindowPos(
                hwnd, HWND_TOPMOST as Hwnd, 0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            FlashWindow(hwnd, 1);
        }
        let Some(c) = CONTROLS.get().copied() else { return };
        let t = texts(&snap.language);
        let en = snap.language == "en";
        let status = if snap.paused {
            t.paused.to_string()
        } else if snap.trust_remaining_ms > 0 {
            format!(
                "{} {} ({} {})",
                t.trust_on,
                format_remaining(snap.trust_remaining_ms),
                t.fallback,
                tier_label(snap.trust_fallback, en)
            )
        } else {
            t.trust_off.to_string()
        };
        let (summary, risk) = if snap.pending_id.is_some() {
            let mut summary = snap.summary.clone();
            if summary.chars().count() > 600 {
                summary = summary.chars().take(600).collect::<String>() + "…";
            }
            if snap.pending_count > 1 {
                summary = format!("({} {})\n{}", snap.pending_count, t.waiting, summary);
            }
            (summary, format!("{}: {}/100 ({})", t.risk, snap.risk_score, snap.risk_level))
        } else {
            (t.idle.to_string(), String::new())
        };
        let mut activity = snap.activity.clone();
        if activity.chars().count() > 220 {
            activity = activity.chars().take(220).collect::<String>() + "…";
        }
        let activity = format!("{} {}", t.activity, activity);
        let has_pending = snap.pending_id.is_some() && !snap.paused;
        let rendered = format!(
            "{status}|{summary}|{risk}|{activity}|{has_pending}|{correction_open}|{}|{}",
            snap.paused, snap.language
        );
        {
            let mut guard = state.lock().unwrap();
            if guard.last_rendered == rendered {
                return;
            }
            guard.last_rendered = rendered;
        }
        // No locks held from here on.
        RISK_VISIBLE.store(snap.pending_id.is_some(), Ordering::SeqCst);
        ShowWindow(c.risk as Hwnd, if snap.pending_id.is_some() { SW_SHOW } else { SW_HIDE });
        set_text(c.title, t.title);
        set_text(c.status, &status);
        set_text(c.summary, &summary);
        set_text(c.risk, &risk);
        set_text(c.activity, &activity);
        set_text(c.approve, t.approve);
        set_text(c.deny, t.deny);
        set_text(c.correction, t.correction);
        set_text(c.send, t.send);
        set_text(c.stop, if snap.paused { t.resume } else { t.stop });
        set_text(c.minimize, "—");
        let cue = wide(t.correction_hint);
        SendMessageW(c.edit as Hwnd, EM_SETCUEBANNER, 1, cue.as_ptr() as isize);
        EnableWindow(c.approve as Hwnd, has_pending as i32);
        EnableWindow(c.deny as Hwnd, has_pending as i32);
        EnableWindow(c.correction as Hwnd, has_pending as i32);
        EnableWindow(c.send as Hwnd, (has_pending && correction_open) as i32);
        EnableWindow(c.edit as Hwnd, (has_pending && correction_open) as i32);
        InvalidateRect(hwnd, std::ptr::null(), 0);
    }

    unsafe fn on_command(hwnd: Hwnd, id: usize) {
        let Some(state) = STATE.get() else { return };
        match id {
            ID_MINIMIZE => {
                ShowWindow(hwnd, SW_HIDE);
            }
            ID_STOP => {
                let shared = state.lock().unwrap().shared.clone();
                let paused = shared.inner.lock().map(|st| st.paused).unwrap_or(false);
                if paused {
                    shared.resume();
                } else {
                    shared.emergency_pause();
                }
                refresh(hwnd);
            }
            ID_CORRECTION => {
                {
                    let mut guard = state.lock().unwrap();
                    guard.correction_open = !guard.correction_open;
                    guard.last_rendered.clear();
                }
                refresh(hwnd);
            }
            ID_APPROVE | ID_DENY | ID_SEND => {
                let shared = state.lock().unwrap().shared.clone();
                let snap = snapshot(&shared, crate::state::now_ms());
                if let Some(pid) = snap.pending_id {
                    let kind = match id {
                        ID_APPROVE => "approve",
                        ID_DENY => "deny",
                        _ => "correction",
                    };
                    let edit = CONTROLS.get().map(|c| c.edit).unwrap_or(0);
                    let feedback = if kind == "correction" { get_text(edit) } else { String::new() };
                    if decide(&shared, &pid, kind, &feedback) && kind == "correction" {
                        set_text(edit, "");
                        let mut guard = state.lock().unwrap();
                        guard.correction_open = false;
                        guard.last_rendered.clear();
                    }
                }
                refresh(hwnd);
            }
            _ => {}
        }
    }

    unsafe fn draw_button(item: &DrawItemStruct) {
        // Lock-free: atomics only (see refresh comment).
        let id = item.ctl_id as usize;
        let disabled = item.item_state & ODS_DISABLED != 0;
        let pressed = item.item_state & ODS_SELECTED != 0;
        let hovered = !disabled && !pressed && HOVER_ID.load(Ordering::SeqCst) == id as isize;
        let mut bg = if disabled {
            COL_CARD
        } else if pressed {
            COL_CARD2
        } else {
            match id {
                ID_APPROVE => COL_ACCENT,
                ID_DENY | ID_STOP => COL_RED,
                _ => COL_CARD2,
            }
        };
        if hovered {
            bg = lighten_color(bg);
        }
        // Corners outside the rounded shape show the window background.
        FillRect(item.dc, &item.rect, brush(&BRUSH_BG, COL_BG) as *mut c_void);
        let height = item.rect[3] - item.rect[1];
        let radius = RADIUS_BUTTON.min(height / 2);
        let brush_bg = CreateSolidBrush(bg);
        fill_rounded(
            item.dc, item.rect, radius, brush_bg as isize,
            brush(&BRUSH_BORDER, COL_BORDER),
        );
        DeleteObject(brush_bg);
        if item.item_state & ODS_FOCUS != 0 && !disabled {
            let inset = [
                item.rect[0] + 3, item.rect[1] + 3,
                item.rect[2] - 3, item.rect[3] - 3,
            ];
            let rgn = CreateRoundRectRgn(
                inset[0], inset[1], inset[2], inset[3],
                (radius - 3).max(1) * 2, (radius - 3).max(1) * 2,
            );
            if !rgn.is_null() {
                FrameRgn(item.dc, rgn, brush(&BRUSH_MUTED, COL_MUTED) as *mut c_void, 1, 1);
                DeleteObject(rgn);
            }
        }
        let font = FONT.load(Ordering::SeqCst);
        if font != 0 {
            SelectObject(item.dc, font as *mut c_void);
        }
        SetBkMode(item.dc, 1); // TRANSPARENT
        SetTextColor(item.dc, if disabled { COL_MUTED } else { COL_TEXT });
        let text = get_text(item.hwnd_item as isize);
        let text_w = wide(&text);
        let mut rect = item.rect;
        DrawTextW(
            item.dc, text_w.as_ptr(), -1, &mut rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    /// Button subclass proc: tracks hover (atomics only, no locks) and
    /// forwards everything to the original BUTTON proc.
    extern "system" fn button_subclass_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        unsafe {
            match msg {
                WM_MOUSEMOVE => {
                    let id = GetDlgCtrlID(hwnd) as isize;
                    if HOVER_ID.swap(id, Ordering::SeqCst) != id {
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                    let mut ev = TrackMouseEvent {
                        cb_size: std::mem::size_of::<TrackMouseEvent>() as u32,
                        flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        hover_time: 0,
                    };
                    TrackMouseEvent(&mut ev);
                }
                WM_MOUSELEAVE => {
                    let id = GetDlgCtrlID(hwnd) as isize;
                    if HOVER_ID
                        .compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        InvalidateRect(hwnd, std::ptr::null(), 0);
                    }
                }
                _ => {}
            }
            CallWindowProcW(ORIG_BUTTON_PROC.load(Ordering::SeqCst), hwnd, msg, wparam, lparam)
        }
    }

    /// Paint the rounded cards / risk pill behind the inset children.
    /// WS_CLIPCHILDREN clips the parent out of each child rect, so this
    /// paints the ring around each child; the child fills its own rect
    /// with the same color (WM_CTLCOLOR*), giving a rounded card.
    /// Lock-free: atomics only.
    unsafe fn paint_cards(dc: *mut c_void) {
        let card = brush(&BRUSH_CARD, COL_CARD);
        let border = brush(&BRUSH_BORDER, COL_BORDER);
        fill_rounded(dc, [PAD, SUMMARY_Y, W - PAD, SUMMARY_Y + SUMMARY_H], RADIUS_CARD, card, border);
        fill_rounded(dc, [PAD, ACTIVITY_Y, W - PAD, ACTIVITY_Y + ACTIVITY_H], RADIUS_CARD, card, border);
        fill_rounded(dc, [PAD, EDIT_Y, W - PAD, EDIT_Y + EDIT_H], RADIUS_EDIT, card, border);
        let pill = [PAD, RISK_Y, W - PAD, RISK_Y + RISK_H];
        if RISK_VISIBLE.load(Ordering::SeqCst) {
            let score = RISK_SCORE.load(Ordering::SeqCst);
            fill_rounded(dc, pill, RISK_H / 2, risk_brush(score), border);
        } else {
            FillRect(dc, &pill, brush(&BRUSH_BG, COL_BG) as *mut c_void);
        }
    }

    extern "system" fn popup_wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        unsafe {
            match msg {
                WM_TIMER => {
                    refresh(hwnd);
                    0
                }
                WM_COMMAND => {
                    on_command(hwnd, wparam & 0xffff);
                    0
                }
                WM_DRAWITEM => {
                    let item = &*(lparam as *const DrawItemStruct);
                    draw_button(item);
                    1
                }
                WM_APP_TOGGLE => {
                    if IsWindowVisible(hwnd) != 0 {
                        ShowWindow(hwnd, SW_HIDE);
                    } else {
                        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        SetWindowPos(
                            hwnd, HWND_TOPMOST as Hwnd, 0, 0, 0, 0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                        );
                        refresh(hwnd);
                    }
                    0
                }
                WM_ERASEBKGND => {
                    // Lock-free: atomics only. Rounded background matching
                    // the radius that actually clips the window (DWM on
                    // Win11, window region on older Windows, square if
                    // both failed) so no square corner is ever painted.
                    let dc = wparam as *mut c_void;
                    // Paint slightly squarer than the clip radius: the
                    // excess is clipped away, while painting rounder
                    // than the clip would leave a bare ring.
                    let radius = (WINDOW_RADIUS.load(Ordering::SeqCst) as i32 - 2).max(0);
                    if radius > 0 {
                        fill_rounded(
                            dc, [0, 0, W, H], radius,
                            brush(&BRUSH_BG, COL_BG), 0,
                        );
                    } else {
                        FillRect(dc, &[0, 0, W, H], brush(&BRUSH_BG, COL_BG) as *mut c_void);
                    }
                    1
                }
                WM_PAINT => {
                    // Lock-free: atomics only.
                    let mut ps = [0usize; 9]; // PAINTSTRUCT (72 bytes on x64)
                    let dc = BeginPaint(hwnd, ps.as_mut_ptr() as *mut c_void);
                    if !dc.is_null() {
                        paint_cards(dc);
                    }
                    EndPaint(hwnd, ps.as_ptr() as *const c_void);
                    0
                }
                WM_NCHITTEST => {
                    let sx = (lparam & 0xffff) as i16 as i32;
                    let sy = ((lparam >> 16) & 0xffff) as i16 as i32;
                    let mut rect = [0i32; 4];
                    // Title strip is the drag area, except the minimize
                    // button at its end (x >= W - PAD - MIN_W).
                    if GetWindowRect(hwnd, &mut rect) != 0
                        && (0..TITLE_STRIP_H).contains(&(sy - rect[1]))
                        && (0..W - PAD - MIN_W - 8).contains(&(sx - rect[0]))
                    {
                        return HTCAPTION;
                    }
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
                WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT | WM_CTLCOLORBTN => {
                    // Lock-free: atomics only (see refresh comment).
                    // Card/pill children return the card/pill brush so
                    // their square rect blends into the rounded shape
                    // the parent paints around them.
                    let dc = wparam as *mut c_void;
                    if lparam == RISK_HWND.load(Ordering::SeqCst) {
                        let score = RISK_SCORE.load(Ordering::SeqCst);
                        let (text, tint) = risk_colors(score);
                        SetBkMode(dc, 1); // TRANSPARENT
                        SetBkColor(dc, tint);
                        SetTextColor(dc, text);
                        risk_brush(score)
                    } else if lparam == SUMMARY_HWND.load(Ordering::SeqCst)
                        || lparam == ACTIVITY_HWND.load(Ordering::SeqCst)
                    {
                        SetBkMode(dc, 1); // TRANSPARENT
                        SetBkColor(dc, COL_CARD);
                        SetTextColor(dc, COL_TEXT);
                        brush(&BRUSH_CARD, COL_CARD)
                    } else if lparam == EDIT_HWND.load(Ordering::SeqCst) {
                        SetBkMode(dc, 2); // OPAQUE: edit must erase typed text
                        SetBkColor(dc, COL_CARD);
                        SetTextColor(dc, COL_TEXT);
                        brush(&BRUSH_CARD, COL_CARD)
                    } else {
                        SetBkMode(dc, 1); // TRANSPARENT
                        SetBkColor(dc, COL_BG);
                        SetTextColor(dc, COL_TEXT);
                        brush(&BRUSH_BG, COL_BG)
                    }
                }
                WM_CLOSE => {
                    ShowWindow(hwnd, SW_HIDE);
                    0
                }
                WM_DESTROY => 0,
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    unsafe fn run() {
        let instance = GetModuleHandleW(std::ptr::null());
        let class_name = wide("MuseDeskPopupWindow");
        let mut cls: WndClassW = std::mem::zeroed();
        cls.wnd_proc = Some(popup_wnd_proc);
        cls.instance = instance;
        let icon = LoadIconW(instance, 1usize as *const u16);
        cls.icon = if icon.is_null() {
            LoadIconW(std::ptr::null_mut(), 32512usize as *const u16)
        } else {
            icon
        };
        cls.cursor = LoadCursorW(std::ptr::null_mut(), 32512usize as *const u16);
        cls.background = brush(&BRUSH_BG, COL_BG) as *mut c_void;
        cls.class_name = class_name.as_ptr();
        if RegisterClassW(&cls) == 0 {
            return;
        }
        let screen_w = GetSystemMetrics(0);
        let screen_h = GetSystemMetrics(1);
        let x = (screen_w - W - 24).max(0);
        let y = (screen_h - H - 64).max(0);
        let title = wide("Muse Desk");
        let hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_CLIPCHILDREN | WS_BORDER,
            x, y, W, H,
            std::ptr::null_mut(), std::ptr::null_mut(), instance, std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return;
        }
        POPUP_HWND.store(hwnd as isize, Ordering::SeqCst);
        // Rounded window corners. Win11: DWM corner attribute (failure
        // is ignored). Older Windows: a rounded window region — the
        // window is fixed-size and children are inset by PAD, so the
        // region does not clip any control.
        let corner = DWMWCP_ROUND;
        let hr = DwmSetWindowAttribute(
            hwnd, DWMWA_WINDOW_CORNER_ATTRIBUTE,
            &corner as *const u32 as *const c_void, 4,
        );
        if hr == 0 {
            WINDOW_RADIUS.store(8, Ordering::SeqCst);
        } else {
            let rgn = CreateRoundRectRgn(0, 0, W + 1, H + 1, 32, 32);
            if !rgn.is_null() && SetWindowRgn(hwnd, rgn, 1) != 0 {
                // The system owns the region now; do not delete it.
                WINDOW_RADIUS.store(16, Ordering::SeqCst);
            } else if !rgn.is_null() {
                DeleteObject(rgn);
            }
        }

        // Segoe UI ships with Windows and covers Persian/Arabic script;
        // DEFAULT_CHARSET (1) + ClearType quality (5).
        let face = wide("Segoe UI");
        let font = CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
        let font_bold = CreateFontW(-17, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());
        FONT.store(font as isize, Ordering::SeqCst);

        let fa = IS_FA.load(Ordering::SeqCst);
        let align = if fa { SS_RIGHT } else { SS_LEFT };
        // Card/pill children are inset inside the rounded rect the
        // parent paints (see paint_cards); text keeps 12px side padding.
        let controls = Controls {
            title: make_child(hwnd, "STATIC", "Muse Desk", align, PAD, TITLE_Y, 260, TITLE_H, 0, font_bold),
            minimize: make_child(hwnd, "BUTTON", "—", BS_OWNERDRAW | WS_TABSTOP, W - PAD - MIN_W, TITLE_Y, MIN_W, TITLE_H, ID_MINIMIZE, font),
            status: make_child(hwnd, "STATIC", "", align | SS_EDITCONTROL, PAD, STATUS_Y, INNER_W, STATUS_H, 0, font),
            summary: make_child(hwnd, "STATIC", "", align | SS_EDITCONTROL, PAD + 12, SUMMARY_Y + 8, INNER_W - 24, SUMMARY_H - 16, 0, font),
            risk: make_child(hwnd, "STATIC", "", align, PAD + 12, RISK_Y + 2, INNER_W - 24, RISK_H - 4, 0, font_bold),
            activity: make_child(hwnd, "STATIC", "", align | SS_EDITCONTROL, PAD + 12, ACTIVITY_Y + 6, INNER_W - 24, ACTIVITY_H - 12, 0, font),
            // No WS_BORDER: the parent paints the rounded edit card.
            edit: make_child(
                hwnd, "EDIT", "", ES_MULTILINE | ES_AUTOVSCROLL | WS_TABSTOP,
                PAD + 10, EDIT_Y + 6, INNER_W - 20, EDIT_H - 12, 0, font,
            ),
            approve: make_child(hwnd, "BUTTON", "", BS_OWNERDRAW | WS_TABSTOP, PAD, BUTTONS_Y, 72, BUTTONS_H, ID_APPROVE, font),
            deny: make_child(hwnd, "BUTTON", "", BS_OWNERDRAW | WS_TABSTOP, PAD + 80, BUTTONS_Y, 72, BUTTONS_H, ID_DENY, font),
            correction: make_child(hwnd, "BUTTON", "", BS_OWNERDRAW | WS_TABSTOP, PAD + 160, BUTTONS_Y, 116, BUTTONS_H, ID_CORRECTION, font),
            send: make_child(hwnd, "BUTTON", "", BS_OWNERDRAW | WS_TABSTOP, PAD + 284, BUTTONS_Y, 74, BUTTONS_H, ID_SEND, font),
            stop: make_child(hwnd, "BUTTON", "", BS_OWNERDRAW | WS_TABSTOP, PAD, STOP_Y, 180, STOP_H, ID_STOP, font),
        };
        ShowWindow(controls.risk as Hwnd, SW_HIDE); // until a pending approval
        RISK_HWND.store(controls.risk, Ordering::SeqCst);
        SUMMARY_HWND.store(controls.summary, Ordering::SeqCst);
        ACTIVITY_HWND.store(controls.activity, Ordering::SeqCst);
        EDIT_HWND.store(controls.edit, Ordering::SeqCst);
        // Subclass buttons for hover tracking. All share the BUTTON
        // class proc; save it once from the first button.
        for btn in [
            controls.approve, controls.deny, controls.correction,
            controls.send, controls.stop, controls.minimize,
        ] {
            if btn == 0 {
                continue;
            }
            let orig = GetWindowLongPtrW(btn as Hwnd, GWLP_WNDPROC);
            if ORIG_BUTTON_PROC.load(Ordering::SeqCst) == 0 {
                ORIG_BUTTON_PROC.store(orig, Ordering::SeqCst);
            }
            SetWindowLongPtrW(btn as Hwnd, GWLP_WNDPROC, button_subclass_proc as *const () as isize);
        }
        let _ = CONTROLS.set(controls);
        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        SetTimer(hwnd, 1, 700, std::ptr::null_mut());
        refresh(hwnd);
        let mut msg: Msg = std::mem::zeroed();
        loop {
            let ret = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if ret <= 0 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_format() {
        assert_eq!(format_remaining(0), "0s");
        assert_eq!(format_remaining(45_000), "45s");
        assert_eq!(format_remaining(12 * 60_000 + 30_000), "12m 30s");
        assert_eq!(format_remaining(3 * 3600_000 + 5 * 60_000), "3h 05m");
    }

    #[test]
    fn lighten_brightens_each_channel() {
        assert_eq!(lighten_color(0x0000_0000), 0x0014_1414); // +8% of 255
        assert_eq!(lighten_color(0x00FF_FFFF), 0x00FF_FFFF); // capped
        let accent = lighten_color(0x0026_5BC7); // COL_ACCENT
        assert!(accent & 0xff > 0xc7 && (accent >> 16) & 0xff > 0x26);
    }

    #[test]
    fn risk_bands() {
        assert_eq!(risk_colors(0).0, risk_colors(24).0);
        assert_ne!(risk_colors(24).0, risk_colors(25).0);
        assert_ne!(risk_colors(49).0, risk_colors(50).0);
        assert_ne!(risk_colors(74).0, risk_colors(75).0);
        assert_eq!(risk_colors(100).0, 0x003E_48E0); // red text unchanged
    }

    #[test]
    fn texts_both_languages() {
        assert_eq!(texts("en").approve, "Approve");
        assert_eq!(texts("fa").approve, "تأیید");
        assert_eq!(texts("xx").approve, "تأیید"); // fa default
    }
}
