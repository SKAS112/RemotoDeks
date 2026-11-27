//! Teclado del visor con un hook de bajo nivel (`WH_KEYBOARD_LL`).
//!
//! El hook existe SOLO durante una sesión de visor (`begin_session` / `end_session`): fuera de
//! ella esta PC no vigila el teclado. Mientras la ventana de RemotoDeks está al frente, cada
//! tecla se manda a la PC remota y no llega a esta: así Win, Alt+Tab o Ctrl+Esc actúan allá,
//! no aquí. Al perder el foco el hook deja pasar todo de nuevo.
//!
//! Atajos que siempre se quedan en esta PC (Ctrl+Alt+Mayús + tecla):
//!   Q salir de la sesión · W pantalla completa · ← → cambiar de pantalla remota

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;
use std::thread;

use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId,
    PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, HC_ACTION,
    KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_UP, MSG, WH_KEYBOARD_LL, WM_QUIT,
};

use crate::input::{pack_scan, INJECTED_MARK};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hotkey {
    Quit,
    Fullscreen,
    PrevMonitor,
    NextMonitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Key { scan: u16, down: bool },
    Hotkey(Hotkey),
}

/// La ventana lo pone en true en cada cuadro si hay sesión y la ventana tiene el foco.
static CAPTURE: AtomicBool = AtomicBool::new(false);
static SINK: Mutex<Option<Sender<KeyEvent>>> = Mutex::new(None);
type Wake = Box<dyn Fn() + Send + Sync>;
static WAKE: Mutex<Option<Wake>> = Mutex::new(None);
/// Hilo del hook activo (0 = no hay hook). El hook existe SOLO mientras hay una sesión de visor:
/// fuera de ella esta PC no vigila el teclado en absoluto (los antivirus y sistemas de
/// detección tratan un hook de teclado permanente como posible keylogger).
static HOOK_THREAD: AtomicU32 = AtomicU32::new(0);
/// Instalar y quitar el hook va de uno en uno (si no, podrían quedar dos y duplicar teclas).
static HOOK_LOCK: Mutex<()> = Mutex::new(());
/// Hilo del hook, para esperar a que termine al quitarlo.
static HOOK_JOIN: Mutex<Option<thread::JoinHandle<()>>> = Mutex::new(None);
/// Diagnóstico: eventos que vio el hook y teclas que mandó a la otra PC.
static SEEN: AtomicU64 = AtomicU64::new(0);
static FORWARDED: AtomicU64 = AtomicU64::new(0);
/// Diagnóstico: eventos que vio el hook con una ventana de RemotoDeks al frente. Si las teclas
/// se escapan y esto no sube, Windows no está llamando al hook con nuestra ventana al frente.
static SEEN_OURS: AtomicU64 = AtomicU64::new(0);

/// Teclas que bajaron mientras capturábamos (por código virtual). Si una tecla sube sin
/// haber bajado aquí, se deja pasar a esta PC: si no, Windows creería que sigue apretada.
static SEEN_DOWN: Mutex<[bool; 256]> = Mutex::new([false; 256]);
static MODS: Mutex<Mods> = Mutex::new(Mods {
    ctrl: false,
    alt: false,
    shift: false,
});

struct Mods {
    ctrl: bool,
    alt: bool,
    shift: bool,
}

pub fn set_capture(on: bool) {
    CAPTURE.store(on, Ordering::Release);
}

/// Prepara por dónde llegan las teclas. NO instala ningún hook: eso pasa solo al empezar una
/// sesión (`begin_session`). `wake` despierta a la ventana para que atienda un atajo.
pub fn start(wake: impl Fn() + Send + Sync + 'static) -> Receiver<KeyEvent> {
    let (tx, rx) = mpsc::channel();
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    *WAKE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(wake));
    rx
}

/// winit (la librería de ventanas de eframe) registra el teclado para «raw input» al arrancar.
/// Con eso, Windows NO llama al hook de teclado de este proceso mientras su ventana tiene el
/// foco: justo cuando hace falta, las teclas se quedaban en esta PC («vistas 0» en el registro).
/// winit solo usa ese registro para `DeviceEvent::Key`, que egui no usa; las cajas de texto
/// reciben las teclas por `WM_KEYDOWN`. Se quita SOLO el teclado; el ratón sigue registrado.
/// Devuelve si Windows aceptó quitarlo.
pub fn release_raw_keyboard() -> bool {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Input::{RegisterRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE};
    let device = RAWINPUTDEVICE {
        usUsagePage: 0x01, // escritorio genérico
        usUsage: 0x06,     // teclado
        dwFlags: RIDEV_REMOVE,
        hwndTarget: HWND::default(), // RIDEV_REMOVE exige que vaya vacío
    };
    unsafe {
        RegisterRawInputDevices(&[device], std::mem::size_of::<RAWINPUTDEVICE>() as u32).is_ok()
    }
}

/// Si el teclado está registrado en raw input en este proceso: (ventana destino, flags).
/// `None` si no lo está (lo que hace falta para que el hook funcione con nuestra ventana al frente).
pub fn raw_keyboard_registration() -> Option<(isize, u32)> {
    use windows::Win32::UI::Input::{GetRegisteredRawInputDevices, RAWINPUTDEVICE};
    let size = std::mem::size_of::<RAWINPUTDEVICE>() as u32;
    let mut count = 0u32;
    unsafe { GetRegisteredRawInputDevices(None, &mut count, size) };
    if count == 0 {
        return None;
    }
    // Se deja margen por si alguien registra otro dispositivo entre las dos llamadas.
    let mut list = vec![RAWINPUTDEVICE::default(); count as usize + 4];
    let mut room = list.len() as u32;
    let got = unsafe { GetRegisteredRawInputDevices(Some(list.as_mut_ptr()), &mut room, size) };
    if got == u32::MAX {
        return None;
    }
    list.truncate(got as usize);
    list.iter()
        .find(|d| d.usUsagePage == 0x01 && d.usUsage == 0x06)
        .map(|d| (d.hwndTarget.0 as isize, d.dwFlags.0))
}

/// Una línea para el registro con todo lo que decide si el teclado llega a la otra PC:
/// raw input de teclado en este proceso, quién está al frente, si hay hook y cuántos eventos vio.
pub fn diagnostics() -> String {
    let raw = match raw_keyboard_registration() {
        None => "raw input de teclado: no registrado (bien)".to_string(),
        Some((window, flags)) => format!(
            "raw input de teclado: REGISTRADO (ventana {window:#x}, flags {flags:#x}): con RemotoDeks al frente Windows no llama al gancho"
        ),
    };
    let front = unsafe {
        let window = GetForegroundWindow();
        if window.is_invalid() {
            "ninguna".to_string()
        } else {
            let mut pid = 0u32;
            GetWindowThreadProcessId(window, Some(&mut pid));
            if pid == GetCurrentProcessId() {
                format!("RemotoDeks ({:#x})", window.0 as isize)
            } else {
                format!("otro programa (pid {pid})")
            }
        }
    };
    let hook = match HOOK_THREAD.load(Ordering::Acquire) {
        0 => "NO instalado".to_string(),
        thread => format!("instalado (hilo {thread})"),
    };
    format!(
        "{raw} · ventana al frente: {front} · gancho: {hook} · captura {} · eventos vistos {} (con RemotoDeks al frente {}), enviados {}",
        if CAPTURE.load(Ordering::Acquire) { "sí" } else { "no" },
        SEEN.load(Ordering::Relaxed),
        SEEN_OURS.load(Ordering::Relaxed),
        FORWARDED.load(Ordering::Relaxed),
    )
}

/// Empieza una sesión de visor: instala el hook (si no estaba ya).
pub fn begin_session() {
    // Por si algo volvió a registrar el teclado en raw input desde el arranque.
    release_raw_keyboard();
    let _guard = HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if HOOK_THREAD.load(Ordering::Acquire) == 0 {
        install();
    }
}

/// Termina la sesión: deja de capturar y quita el hook. Esta PC vuelve a no vigilar el teclado.
pub fn end_session() {
    let _guard = HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_capture(false);
    stop();
}

/// ¿Hay un hook de teclado instalado ahora mismo?
#[cfg_attr(not(test), allow(dead_code))]
pub fn hook_active() -> bool {
    HOOK_THREAD.load(Ordering::Acquire) != 0
}

/// Windows QUITA SIN AVISAR un hook de teclado de bajo nivel si alguna vez tarda en contestar
/// (p. ej. con la PC muy cargada). Desde entonces las teclas se quedan en esta PC. La ventana
/// lo detecta (le llegan teclas mientras debería estar capturando) y llama a esto: se cierra el
/// hilo viejo y se instala un hook nuevo.
pub fn reinstall() {
    // Por si algo volvió a registrar el teclado en raw input durante la sesión.
    if raw_keyboard_registration().is_some() {
        release_raw_keyboard();
    }
    let _guard = HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    stop();
    install();
}

/// Cierra el hilo del hook (que quita el hook al salir) y espera a que termine: al volver, ya
/// no hay ningún hook vigilando el teclado.
fn stop() {
    let old = HOOK_THREAD.swap(0, Ordering::AcqRel);
    if old != 0 {
        unsafe {
            let _ = PostThreadMessageW(old, WM_QUIT, WPARAM(0), LPARAM(0));
        }
    }
    if let Some(handle) = HOOK_JOIN.lock().unwrap_or_else(|e| e.into_inner()).take() {
        if old != 0 {
            let _ = handle.join();
        }
    }
    *SEEN_DOWN.lock().unwrap_or_else(|e| e.into_inner()) = [false; 256];
}

/// Instala el hook en un hilo propio con su cola de mensajes, y espera a que esté puesto (como
/// mucho 2 s): así, al volver, el hook ya captura y se puede cerrar de forma fiable.
fn install() {
    use windows::Win32::UI::WindowsAndMessaging::{PeekMessageW, PM_NOREMOVE, WM_USER};
    let (ready_tx, ready_rx) = mpsc::channel::<bool>();
    let spawned = thread::Builder::new()
        .name("teclado".into())
        .spawn(move || unsafe {
            // Crear la cola de mensajes ANTES de publicar el hilo: si no, la orden de cerrar
            // (PostThreadMessage) podría perderse.
            let mut msg = MSG::default();
            let _ = PeekMessageW(&mut msg, None, WM_USER, WM_USER, PM_NOREMOVE);
            let module = GetModuleHandleW(None).ok().map(Into::into);
            match SetWindowsHookExW(WH_KEYBOARD_LL, Some(hook), module, 0) {
                Ok(handle) => {
                    HOOK_THREAD.store(GetCurrentThreadId(), Ordering::Release);
                    let _ = ready_tx.send(true);
                    while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    let _ = UnhookWindowsHookEx(handle);
                }
                Err(error) => {
                    crate::journal::error(&format!(
                        "no pude capturar el teclado ({error}); las teclas especiales actuarán en esta PC"
                    ));
                    let _ = ready_tx.send(false);
                }
            }
        });
    if let Ok(handle) = spawned {
        let _ = ready_rx.recv_timeout(std::time::Duration::from_secs(2));
        *HOOK_JOIN.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }
}

/// (eventos que vio el hook, teclas enviadas a la otra PC) desde que se abrió el programa.
pub fn stats() -> (u64, u64) {
    (SEEN.load(Ordering::Relaxed), FORWARDED.load(Ordering::Relaxed))
}

/// Solo pruebas: hace como si la ventana de RemotoDeks estuviera al frente y captura ÚNICAMENTE
/// esta tecla (código virtual); todas las demás pasan normal a esta PC, para no quitarle el
/// teclado a quien la esté usando mientras corre la prueba.
#[cfg(test)]
static TEST_ONLY_VK: AtomicU32 = AtomicU32::new(0);
/// Solo pruebas: anota y se traga las teclas que pone el propio RemotoDeks (vk, scan, soltada).
#[cfg(test)]
static TEST_SWALLOW_INJECTED: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static TEST_OBSERVED: Mutex<Vec<(u32, u32, bool)>> = Mutex::new(Vec::new());

fn foreground_is_ours() -> bool {
    #[cfg(test)]
    if TEST_ONLY_VK.load(Ordering::Acquire) != 0 {
        return true;
    }
    unsafe {
        let window = GetForegroundWindow();
        if window.is_invalid() {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(window, Some(&mut pid));
        pid == GetCurrentProcessId()
    }
}

fn emit(event: KeyEvent) {
    if let Some(sink) = SINK.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = sink.send(event);
    }
}

const VK_LEFT: u32 = 0x25;
const VK_RIGHT: u32 = 0x27;
const VK_Q: u32 = 0x51;
const VK_W: u32 = 0x57;

/// Scancode (y si es tecla extendida) de una tecla. Si llegó sin scancode, se calcula a partir
/// del código virtual con la distribución de teclado de esta PC. `None` si no tiene ninguno.
fn scan_for(vk: u32, scan: u32, extended: bool) -> Option<(u16, bool)> {
    let scan = (scan & 0xFF) as u16;
    if scan != 0 {
        return Some((scan, extended));
    }
    use windows::Win32::UI::Input::KeyboardAndMouse::{MapVirtualKeyW, MAPVK_VK_TO_VSC_EX};
    let mapped = unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC_EX) };
    let scan = (mapped & 0xFF) as u16;
    (scan != 0).then_some((scan, extended || mapped & 0xFF00 == 0xE000))
}

/// Debe volver rápido: Windows quita el hook si tarda. Por eso solo encola; otro hilo envía.
unsafe extern "system" fn hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code != HC_ACTION as i32 || lparam.0 == 0 {
        return CallNextHookEx(None, code, wparam, lparam);
    }
    SEEN.fetch_add(1, Ordering::Relaxed);
    let info = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
    // Teclas que nosotros mismos inyectamos (anfitrión y visor en la misma PC).
    if info.dwExtraInfo == INJECTED_MARK {
        #[cfg(test)]
        if TEST_SWALLOW_INJECTED.load(Ordering::Acquire) {
            // Prueba: se anota la tecla tal como Windows se la daría a los programas y se
            // traga, para que no se escriba nada en la PC de quien corre la prueba.
            TEST_OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).push((
                info.vkCode,
                info.scanCode,
                info.flags.0 & LLKHF_UP.0 != 0,
            ));
            return LRESULT(1);
        }
        return CallNextHookEx(None, code, wparam, lparam);
    }
    #[cfg(test)]
    {
        let only = TEST_ONLY_VK.load(Ordering::Acquire);
        if only != 0 && info.vkCode != only {
            return CallNextHookEx(None, code, wparam, lparam);
        }
    }
    let up = info.flags.0 & LLKHF_UP.0 != 0;
    let vk = (info.vkCode & 0xFF) as usize;

    {
        let mut mods = MODS.lock().unwrap_or_else(|e| e.into_inner());
        match info.vkCode {
            0x10 | 0xA0 | 0xA1 => mods.shift = !up,
            0x11 | 0xA2 | 0xA3 => mods.ctrl = !up,
            0x12 | 0xA4 | 0xA5 => mods.alt = !up,
            _ => {}
        }
    }

    let ours = foreground_is_ours();
    if ours {
        SEEN_OURS.fetch_add(1, Ordering::Relaxed);
    }
    if !CAPTURE.load(Ordering::Acquire) || !ours {
        SEEN_DOWN.lock().unwrap_or_else(|e| e.into_inner())[vk] = false;
        return CallNextHookEx(None, code, wparam, lparam);
    }

    let combo = {
        let mods = MODS.lock().unwrap_or_else(|e| e.into_inner());
        mods.ctrl && mods.alt && mods.shift
    };
    if combo && !up {
        let hotkey = match info.vkCode {
            VK_Q => Some(Hotkey::Quit),
            VK_W => Some(Hotkey::Fullscreen),
            VK_LEFT => Some(Hotkey::PrevMonitor),
            VK_RIGHT => Some(Hotkey::NextMonitor),
            _ => None,
        };
        if let Some(hotkey) = hotkey {
            emit(KeyEvent::Hotkey(hotkey));
            if let Some(wake) = WAKE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                wake();
            }
            return LRESULT(1);
        }
    }

    // La otra PC escribe por scancode. Algunos teclados, programas de macros o teclados en
    // pantalla mandan la tecla sin scancode: enviar un 0 no escribiría nada allá.
    let Some((scan, extended)) = scan_for(
        info.vkCode,
        info.scanCode,
        info.flags.0 & LLKHF_EXTENDED.0 != 0,
    ) else {
        // Tecla sin equivalente físico (p. ej. algunas multimedia): se queda en esta PC.
        return CallNextHookEx(None, code, wparam, lparam);
    };

    let mut seen = SEEN_DOWN.lock().unwrap_or_else(|e| e.into_inner());
    if up && !seen[vk] {
        // Bajó antes de capturar: esta PC tiene que ver la subida.
        return CallNextHookEx(None, code, wparam, lparam);
    }
    seen[vk] = !up;
    drop(seen);

    FORWARDED.fetch_add(1, Ordering::Relaxed);
    emit(KeyEvent::Key {
        scan: pack_scan(scan, extended),
        down: !up,
    });
    LRESULT(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
        VIRTUAL_KEY,
    };

    /// F24: existe en Windows pero ningún teclado la tiene y ningún programa la usa. Aunque se
    /// escapara del hook, no haría nada en la PC de quien corre la prueba.
    const VK_F24: u32 = 0x87;
    const SCAN_F24: u16 = 0x76;

    /// Pulsa (o suelta) F24 de verdad, como un teclado. `mark` = `INJECTED_MARK` simula una
    /// tecla puesta por el propio RemotoDeks.
    fn press(up: bool, mark: usize) {
        let mut input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0::default(),
        };
        input.Anonymous.ki = KEYBDINPUT {
            wVk: VIRTUAL_KEY(VK_F24 as u16),
            wScan: SCAN_F24,
            dwFlags: if up { KEYEVENTF_KEYUP } else { KEYBD_EVENT_FLAGS(0) },
            time: 0,
            dwExtraInfo: mark,
        };
        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        assert_eq!(sent, 1, "Windows no aceptó la tecla de prueba");
    }

    fn collect(rx: &Receiver<KeyEvent>, want: usize, wait: Duration) -> Vec<KeyEvent> {
        let deadline = Instant::now() + wait;
        let mut got = Vec::new();
        while got.len() < want {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            if let Ok(event) = rx.recv_timeout(left) {
                got.push(event);
            }
        }
        // Algo de más (teclas duplicadas) también es un fallo: se espera un momento.
        while let Ok(event) = rx.recv_timeout(Duration::from_millis(300)) {
            got.push(event);
        }
        got
    }

    /// Lo que pasa en el visor cuando escribes: el hook de Windows recibe la tecla, la manda a
    /// la otra PC (canal) y NO la deja llegar a esta. Después de reinstalar el hook (lo que hace
    /// la ventana si Windows lo quitó) sigue funcionando y sin duplicar teclas. Las teclas que
    /// pone el propio RemotoDeks no se reenvían (sin bucles).
    /// El hook es uno por proceso: las pruebas que lo usan van de una en una.
    static KB_SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn the_keyboard_hook_forwards_keys_and_survives_a_reinstall() {
        let _serial = KB_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                end_session();
                TEST_ONLY_VK.store(0, Ordering::Release);
            }
        }
        let rx = start(|| {});
        let _restore = Restore;
        begin_session();
        TEST_ONLY_VK.store(VK_F24, Ordering::Release);
        set_capture(true);
        thread::sleep(Duration::from_millis(400)); // que el hilo instale el hook

        let expected = vec![
            KeyEvent::Key { scan: SCAN_F24, down: true },
            KeyEvent::Key { scan: SCAN_F24, down: false },
        ];
        let before = stats().1;
        press(false, 0);
        press(true, 0);
        assert_eq!(collect(&rx, 2, Duration::from_secs(3)), expected, "el hook no reenvió la tecla");
        assert!(stats().1 >= before + 2);

        // Reinstalar (como cuando Windows quita el hook): sigue funcionando, sin duplicados.
        reinstall();
        thread::sleep(Duration::from_millis(400));
        press(false, 0);
        press(true, 0);
        assert_eq!(
            collect(&rx, 2, Duration::from_secs(3)),
            expected,
            "tras reinstalar el hook falló o duplicó teclas"
        );

        // Las teclas que inyecta el propio RemotoDeks no se reenvían.
        press(false, crate::input::INJECTED_MARK);
        press(true, crate::input::INJECTED_MARK);
        assert_eq!(collect(&rx, 0, Duration::from_millis(500)), vec![], "reenvió una tecla propia");

        // Una tecla que llega SIN scancode (teclados en pantalla, macros): se calcula, no se
        // manda un 0 que allá no escribiría nada.
        press_vk_only(false);
        press_vk_only(true);
        assert_eq!(
            collect(&rx, 2, Duration::from_secs(3)),
            expected,
            "una tecla sin scancode no se tradujo"
        );

        // Sin captura, la tecla se queda en esta PC y no se reenvía.
        set_capture(false);
        press(false, 0);
        press(true, 0);
        assert_eq!(collect(&rx, 0, Duration::from_millis(500)), vec![], "reenvió sin captura");
    }

    /// Fuera de una sesión NO hay hook de teclado: esta PC no vigila lo que se escribe (los
    /// antivirus tratan un hook permanente como posible keylogger). Empezar dos veces no instala
    /// dos hooks (no duplica teclas), y al terminar el hook desaparece de verdad.
    /// Sin hook, la F24 de prueba llega a la ventana del frente: no hace nada en ningún programa.
    #[test]
    fn there_is_no_keyboard_hook_outside_a_session() {
        let _serial = KB_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                end_session();
                TEST_ONLY_VK.store(0, Ordering::Release);
            }
        }
        let rx = start(|| {});
        let _restore = Restore;
        end_session();
        assert!(!hook_active(), "hay un hook de teclado sin sesión");

        // Ni con la captura encendida se reenvía nada: no hay hook.
        TEST_ONLY_VK.store(VK_F24, Ordering::Release);
        set_capture(true);
        press(false, 0);
        press(true, 0);
        assert_eq!(collect(&rx, 0, Duration::from_millis(500)), vec![], "reenvió sin hook");

        // Con sesión, sí; empezarla dos veces no duplica teclas.
        begin_session();
        begin_session();
        assert!(hook_active());
        set_capture(true);
        press(false, 0);
        press(true, 0);
        assert_eq!(
            collect(&rx, 2, Duration::from_secs(3)),
            vec![
                KeyEvent::Key { scan: SCAN_F24, down: true },
                KeyEvent::Key { scan: SCAN_F24, down: false },
            ],
            "con sesión no reenvió, o duplicó teclas"
        );

        // Al terminar, el hook desaparece de verdad.
        end_session();
        assert!(!hook_active(), "el hook siguió tras terminar la sesión");
        set_capture(true);
        press(false, 0);
        press(true, 0);
        assert_eq!(collect(&rx, 0, Duration::from_millis(500)), vec![], "reenvió tras terminar");
    }

    /// Lo que hace winit al arrancar (teclado y ratón en raw input) desactiva el hook de teclado
    /// cuando la ventana de RemotoDeks tiene el foco. Se comprueba que `release_raw_keyboard`
    /// quita SOLO el teclado y deja el ratón como estaba.
    #[test]
    fn releasing_raw_input_removes_only_the_keyboard() {
        use windows::core::w;
        use windows::Win32::UI::Input::{
            GetRegisteredRawInputDevices, RegisterRawInputDevices, RAWINPUTDEVICE, RIDEV_DEVNOTIFY,
            RIDEV_REMOVE,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, HWND_MESSAGE, WINDOW_EX_STYLE, WINDOW_STYLE,
        };
        let _serial = KB_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let size = std::mem::size_of::<RAWINPUTDEVICE>() as u32;
        let registered = || -> Vec<u16> {
            let mut count = 0u32;
            unsafe { GetRegisteredRawInputDevices(None, &mut count, size) };
            let mut list = vec![RAWINPUTDEVICE::default(); count as usize];
            if count > 0 {
                unsafe { GetRegisteredRawInputDevices(Some(list.as_mut_ptr()), &mut count, size) };
            }
            list.iter().filter(|d| d.usUsagePage == 0x01).map(|d| d.usUsage).collect()
        };
        // Una ventana invisible "solo mensajes", como la que usa winit.
        let window = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!(""),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                None,
                None,
            )
        }
        .expect("no pude crear la ventana de prueba");
        let devices = [
            RAWINPUTDEVICE { usUsagePage: 0x01, usUsage: 0x02, dwFlags: RIDEV_DEVNOTIFY, hwndTarget: window },
            RAWINPUTDEVICE { usUsagePage: 0x01, usUsage: 0x06, dwFlags: RIDEV_DEVNOTIFY, hwndTarget: window },
        ];
        unsafe { RegisterRawInputDevices(&devices, size) }.expect("no pude registrar como winit");
        assert!(registered().contains(&0x06), "el teclado no quedó registrado (como hace winit)");

        assert!(release_raw_keyboard(), "Windows no dejó quitar el teclado");
        let after = registered();
        assert!(!after.contains(&0x06), "el teclado sigue en raw input: el hook no funcionaría");
        assert!(after.contains(&0x02), "se quitó también el ratón");

        // Limpieza: quitar el ratón y la ventana.
        let mouse = RAWINPUTDEVICE {
            usUsagePage: 0x01,
            usUsage: 0x02,
            dwFlags: RIDEV_REMOVE,
            hwndTarget: Default::default(),
        };
        unsafe {
            let _ = RegisterRawInputDevices(&[mouse], size);
            let _ = DestroyWindow(window);
        }
    }

    /// Lo mismo, pero con la winit REAL (misma versión que usa eframe) en vez de imitarla: al
    /// crear el bucle de eventos registra el teclado en raw input (por eso `App::new`, que corre
    /// después, lo quita); y una vez quitado, ni crear ventanas nuevas (como el reintento con
    /// OpenGL) ni atender mensajes lo vuelven a registrar. Ventanas invisibles, fuera de la
    /// pantalla y sin activar: no se roba el foco. El diagnóstico del registro lo cuenta bien.
    #[test]
    fn a_real_winit_event_loop_registers_the_keyboard_only_once() {
        use winit::application::ApplicationHandler;
        use winit::event_loop::{ActiveEventLoop, EventLoop};
        use winit::platform::pump_events::EventLoopExtPumpEvents;
        use winit::platform::windows::EventLoopBuilderExtWindows;
        use winit::window::{Window, WindowId};
        let _serial = KB_SERIAL.lock().unwrap_or_else(|e| e.into_inner());

        struct Probe {
            windows: Vec<Window>,
            want: usize,
        }
        impl Probe {
            fn grow(&mut self, event_loop: &ActiveEventLoop) {
                while self.windows.len() < self.want {
                    let attributes = Window::default_attributes()
                        .with_visible(false)
                        .with_active(false)
                        .with_position(winit::dpi::PhysicalPosition::new(-4000, 60));
                    self.windows.push(event_loop.create_window(attributes).expect("ventana de prueba"));
                }
            }
        }
        impl ApplicationHandler for Probe {
            fn resumed(&mut self, event_loop: &ActiveEventLoop) {
                self.grow(event_loop);
            }
            fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
                self.grow(event_loop);
            }
            fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: winit::event::WindowEvent) {}
        }
        let pump = |event_loop: &mut EventLoop<()>, probe: &mut Probe| {
            let until = Instant::now() + Duration::from_millis(400);
            while Instant::now() < until {
                let _ = event_loop.pump_app_events(Some(Duration::from_millis(20)), probe);
            }
        };

        release_raw_keyboard();
        assert_eq!(raw_keyboard_registration(), None, "quedó un registro de otra prueba");
        let mut builder = EventLoop::builder();
        // Sin cambiar el modo de DPI del proceso: otras pruebas miden la pantalla a la vez.
        builder.with_any_thread(true).with_dpi_aware(false);
        let mut event_loop = builder.build().expect("no pude crear el bucle de eventos de winit");
        assert!(
            raw_keyboard_registration().is_some(),
            "winit ya no registra el teclado al arrancar: revisar `release_raw_keyboard`"
        );
        assert!(diagnostics().contains("REGISTRADO"), "{}", diagnostics());

        let mut probe = Probe { windows: Vec::new(), want: 1 };
        pump(&mut event_loop, &mut probe);
        assert_eq!(probe.windows.len(), 1, "no se creó la ventana de prueba");

        // Lo que hace `App::new` (y cada `begin_session`).
        assert!(release_raw_keyboard(), "Windows no dejó quitar el teclado");
        assert_eq!(raw_keyboard_registration(), None);

        // Otra ventana (como el reintento con OpenGL) y más mensajes: sigue quitado.
        probe.want = 2;
        pump(&mut event_loop, &mut probe);
        assert_eq!(probe.windows.len(), 2);
        assert_eq!(
            raw_keyboard_registration(),
            None,
            "winit volvió a registrar el teclado: el gancho dejaría de recibir teclas"
        );
        assert!(diagnostics().contains("no registrado"), "{}", diagnostics());

        probe.windows.clear();
        pump(&mut event_loop, &mut probe);
        drop(event_loop);
        // Limpieza: quitar también el ratón que registró winit.
        use windows::Win32::UI::Input::{RegisterRawInputDevices, RAWINPUTDEVICE, RIDEV_REMOVE};
        let mouse = RAWINPUTDEVICE { usUsagePage: 0x01, usUsage: 0x02, dwFlags: RIDEV_REMOVE, hwndTarget: Default::default() };
        unsafe {
            let _ = RegisterRawInputDevices(&[mouse], std::mem::size_of::<RAWINPUTDEVICE>() as u32);
        }
    }

    /// F24 sin scancode, como la mandan algunos teclados en pantalla o programas de macros.
    fn press_vk_only(up: bool) {
        let mut input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0::default(),
        };
        input.Anonymous.ki = KEYBDINPUT {
            wVk: VIRTUAL_KEY(VK_F24 as u16),
            wScan: 0,
            dwFlags: if up { KEYEVENTF_KEYUP } else { KEYBD_EVENT_FLAGS(0) },
            time: 0,
            dwExtraInfo: 0,
        };
        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        assert_eq!(sent, 1, "Windows no aceptó la tecla de prueba");
    }

    /// CÓMO SE INGRESAN las teclas en la PC compartida: el anfitrión escribe por scancode y
    /// Windows decide qué tecla es. Aquí se ve la tecla exactamente como Windows se la daría al
    /// programa del frente (código virtual), para «hola», Intro, espacio, flecha y Mayús. El
    /// hook se las traga: no se escribe nada en la PC de quien corre la prueba.
    #[test]
    fn keys_typed_on_the_host_reach_programs_as_the_right_keys() {
        use crate::input::{apply_input, Screen};
        use crate::proto::{Input, SCAN_EXTENDED};
        let _serial = KB_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                TEST_SWALLOW_INJECTED.store(false, Ordering::Release);
                end_session();
            }
        }
        let _rx = start(|| {});
        let _restore = Restore;
        begin_session();
        thread::sleep(Duration::from_millis(400));
        TEST_OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        TEST_SWALLOW_INJECTED.store(true, Ordering::Release);

        // (scancode que manda el visor, tecla que debe ver el programa)
        let keys: [(u16, u32, &str); 8] = [
            (0x23, 0x48, "H"),
            (0x18, 0x4F, "O"),
            (0x26, 0x4C, "L"),
            (0x1E, 0x41, "A"),
            (0x1C, 0x0D, "Intro"),
            (0x39, 0x20, "espacio"),
            (0x4B | SCAN_EXTENDED, 0x25, "flecha izquierda"),
            (0x2A, 0xA0, "Mayús izquierda"),
        ];
        let screen = Screen { x: 0, y: 0, width: 1, height: 1 };
        for (scan, _, _) in keys {
            apply_input(&Input::Key { scan, down: true }, &screen);
            apply_input(&Input::Key { scan, down: false }, &screen);
        }
        let ours = |list: &Vec<(u32, u32, bool)>| -> Vec<(u32, u32, bool)> {
            // Otra prueba puede estar escribiendo F24 a la vez: no cuenta.
            list.iter().copied().filter(|(vk, _, _)| *vk != VK_F24).collect()
        };
        let started = Instant::now();
        while ours(&TEST_OBSERVED.lock().unwrap_or_else(|e| e.into_inner())).len() < keys.len() * 2
            && started.elapsed() < Duration::from_secs(3)
        {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(200));
        TEST_SWALLOW_INJECTED.store(false, Ordering::Release);
        let seen = ours(&TEST_OBSERVED.lock().unwrap_or_else(|e| e.into_inner()));
        let mut expected = Vec::new();
        for (scan, vk, _) in keys {
            expected.push((vk, (scan & 0xFF) as u32, false));
            expected.push((vk, (scan & 0xFF) as u32, true));
        }
        let names: Vec<&str> = keys.iter().map(|k| k.2).collect();
        assert_eq!(seen, expected, "teclas que vio Windows al escribir {names:?}");
    }
}
