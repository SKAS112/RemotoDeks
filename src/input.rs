use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEINPUT, MOUSE_EVENT_FLAGS,
    VIRTUAL_KEY,
};

use crate::journal;
use crate::proto::{Input, BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, SCAN_EXTENDED};

/// Marca que viaja con SendInput. El visor ignora esos eventos si anfitrión y visor
/// están en la misma PC, para no reenviarlos en bucle.
pub const INJECTED_MARK: usize = 0x5244_4B31;

pub fn pack_scan(scan: u16, extended: bool) -> u16 {
    if extended {
        (scan & 0xFF) | SCAN_EXTENDED
    } else {
        scan & 0xFF
    }
}

/// Monitor que ve el visor: esquina en el escritorio virtual y tamaño, en pixeles físicos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Screen {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

pub fn apply_input(input: &Input, screen: &Screen) {
    match input {
        Input::MouseMove { x, y } => {
            if let Some((dx, dy)) = to_absolute(*x, *y, screen, &virtual_desktop()) {
                send_mouse(
                    dx,
                    dy,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                );
            }
        }
        Input::MouseButton { button, down } => {
            if let Some(flag) = button_flag(*button, *down) {
                send_mouse(0, 0, 0, flag);
            }
        }
        Input::Wheel { delta } => inject_wheel(*delta),
        Input::Key { scan, down } => inject_key(*scan, *down),
    }
}

fn button_flag(button: u8, down: bool) -> Option<MOUSE_EVENT_FLAGS> {
    Some(match (button, down) {
        (BUTTON_LEFT, true) => MOUSEEVENTF_LEFTDOWN,
        (BUTTON_LEFT, false) => MOUSEEVENTF_LEFTUP,
        (BUTTON_RIGHT, true) => MOUSEEVENTF_RIGHTDOWN,
        (BUTTON_RIGHT, false) => MOUSEEVENTF_RIGHTUP,
        (BUTTON_MIDDLE, true) => MOUSEEVENTF_MIDDLEDOWN,
        (BUTTON_MIDDLE, false) => MOUSEEVENTF_MIDDLEUP,
        _ => return None,
    })
}

fn inject_wheel(delta: i16) {
    send_mouse(0, 0, delta as i32 as u32, MOUSEEVENTF_WHEEL);
}

fn inject_key(scan: u16, down: bool) {
    let mut flags = KEYEVENTF_SCANCODE;
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    if scan & SCAN_EXTENDED != 0 {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    let mut input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0::default(),
    };
    input.Anonymous.ki = KEYBDINPUT {
        wVk: VIRTUAL_KEY(0),
        wScan: scan & 0xFF,
        dwFlags: flags,
        time: 0,
        dwExtraInfo: INJECTED_MARK,
    };
    if send(&[input], &WARNED_KEYS, "el teclado") {
        KEYS_INJECTED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Teclas que Windows aceptó en esta PC (anfitrión) desde que se abrió el programa.
static KEYS_INJECTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg_attr(not(test), allow(dead_code))]
pub fn keys_injected() -> u64 {
    KEYS_INJECTED.load(Ordering::Relaxed)
}

fn send_mouse(dx: i32, dy: i32, data: u32, flags: MOUSE_EVENT_FLAGS) {
    let mut input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0::default(),
    };
    input.Anonymous.mi = MOUSEINPUT {
        dx,
        dy,
        mouseData: data,
        dwFlags: flags,
        time: 0,
        dwExtraInfo: INJECTED_MARK,
    };
    let _ = send(&[input], &WARNED_MOUSE, "el ratón");
}

/// Si Windows rechaza la entrada se avisa una vez por tipo, con el motivo: el más común es que
/// la ventana del frente sea de administrador (Windows no deja que un programa normal le
/// escriba) o que esté la pantalla de bloqueo.
fn send(inputs: &[INPUT], warned: &AtomicBool, what: &str) -> bool {
    let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent == 0 && !warned.swap(true, Ordering::Relaxed) {
        let reason = windows::core::Error::from_win32();
        journal::error(&format!(
            "Windows no aceptó {what} ({reason}). Suele pasar si la ventana del frente es de \
             administrador o si la PC está en la pantalla de bloqueo"
        ));
    }
    sent as usize == inputs.len()
}

static WARNED_KEYS: AtomicBool = AtomicBool::new(false);
static WARNED_MOUSE: AtomicBool = AtomicBool::new(false);

/// Rectángulo que cubre todos los monitores (puede empezar en negativo).
pub fn virtual_desktop() -> Screen {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };
    unsafe {
        Screen {
            x: GetSystemMetrics(SM_XVIRTUALSCREEN),
            y: GetSystemMetrics(SM_YVIRTUALSCREEN),
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN).max(0) as u32,
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN).max(0) as u32,
        }
    }
}

/// Pasa un pixel del monitor enviado a las coordenadas absolutas de Windows sobre el
/// escritorio virtual (0..=65535 cubre todos los monitores, con `MOUSEEVENTF_VIRTUALDESK`).
pub fn to_absolute(x: i32, y: i32, screen: &Screen, desktop: &Screen) -> Option<(i32, i32)> {
    if screen.width == 0 || screen.height == 0 || desktop.width == 0 || desktop.height == 0 {
        return None;
    }
    let px = screen.x as i64 + x.clamp(0, screen.width as i32 - 1) as i64 - desktop.x as i64;
    let py = screen.y as i64 + y.clamp(0, screen.height as i32 - 1) as i64 - desktop.y as i64;
    let px = px.clamp(0, desktop.width as i64 - 1);
    let py = py.clamp(0, desktop.height as i64 - 1);
    let dx = (px * 65535 / (desktop.width as i64 - 1).max(1)) as i32;
    let dy = (py * 65535 / (desktop.height as i64 - 1).max(1)) as i32;
    Some((dx, dy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_mouse_covers_the_monitor() {
        let only = Screen {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        };
        assert_eq!(to_absolute(0, 0, &only, &only), Some((0, 0)));
        assert_eq!(to_absolute(1919, 1079, &only, &only), Some((65535, 65535)));
    }

    #[test]
    fn second_monitor_lands_on_the_right_half() {
        // Dos monitores 1920x1080 lado a lado: el segundo empieza en x=1920.
        let desktop = Screen {
            x: 0,
            y: 0,
            width: 3840,
            height: 1080,
        };
        let second = Screen {
            x: 1920,
            y: 0,
            width: 1920,
            height: 1080,
        };
        let (dx, _) = to_absolute(0, 0, &second, &desktop).unwrap();
        assert!((32700..=32800).contains(&dx), "dx = {dx}");
        assert_eq!(to_absolute(1919, 0, &second, &desktop).unwrap().0, 65535);
        // Monitor a la izquierda del principal (coordenadas negativas).
        let left_desktop = Screen {
            x: -1280,
            y: 0,
            width: 3200,
            height: 1080,
        };
        let left = Screen {
            x: -1280,
            y: 0,
            width: 1280,
            height: 1024,
        };
        assert_eq!(to_absolute(0, 0, &left, &left_desktop), Some((0, 0)));
    }

    #[test]
    fn packs_the_extended_scan_bit() {
        assert_eq!(pack_scan(0x1C, false), 0x1C);
        assert_eq!(pack_scan(0x1C, true), 0x1C | SCAN_EXTENDED);
    }
}
