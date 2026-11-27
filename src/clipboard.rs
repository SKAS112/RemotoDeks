//! Portapapeles de TEXTO compartido durante una sesión.
//!
//! Solo texto (CF_UNICODETEXT), nunca archivos ni imágenes, y como mucho `MAX_CLIPBOARD`
//! bytes. Lo enciende la persona frente al anfitrión; apagado no viaja nada en ningún sentido.
//! Cada lado revisa su portapapeles cada poco (número de secuencia de Windows) y manda el texto
//! nuevo. Lo que llega del otro lado se escribe aquí y se recuerda, para no devolverlo en eco.
//! Al encender NO se envía lo que ya estaba copiado (podría ser una contraseña de antes): solo
//! lo que se copie desde ese momento.

use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
    IsClipboardFormatAvailable, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};

use crate::proto::MAX_CLIPBOARD;

const CF_UNICODETEXT: u32 = 13;

/// Número que Windows sube cada vez que cambia el portapapeles.
pub fn sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

/// Abre el portapapeles; si otro programa lo tiene abierto, reintenta un momento.
fn open() -> bool {
    for _ in 0..10 {
        if unsafe { OpenClipboard(None) }.is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    false
}

struct Opened;

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = unsafe { CloseClipboard() };
    }
}

/// Texto del portapapeles, si hay. `Err(largo)` si es más grande que el límite (no se lee entero).
pub fn read_text() -> Option<Result<String, usize>> {
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() || !open() {
            return None;
        }
        let _opened = Opened;
        let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
        let global = HGLOBAL(handle.0);
        let bytes = GlobalSize(global);
        // UTF-16 ocupa como mucho 3 bytes de UTF-8 por cada 2 bytes; con margen, se corta antes
        // de copiar algo absurdo.
        if bytes / 2 > MAX_CLIPBOARD {
            return Some(Err(bytes / 2));
        }
        let ptr = GlobalLock(global) as *const u16;
        if ptr.is_null() {
            return None;
        }
        let units = std::slice::from_raw_parts(ptr, bytes / 2);
        let end = units.iter().position(|u| *u == 0).unwrap_or(units.len());
        let text = String::from_utf16_lossy(&units[..end]);
        let _ = GlobalUnlock(global);
        if text.len() > MAX_CLIPBOARD {
            return Some(Err(text.len()));
        }
        Some(Ok(text))
    }
}

/// Deja `text` en el portapapeles de esta PC.
pub fn write_text(text: &str) -> bool {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    unsafe {
        if !open() {
            return false;
        }
        let _opened = Opened;
        if EmptyClipboard().is_err() {
            return false;
        }
        let Ok(global) = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2) else {
            return false;
        };
        let ptr = GlobalLock(global) as *mut u16;
        if ptr.is_null() {
            // Sin bloquear no pasa a Windows: la memoria sigue siendo nuestra.
            let _ = windows::Win32::Foundation::GlobalFree(Some(global));
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(global);
        // Si SetClipboardData acepta, la memoria pasa a ser de Windows; si no, es nuestra.
        if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(global.0))).is_ok() {
            true
        } else {
            let _ = windows::Win32::Foundation::GlobalFree(Some(global));
            false
        }
    }
}

fn hash(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// Qué hay que mandar al otro lado, sin ecos.
pub struct ClipSync {
    last_seq: u32,
    /// Lo último que vino del otro lado (o que se mandó): no se reenvía.
    last_text: Option<u64>,
    warned_big: bool,
}

/// Lo que encontró `poll`.
#[derive(Debug, PartialEq, Eq)]
pub enum Polled {
    Nothing,
    Send(String),
    /// Copiaron algo más grande que el límite: no se envía.
    TooBig(usize),
}

impl ClipSync {
    /// Empieza a vigilar desde AHORA: lo que ya estaba copiado no se envía.
    pub fn start() -> Self {
        Self::starting_at(sequence())
    }

    fn starting_at(seq: u32) -> Self {
        Self {
            last_seq: seq,
            last_text: None,
            warned_big: false,
        }
    }

    pub fn poll(&mut self) -> Polled {
        self.poll_with(sequence(), read_text)
    }

    fn poll_with(
        &mut self,
        seq: u32,
        read: impl FnOnce() -> Option<Result<String, usize>>,
    ) -> Polled {
        if seq == self.last_seq {
            return Polled::Nothing;
        }
        self.last_seq = seq;
        match read() {
            Some(Ok(text)) if !text.is_empty() => {
                let h = hash(&text);
                if self.last_text == Some(h) {
                    return Polled::Nothing; // es lo que acaba de llegar del otro lado
                }
                self.last_text = Some(h);
                self.warned_big = false;
                Polled::Send(text)
            }
            Some(Err(size)) if !self.warned_big => {
                self.warned_big = true;
                Polled::TooBig(size)
            }
            _ => Polled::Nothing,
        }
    }

    /// Llegó texto del otro lado: se escribe aquí y no se devuelve.
    pub fn remote(&mut self, text: &str) -> bool {
        self.last_text = Some(hash(text));
        write_text(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lo que ya estaba copiado al encender no se envía; lo que se copia después, sí; lo que
    /// llegó del otro lado no vuelve en eco; lo enorme no se envía y se avisa una sola vez.
    #[test]
    fn sync_sends_only_new_local_text_without_echo() {
        let mut sync = ClipSync::starting_at(10);
        assert_eq!(sync.poll_with(10, || panic!("no debe leer si no cambió")), Polled::Nothing);
        assert_eq!(
            sync.poll_with(11, || Some(Ok("hola".into()))),
            Polled::Send("hola".into())
        );
        // Llega texto del otro lado (sin tocar el portapapeles real en la prueba).
        sync.last_text = Some(hash("desde allá"));
        assert_eq!(sync.poll_with(12, || Some(Ok("desde allá".into()))), Polled::Nothing);
        assert_eq!(sync.poll_with(13, || Some(Err(5_000_000))), Polled::TooBig(5_000_000));
        assert_eq!(sync.poll_with(14, || Some(Err(5_000_000))), Polled::Nothing);
        assert_eq!(sync.poll_with(15, || None), Polled::Nothing);
        assert_eq!(
            sync.poll_with(16, || Some(Ok("otra".into()))),
            Polled::Send("otra".into())
        );
    }

    /// Solo lectura (no cambia el portapapeles de quien usa esta PC): no debe fallar.
    #[test]
    fn reading_the_real_clipboard_does_not_panic() {
        let _ = sequence();
        let _ = read_text();
    }
}
