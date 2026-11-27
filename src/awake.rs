//! Impide que Windows suspenda la PC mientras hace falta (relay encendido o PC compartida).
//! Solo el sistema: la pantalla sí puede apagarse. Al soltarse, Windows vuelve a lo normal.

use std::thread;
use std::time::Duration;

use windows::Win32::System::Power::{SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED};

/// El pedido vale para el hilo que lo hace, mientras ese hilo viva o hasta soltarlo.
pub struct KeepAwake;

impl KeepAwake {
    pub fn on() -> Self {
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        }
        KeepAwake
    }
}

impl Drop for KeepAwake {
    fn drop(&mut self) {
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}

/// Mantiene la PC despierta mientras siga esta tanda de "compartir" (o de escuchar solo a los
/// equipos de confianza: si la PC se durmiera, no podrían entrar).
pub fn while_sharing(generation: u64) {
    thread::Builder::new()
        .name("sin suspender".into())
        .spawn(move || {
            let _awake = KeepAwake::on();
            while crate::host::generation_alive(generation) {
                thread::sleep(Duration::from_secs(1));
            }
        })
        .ok();
}
