//! "Llegar a la PC": equipos de confianza (lado del anfitrión), nombres y opciones.
//!
//! Diseño:
//! - Emparejar solo pasa dentro de una sesión normal ya aceptada (contraseña + permiso) y con
//!   un clic explícito de la persona frente al anfitrión (ver `host::answer_pair`).
//! - El anfitrión genera para cada equipo un id aleatorio de 16 bytes y un secreto aleatorio de
//!   32 bytes, y se los da al visor dentro del canal cifrado. Los dos lados los guardan
//!   cifrados con DPAPI (solo ese usuario de Windows en esa PC puede leerlos).
//! - Para entrar, el visor hace un saludo SPAKE2 propio (`secure::Kind::Trusted`) con ese
//!   secreto: no toca la contraseña de un solo uso ni su candado.
//! - Límite de intentos por equipo y global; cada fallo queda en el registro.
//! - "Quitar" borra el secreto al instante: desde ese momento ese equipo no entra más.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::journal;
use crate::proto::MAX_NAME_CHARS;
use crate::secure::DEVICE_LEN;

pub type DeviceId = [u8; DEVICE_LEN];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Carpeta de datos. En las pruebas, una carpeta temporal propia del proceso: nunca se tocan
/// los equipos de confianza ni la libreta reales de quien corre las pruebas.
pub fn data_dir() -> io::Result<PathBuf> {
    #[cfg(test)]
    {
        Ok(std::env::temp_dir().join(format!("remotodeks-prueba-datos-{}", std::process::id())))
    }
    #[cfg(not(test))]
    {
        crate::paths::app_dir()
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Guarda `plain` cifrado con DPAPI, de forma atómica (archivo temporal + renombrar): un
/// corte de luz a mitad no deja la lista a medias.
pub fn save_sealed(file: &str, plain: &str, entropy: &[u8]) -> io::Result<()> {
    let dir = data_dir()?;
    fs::create_dir_all(&dir)?;
    let sealed = crate::dpapi::protect(plain.as_bytes(), entropy)?;
    let path = dir.join(file);
    let tmp = dir.join(format!("{file}.tmp"));
    fs::write(&tmp, sealed)?;
    fs::rename(&tmp, &path)
}

/// Lee un archivo guardado con `save_sealed`. `Ok(None)` si no existe. Si no se puede
/// descifrar (otra PC, otro usuario, dañado) se aparta con otro nombre y se empieza de cero.
pub fn load_sealed(file: &str, entropy: &[u8]) -> io::Result<Option<String>> {
    let path = data_dir()?.join(file);
    let sealed = match fs::read(&path) {
        Ok(sealed) => sealed,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    match crate::dpapi::unprotect(&sealed, entropy).map(String::from_utf8) {
        Ok(Ok(text)) => Ok(Some(text)),
        _ => {
            let aside = path.with_extension("ilegible");
            let _ = fs::remove_file(&aside);
            let _ = fs::rename(&path, &aside);
            journal::error(&format!(
                "no pude leer {} (¿copiado de otra PC u otro usuario?); lo aparté como {}",
                path.display(),
                aside.display()
            ));
            Ok(None)
        }
    }
}

// ───────────── nombres ─────────────

/// Caracteres invisibles o que cambian la dirección del texto: pueden disfrazar un nombre
/// ("PC-CASA" que en realidad dice otra cosa).
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Deja un nombre de equipo como texto plano de una línea: sin caracteres de control,
/// invisibles ni de dirección (bidi), espacios juntados y como mucho `MAX_NAME_CHARS`.
/// `None` si no queda nada.
pub fn clean_name(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut after_space = true;
    for c in text.chars().filter(|c| !invisible(*c)) {
        let c = if c.is_control() || c.is_whitespace() { ' ' } else { c };
        if c == ' ' {
            if after_space {
                continue;
            }
            after_space = true;
        } else {
            after_space = false;
        }
        out.push(c);
    }
    let cut: String = out.chars().take(MAX_NAME_CHARS).collect();
    let cut = cut.trim();
    (!cut.is_empty()).then(|| cut.to_string())
}

/// Nombre por defecto: el de la PC en Windows.
pub fn default_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .and_then(|name| clean_name(&name))
        .unwrap_or_else(|| "Esta PC".to_string())
}

static MY_NAME: Mutex<Option<String>> = Mutex::new(None);
const NAME_FILE: &str = "nombre.txt";

/// Cómo ven a esta PC las otras (al conectar y al emparejar). Editable en la ventana.
pub fn my_name() -> String {
    let mut cached = lock(&MY_NAME);
    if let Some(name) = cached.as_ref() {
        return name.clone();
    }
    let name = data_dir()
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join(NAME_FILE)).ok())
        .and_then(|text| clean_name(&text))
        .unwrap_or_else(default_name);
    *cached = Some(name.clone());
    name
}

/// Cambia el nombre. Devuelve el nombre ya saneado.
pub fn set_my_name(text: &str) -> Result<String, String> {
    let name = clean_name(text).ok_or("El nombre no puede quedar vacío")?;
    let dir = data_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join(NAME_FILE), &name).map_err(|e| e.to_string())?;
    *lock(&MY_NAME) = Some(name.clone());
    journal::info(&format!("nombre de esta PC para las demás: «{name}»"));
    Ok(name)
}

/// Id corto para el registro (no es secreto: el id solo dice qué secreto probar).
pub fn short_id(id: &DeviceId) -> String {
    hex(&id[..4])
}

// ───────────── lista de equipos de confianza (anfitrión) ─────────────

#[derive(Clone)]
pub struct TrustedDevice {
    pub id: DeviceId,
    pub secret: [u8; 32],
    pub name: String,
    /// Puede entrar sin que nadie acepte en pantalla (acceso desatendido).
    pub unattended: bool,
    /// Segundos Unix: cuándo se emparejó y último acceso (0 = nunca).
    pub since: u64,
    pub last: u64,
}

impl std::fmt::Debug for TrustedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // El secreto nunca sale en un mensaje de error ni en el registro.
        f.debug_struct("TrustedDevice")
            .field("id", &short_id(&self.id))
            .field("name", &self.name)
            .field("unattended", &self.unattended)
            .finish_non_exhaustive()
    }
}

/// Lo que muestra la ventana: sin el secreto.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceInfo {
    pub id: DeviceId,
    pub name: String,
    pub unattended: bool,
    pub since: u64,
    pub last: u64,
}

const STORE_FILE: &str = "confianza.dat";
const STORE_ENTROPY: &[u8] = b"remotodeks-confianza-v1";
const STORE_HEADER: &str = "remotodeks-confianza-v1";
pub const MAX_DEVICES: usize = 100;

static STORE: Mutex<Option<Vec<TrustedDevice>>> = Mutex::new(None);
/// Solo en el modo demostración: la lista vive en memoria y nunca se guarda.
static DEMO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn parse_store(text: &str) -> Vec<TrustedDevice> {
    let mut lines = text.lines();
    if lines.next() != Some(STORE_HEADER) {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    lines
        .filter_map(|line| {
            let f: Vec<&str> = line.splitn(6, '\t').collect();
            let [id, secret, unattended, since, last, name] = f.as_slice() else {
                return None;
            };
            Some(TrustedDevice {
                id: unhex(id)?,
                secret: unhex(secret)?,
                unattended: *unattended == "1",
                since: since.parse().ok()?,
                last: last.parse().ok()?,
                name: clean_name(name)?,
            })
        })
        .filter(|d| seen.insert(d.id))
        .take(MAX_DEVICES)
        .collect()
}

fn render_store(list: &[TrustedDevice]) -> String {
    let mut text = format!("{STORE_HEADER}\n");
    for d in list {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            hex(&d.id),
            hex(&d.secret),
            u8::from(d.unattended),
            d.since,
            d.last,
            d.name
        ));
    }
    text
}

fn with_store<R>(f: impl FnOnce(&mut Vec<TrustedDevice>) -> R) -> R {
    let mut guard = lock(&STORE);
    let list = guard.get_or_insert_with(|| match load_sealed(STORE_FILE, STORE_ENTROPY) {
        Ok(Some(text)) => parse_store(&text),
        Ok(None) => Vec::new(),
        Err(error) => {
            journal::error(&format!("no pude leer los equipos de confianza: {error}"));
            Vec::new()
        }
    });
    f(list)
}

fn save_store(list: &[TrustedDevice]) -> io::Result<()> {
    if DEMO.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    save_sealed(STORE_FILE, &render_store(list), STORE_ENTROPY)
}

pub fn list() -> Vec<DeviceInfo> {
    with_store(|list| {
        list.iter()
            .map(|d| DeviceInfo {
                id: d.id,
                name: d.name.clone(),
                unattended: d.unattended,
                since: d.since,
                last: d.last,
            })
            .collect()
    })
}

pub fn any_trusted() -> bool {
    with_store(|list| !list.is_empty())
}

pub fn lookup(id: &DeviceId) -> Option<TrustedDevice> {
    with_store(|list| list.iter().find(|d| d.id == *id).cloned())
}

/// Empareja un equipo nuevo: id y secreto aleatorios, guardados con DPAPI ANTES de dárselos
/// al visor (si no se pudo guardar, no se empareja).
pub fn add(name: &str, unattended: bool) -> io::Result<(DeviceId, [u8; 32])> {
    let name = clean_name(name).unwrap_or_else(|| "Equipo sin nombre".to_string());
    let mut id = [0u8; DEVICE_LEN];
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut id)
        .and_then(|_| getrandom::getrandom(&mut secret))
        .map_err(|e| io::Error::new(ErrorKind::Other, format!("sin azar del sistema: {e}")))?;
    with_store(|list| {
        if list.len() >= MAX_DEVICES {
            return Err(io::Error::new(
                ErrorKind::Other,
                format!("ya hay {MAX_DEVICES} equipos de confianza; quita alguno primero"),
            ));
        }
        let mut next = list.clone();
        next.push(TrustedDevice {
            id,
            secret,
            name: name.clone(),
            unattended,
            since: now_secs(),
            last: 0,
        });
        save_store(&next)?;
        *list = next;
        Ok(())
    })?;
    journal::info(&format!(
        "EMPAREJADO: «{name}» ({}) queda como equipo de confianza{}",
        short_id(&id),
        if unattended {
            " CON ACCESO DESATENDIDO (entra sin que nadie acepte)"
        } else {
            " (entra sin contraseña, pero se pide permiso en pantalla)"
        }
    ));
    Ok((id, secret))
}

/// Quita un equipo: su secreto se borra al instante. Devuelve su nombre.
pub fn remove(id: &DeviceId) -> io::Result<Option<String>> {
    let removed = with_store(|list| -> io::Result<Option<String>> {
        let Some(pos) = list.iter().position(|d| d.id == *id) else {
            return Ok(None);
        };
        let mut next = list.clone();
        let gone = next.remove(pos);
        // Primero en memoria: aunque fallara el disco, desde ya no entra.
        *list = next;
        save_store(list)?;
        Ok(Some(gone.name))
    })?;
    if let Some(name) = &removed {
        journal::info(&format!("equipo de confianza QUITADO: «{name}» ({}) ya no puede entrar", short_id(id)));
    }
    Ok(removed)
}

pub fn set_unattended(id: &DeviceId, on: bool) -> io::Result<bool> {
    let changed = with_store(|list| -> io::Result<Option<String>> {
        let Some(device) = list.iter_mut().find(|d| d.id == *id) else {
            return Ok(None);
        };
        device.unattended = on;
        let name = device.name.clone();
        save_store(list)?;
        Ok(Some(name))
    })?;
    if let Some(name) = &changed {
        journal::info(&format!(
            "«{name}»: acceso desatendido {}",
            if on { "ACTIVADO (entra sin que nadie acepte)" } else { "desactivado (se pide permiso)" }
        ));
    }
    Ok(changed.is_some())
}

/// Anota el acceso y devuelve el equipo, o `None` si lo quitaron mientras saludaba.
pub fn touch(id: &DeviceId) -> Option<TrustedDevice> {
    with_store(|list| {
        let device = list.iter_mut().find(|d| d.id == *id)?;
        device.last = now_secs();
        let found = device.clone();
        if let Err(error) = save_store(list) {
            journal::error(&format!("no pude anotar el último acceso: {error}"));
        }
        Some(found)
    })
}

/// Solo demostración: lista de ejemplo en memoria, nunca guardada.
#[cfg(debug_assertions)]
pub fn demo_fill() {
    DEMO.store(true, std::sync::atomic::Ordering::Release);
    let now = now_secs();
    *lock(&STORE) = Some(vec![
        TrustedDevice {
            id: [1; DEVICE_LEN],
            secret: [0; 32],
            name: "Ángel · PC-CASA".into(),
            unattended: true,
            since: now - 86_400 * 12,
            last: now - 3_600 * 5,
        },
        TrustedDevice {
            id: [2; DEVICE_LEN],
            secret: [0; 32],
            name: "Laptop de Marta".into(),
            unattended: false,
            since: now - 86_400 * 40,
            last: now - 86_400 * 3,
        },
    ]);
}

#[cfg(not(debug_assertions))]
pub fn demo_fill() {}

// ───────────── límite de intentos ─────────────
//
// Adivinar un secreto de 32 bytes es imposible; los fallos indican un ataque o un archivo
// dañado. Aun así: un saludo a la vez por equipo, como mucho 3 fallos por equipo cada 10 min
// (luego espera 10 min) y como mucho 20 fallos en total cada 10 min (luego ningún equipo de
// confianza entra por 10 min). Así nadie llena el registro ni gasta la CPU probando.

const WINDOW: Duration = Duration::from_secs(600);
const DEVICE_MAX_FAILS: usize = 3;
const GLOBAL_MAX_FAILS: usize = 20;
const BLOCK: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Limits {
    in_flight: HashSet<DeviceId>,
    fails: HashMap<DeviceId, (VecDeque<Instant>, Option<Instant>)>,
    global: VecDeque<Instant>,
    global_blocked_until: Option<Instant>,
}

static LIMITS: Mutex<Option<Limits>> = Mutex::new(None);

fn limits<R>(f: impl FnOnce(&mut Limits) -> R) -> R {
    f(lock(&LIMITS).get_or_insert_with(Limits::default))
}

/// Resultado de pedir un intento de saludo de confianza.
pub enum Attempt {
    /// Se puede probar con este secreto. El intento se cierra al soltar el `Ticket`.
    Go(Ticket),
    /// Id desconocido (nunca emparejado o ya quitado).
    Unknown,
    /// Demasiados fallos o ya hay un saludo de ese equipo en curso.
    Limited(&'static str),
}

pub struct Ticket {
    pub device: DeviceId,
    pub secret: [u8; 32],
    pub name: String,
    /// `Some(true)` acertó, `Some(false)` secreto incorrecto, `None` el saludo no probó nada.
    pub outcome: Option<bool>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let failed = self.outcome == Some(false);
        limits(|l| {
            l.in_flight.remove(&self.device);
            match self.outcome {
                Some(true) => {
                    l.fails.remove(&self.device);
                }
                Some(false) => {
                    let now = Instant::now();
                    let entry = l.fails.entry(self.device).or_default();
                    entry.0.retain(|t| t.elapsed() < WINDOW);
                    entry.0.push_back(now);
                    if entry.0.len() >= DEVICE_MAX_FAILS {
                        entry.0.clear();
                        entry.1 = Some(now + BLOCK);
                    }
                    global_fail(l);
                }
                None => {}
            }
        });
        if failed {
            journal::error(&format!(
                "secreto INCORRECTO para el equipo de confianza «{}» ({}): intento fallido",
                self.name,
                short_id(&self.device)
            ));
        }
    }
}

fn global_fail(l: &mut Limits) {
    let now = Instant::now();
    l.global.retain(|t| t.elapsed() < WINDOW);
    l.global.push_back(now);
    if l.global.len() >= GLOBAL_MAX_FAILS {
        l.global.clear();
        l.global_blocked_until = Some(now + BLOCK);
        journal::error(
            "demasiados intentos fallidos de equipos de confianza: ninguno entra durante 10 min",
        );
    }
}

/// Pide un intento para el equipo `id`.
pub fn begin_attempt(id: &DeviceId) -> Attempt {
    let refused = limits(|l| {
        if l.global_blocked_until.is_some_and(|until| Instant::now() < until) {
            return Some("demasiados intentos fallidos de equipos de confianza; espera unos minutos");
        }
        if l.fails.get(id).and_then(|f| f.1).is_some_and(|until| Instant::now() < until) {
            return Some("demasiados intentos fallidos de este equipo; espera unos minutos");
        }
        if l.in_flight.contains(id) {
            return Some("ya hay un saludo de este equipo en curso");
        }
        None
    });
    if let Some(why) = refused {
        return Attempt::Limited(why);
    }
    let Some(device) = lookup(id) else {
        return Attempt::Unknown;
    };
    let fresh = limits(|l| {
        if l.fails.len() > 1000 {
            l.fails.retain(|_, f| f.1.is_some_and(|until| Instant::now() < until));
        }
        l.in_flight.insert(*id)
    });
    if !fresh {
        return Attempt::Limited("ya hay un saludo de este equipo en curso");
    }
    Attempt::Go(Ticket {
        device: *id,
        secret: device.secret,
        name: device.name,
        outcome: None,
    })
}

/// Un saludo con un id desconocido o quitado cuenta para el límite global.
pub fn record_unknown(id: &DeviceId) {
    limits(global_fail);
    journal::error(&format!(
        "un equipo que NO es de confianza (id {}, nunca emparejado o ya quitado) intentó entrar: rechazado",
        short_id(id)
    ));
}

// ───────────── opciones: escuchar aunque no se comparta, iniciar con Windows ─────────────

const BACKGROUND_FILE: &str = "confianza-siempre.on";

/// "Permitir que mis equipos de confianza entren aunque no esté compartiendo".
pub fn background_enabled() -> bool {
    data_dir().is_ok_and(|dir| dir.join(BACKGROUND_FILE).exists())
}

pub fn set_background_enabled(on: bool) -> io::Result<()> {
    let dir = data_dir()?;
    let flag = dir.join(BACKGROUND_FILE);
    let result = if on {
        fs::create_dir_all(&dir)?;
        fs::write(flag, b"")
    } else {
        match fs::remove_file(flag) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    };
    if result.is_ok() {
        journal::info(if on {
            "ACTIVADO: los equipos de confianza pueden entrar aunque no se esté compartiendo"
        } else {
            "desactivado: los equipos de confianza solo entran mientras se comparte"
        });
    }
    result
}

/// Clave de inicio del usuario (no pide administrador y solo afecta a esta cuenta).
const RUN_KEY: windows::core::PCWSTR = windows::core::w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
const RUN_VALUE: windows::core::PCWSTR = windows::core::w!("RemotoDeks");

/// ¿RemotoDeks se abre al iniciar Windows? (Solo lee.)
pub fn autostart_enabled() -> bool {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    unsafe { RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE, RRF_RT_REG_SZ, None, None, None) }.is_ok()
}

/// Escribe o borra la entrada de inicio. Solo se llama cuando la persona marca la casilla;
/// las pruebas nunca la llaman (y si lo hicieran, falla sin tocar nada).
pub fn set_autostart(on: bool) -> io::Result<()> {
    use windows::Win32::System::Registry::{RegDeleteKeyValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ};
    if cfg!(test) {
        return Err(io::Error::new(ErrorKind::Other, "las pruebas no escriben en el registro"));
    }
    if on {
        let exe = std::env::current_exe()?;
        let command = format!("\"{}\" view --inicio", exe.display());
        let wide: Vec<u16> = command.encode_utf16().chain(std::iter::once(0)).collect();
        let status = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                RUN_KEY,
                RUN_VALUE,
                REG_SZ.0,
                Some(wide.as_ptr() as *const _),
                (wide.len() * 2) as u32,
            )
        };
        status.ok().map_err(|e| io::Error::new(ErrorKind::Other, e.to_string()))?;
        journal::info(&format!("RemotoDeks se abrirá al iniciar Windows ({command})"));
    } else {
        let status = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE) };
        if status.is_err() && status != windows::Win32::Foundation::ERROR_FILE_NOT_FOUND {
            return Err(io::Error::new(ErrorKind::Other, status.to_hresult().message()));
        }
        journal::info("RemotoDeks ya no se abre al iniciar Windows");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Las pruebas comparten la lista (en una carpeta temporal del proceso): de una en una.
    pub static SERIAL: Mutex<()> = Mutex::new(());

    /// Lista vacía y límites a cero, en memoria y en disco.
    pub fn fresh() {
        *lock(&STORE) = None;
        *lock(&LIMITS) = None;
        if let Ok(dir) = data_dir() {
            let _ = fs::remove_file(dir.join(STORE_FILE));
            let _ = fs::remove_file(dir.join(BACKGROUND_FILE));
        }
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Ángel ·\tPC-CASA \n").as_deref(), Some("Ángel · PC-CASA"));
        // Marcas de dirección e invisibles: fuera.
        assert_eq!(clean_name("PC\u{202E}ASAC\u{200B}-1").as_deref(), Some("PCASAC-1"));
        assert_eq!(clean_name("a\u{2066}b\u{2069}c\u{FEFF}").as_deref(), Some("abc"));
        assert_eq!(clean_name("\u{0007}\u{001b}[31mrojo").as_deref(), Some("[31mrojo"));
        assert_eq!(clean_name(" \u{200F}\n\t "), None);
        let long = "ñ".repeat(MAX_NAME_CHARS + 10);
        assert_eq!(clean_name(&long).unwrap().chars().count(), MAX_NAME_CHARS);
        assert!(!default_name().is_empty());
    }

    #[test]
    fn devices_are_saved_with_dpapi_and_read_back() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh();
        let (id, secret) = add("PC-CASA\u{202E}", false).unwrap();
        let (id2, _) = add("Laptop", true).unwrap();
        assert_ne!(id, id2);
        // En disco no aparece nada en claro.
        let raw = fs::read(data_dir().unwrap().join(STORE_FILE)).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"PC-CASA"));
        assert!(!raw.windows(32).any(|w| w == secret));
        // Se vuelve a leer desde el disco.
        *lock(&STORE) = None;
        let found = lookup(&id).unwrap();
        assert_eq!(found.secret, secret);
        assert_eq!(found.name, "PC-CASA");
        assert!(!found.unattended);
        assert!(lookup(&id2).unwrap().unattended);
        assert!(set_unattended(&id, true).unwrap());
        assert!(touch(&id).unwrap().last > 0);
        assert_eq!(remove(&id).unwrap().as_deref(), Some("PC-CASA"));
        *lock(&STORE) = None;
        assert!(lookup(&id).is_none(), "un equipo quitado volvió al releer");
        assert_eq!(list().len(), 1);
        fresh();
    }

    #[test]
    fn a_file_from_another_user_or_damaged_is_set_aside() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh();
        let dir = data_dir().unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(STORE_FILE), b"no es DPAPI").unwrap();
        assert!(list().is_empty());
        assert!(!dir.join(STORE_FILE).exists());
        let _ = fs::remove_file(dir.join("confianza.ilegible"));
        fresh();
    }

    #[test]
    fn attempts_are_limited_per_device_and_globally() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh();
        let (a, _) = add("A", false).unwrap();
        let (b, _) = add("B", false).unwrap();
        // Un saludo a la vez por equipo.
        let Attempt::Go(first) = begin_attempt(&a) else { panic!("debió dejar probar") };
        assert!(matches!(begin_attempt(&a), Attempt::Limited(_)));
        drop(first);
        // Tres fallos: ese equipo espera; el otro no.
        for _ in 0..DEVICE_MAX_FAILS {
            let Attempt::Go(mut t) = begin_attempt(&a) else { panic!("aún debía dejar probar") };
            t.outcome = Some(false);
        }
        assert!(matches!(begin_attempt(&a), Attempt::Limited(_)));
        assert!(matches!(begin_attempt(&b), Attempt::Go(_)));
        // Ids desconocidos: no hay secreto que probar, y cuentan para el límite global.
        assert!(matches!(begin_attempt(&[0xEE; DEVICE_LEN]), Attempt::Unknown));
        for _ in 0..GLOBAL_MAX_FAILS {
            record_unknown(&[0xEE; DEVICE_LEN]);
        }
        assert!(matches!(begin_attempt(&b), Attempt::Limited(_)), "el límite global no frenó");
        fresh();
    }

    #[test]
    fn background_flag_lives_in_the_test_folder() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh();
        assert!(!background_enabled());
        set_background_enabled(true).unwrap();
        assert!(background_enabled());
        set_background_enabled(false).unwrap();
        assert!(!background_enabled());
        // Las pruebas jamás escriben en el registro de Windows.
        assert!(set_autostart(true).is_err());
    }
}
