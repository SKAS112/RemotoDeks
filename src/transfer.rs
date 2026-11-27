//! Archivos del visor al anfitrión.
//!
//! Seguridad, de punta a punta:
//! - Solo dentro de una sesión ya aceptada, y cada archivo lo acepta la persona frente al
//!   anfitrión con un clic (nombre y tamaño a la vista). Sin respuesta, no se escribe nada.
//! - El nombre se sanea: sin carpetas, sin `..`, sin `:` (flujos ADS), sin caracteres que
//!   Windows no admite ni marcas de dirección (U+202E, que disfrazan `exe` de `txt`), sin
//!   nombres reservados (CON, NUL, COM1...). Nunca se sobrescribe: se añade " (1)".
//! - Todo va a `%USERPROFILE%\Downloads\Recibidos de RemotoDeks\`, y cada archivo lleva Mark of
//!   the Web (`Zone.Identifier`, ZoneId=3): Windows lo trata como descargado de internet
//!   (SmartScreen, vista protegida de Office). Si no se puede marcar, no se guarda.
//! - Tamaño máximo 2 GB; los trozos deben llegar en orden, sin pasarse de lo anunciado, y al
//!   final se comprueba tamaño y SHA-256. Cualquier fallo borra el archivo a medias.
//! - Todo queda en el registro: nombre, tamaño, aceptado o rechazado, resultado.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};

use crate::journal;
use crate::proto::{Message, MAX_FILE};

/// Trozos que envía el visor: chicos, para que el teclado y el ratón no esperen detrás.
pub const CHUNK: usize = 64 * 1024;

pub const FOLDER_NAME: &str = "Recibidos de RemotoDeks";

/// Una oferta, ya con el nombre saneado.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub id: u32,
    pub name: String,
    pub size: u64,
    /// Por dónde llegó la sesión (para el aviso).
    pub from: String,
}

struct Receiving {
    offer: Offer,
    file: File,
    path: PathBuf,
    received: u64,
    hasher: Sha256,
}

enum Stage {
    Asking(Offer),
    Receiving(Receiving),
}

/// Lo que se le muestra a la persona frente al anfitrión cuando termina.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Saved { name: String, path: PathBuf },
    Failed { name: String, reason: String },
}

static STAGE: Mutex<Option<Stage>> = Mutex::new(None);
static OUTCOMES: Mutex<Vec<Outcome>> = Mutex::new(Vec::new());
/// Solo las pruebas cambian la carpeta (para no escribir en Descargas).
static DIR_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// `%USERPROFILE%\Downloads\Recibidos de RemotoDeks`.
pub fn receive_dir() -> io::Result<PathBuf> {
    if let Some(dir) = lock(&DIR_OVERRIDE).clone() {
        return Ok(dir);
    }
    let profile = std::env::var_os("USERPROFILE")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no sé cuál es la carpeta del usuario"))?;
    Ok(PathBuf::from(profile).join("Downloads").join(FOLDER_NAME))
}

/// Oferta esperando respuesta en pantalla.
pub fn pending_offer() -> Option<Offer> {
    match lock(&STAGE).as_ref() {
        Some(Stage::Asking(offer)) => Some(offer.clone()),
        _ => None,
    }
}

/// Archivo que se está recibiendo: (nombre, recibido, total).
pub fn receiving() -> Option<(String, u64, u64)> {
    match lock(&STAGE).as_ref() {
        Some(Stage::Receiving(r)) => Some((r.offer.name.clone(), r.received, r.offer.size)),
        _ => None,
    }
}

/// Resultados que la ventana aún no mostró.
pub fn take_outcomes() -> Vec<Outcome> {
    std::mem::take(&mut *lock(&OUTCOMES))
}

fn outcome(result: Outcome) {
    let mut list = lock(&OUTCOMES);
    if list.len() < 20 {
        list.push(result);
    }
}

/// El visor ofrece un archivo. Devuelve la respuesta inmediata si se rechaza sin preguntar
/// (otro en curso, demasiado grande); `None` si queda esperando a la persona.
pub fn on_offer(id: u32, raw_name: &str, size: u64, from: &str) -> Option<Message> {
    let name = sanitize_name(raw_name);
    let mut stage = lock(&STAGE);
    if stage.is_some() {
        journal::info(&format!(
            "archivo rechazado sin preguntar: ya hay otro en curso ({name}, {size} bytes)"
        ));
        return Some(Message::FileAnswer { id, accept: false });
    }
    if size > MAX_FILE {
        journal::info(&format!("archivo rechazado: {name} supera los 2 GB"));
        return Some(Message::FileAnswer { id, accept: false });
    }
    journal::info(&format!(
        "el visor quiere enviar un archivo: {name} ({size} bytes); pregunto en pantalla"
    ));
    *stage = Some(Stage::Asking(Offer {
        id,
        name,
        size,
        from: from.to_string(),
    }));
    None
}

/// Respuesta de la persona frente al anfitrión. Devuelve lo que hay que mandar al visor.
pub fn answer(id: u32, accept: bool) -> Option<Message> {
    let mut stage = lock(&STAGE);
    let offer = match stage.take() {
        Some(Stage::Asking(offer)) if offer.id == id => offer,
        other => {
            *stage = other;
            return None;
        }
    };
    if !accept {
        journal::info(&format!(
            "archivo RECHAZADO por la persona frente a esta PC: {} ({} bytes)",
            offer.name, offer.size
        ));
        return Some(Message::FileAnswer { id, accept: false });
    }
    match receive_dir().and_then(|dir| create_marked(&dir, &offer.name)) {
        Ok((file, path)) => {
            journal::info(&format!(
                "archivo ACEPTADO por la persona frente a esta PC: {} ({} bytes) → {}",
                offer.name,
                offer.size,
                path.display()
            ));
            *stage = Some(Stage::Receiving(Receiving {
                offer,
                file,
                path,
                received: 0,
                hasher: Sha256::new(),
            }));
            Some(Message::FileAnswer { id, accept: true })
        }
        Err(error) => {
            journal::error(&format!("no pude preparar {}: {error}", offer.name));
            outcome(Outcome::Failed {
                name: offer.name.clone(),
                reason: format!("no se pudo crear el archivo ({error})"),
            });
            Some(Message::FileAnswer { id, accept: false })
        }
    }
}

/// Corta lo que esté en curso y borra el archivo a medias.
fn abort(stage: &mut Option<Stage>, reason: &str) {
    match stage.take() {
        Some(Stage::Receiving(r)) => {
            drop(r.file);
            let _ = fs::remove_file(&r.path);
            journal::error(&format!(
                "archivo {} cancelado ({reason}); borré lo recibido ({} de {} bytes)",
                r.offer.name, r.received, r.offer.size
            ));
            outcome(Outcome::Failed {
                name: r.offer.name,
                reason: reason.to_string(),
            });
        }
        Some(Stage::Asking(offer)) => {
            journal::info(&format!("oferta de archivo retirada: {} ({reason})", offer.name));
        }
        None => {}
    }
}

/// Un trozo. Si algo no cuadra, se corta y se devuelve el aviso para el visor.
pub fn on_chunk(id: u32, offset: u64, data: &[u8]) -> Option<Message> {
    let mut stage = lock(&STAGE);
    let problem = match stage.as_mut() {
        Some(Stage::Receiving(r)) if r.offer.id == id => {
            let end = r.received.checked_add(data.len() as u64);
            if offset != r.received {
                Some("los trozos llegaron fuera de orden")
            } else if end.is_none_or(|end| end > r.offer.size) {
                Some("llegó más de lo anunciado")
            } else if let Err(error) = r.file.write_all(data) {
                journal::error(&format!("no pude escribir {}: {error}", r.path.display()));
                Some("no se pudo escribir en el disco")
            } else {
                r.received += data.len() as u64;
                r.hasher.update(data);
                None
            }
        }
        // Trozos sin haber aceptado (o de otro archivo): el visor no respeta el protocolo.
        _ => Some("llegaron datos de un archivo no aceptado"),
    };
    let reason = problem?;
    abort(&mut stage, reason);
    Some(Message::FileCancel { id })
}

/// Fin del archivo: tamaño y SHA-256 deben coincidir con lo recibido.
pub fn on_done(id: u32, sha256: &[u8; 32]) -> Option<Message> {
    let mut stage = lock(&STAGE);
    let ok = match stage.as_ref() {
        Some(Stage::Receiving(r)) if r.offer.id == id => {
            if r.received != r.offer.size {
                Err("llegó menos de lo anunciado")
            } else if r.hasher.clone().finalize().as_slice() != sha256 {
                Err("el contenido no coincide con el del visor")
            } else {
                Ok(())
            }
        }
        _ => Err("fin de un archivo no aceptado"),
    };
    if let Err(reason) = ok {
        abort(&mut stage, reason);
        return Some(Message::FileCancel { id });
    }
    if let Some(Stage::Receiving(mut r)) = stage.take() {
        if let Err(error) = r.file.flush().and_then(|_| r.file.sync_all()) {
            journal::error(&format!("no pude terminar de guardar {}: {error}", r.path.display()));
        }
        journal::info(&format!(
            "archivo recibido completo: {} ({} bytes, SHA-256 verificado) en {}",
            r.offer.name,
            r.received,
            r.path.display()
        ));
        outcome(Outcome::Saved {
            name: r.offer.name,
            path: r.path,
        });
    }
    None
}

/// El visor canceló.
pub fn on_cancel(id: u32) {
    let mut stage = lock(&STAGE);
    let ours = match stage.as_ref() {
        Some(Stage::Asking(o)) => o.id == id,
        Some(Stage::Receiving(r)) => r.offer.id == id,
        None => false,
    };
    if ours {
        abort(&mut stage, "el visor canceló el envío");
    }
}

/// Fin de la sesión (o se cortó la conexión): nada queda a medias.
pub fn abort_all(reason: &str) {
    abort(&mut lock(&STAGE), reason);
}

/// Solo demostración (ventana de desarrollo): una oferta en pantalla, sin red ni disco.
#[cfg(debug_assertions)]
pub fn demo_offer() {
    *lock(&STAGE) = Some(Stage::Asking(Offer {
        id: 1,
        name: "presupuesto 2027.xlsx".into(),
        size: 2_340_000,
        from: "servidor intermedio".into(),
    }));
}

#[cfg(not(debug_assertions))]
pub fn demo_offer() {}

// ───────────────────────────── nombres y archivos ─────────────────────────────

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT0", "LPT1",
    "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// Caracteres invisibles que cambian el orden del texto: con ellos "fotoexe.txt" se ve como
/// "fototxt.exe" o al revés.
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}')
}

/// Nombre seguro para guardar en Windows. Nunca vacío, nunca con carpetas.
pub fn sanitize_name(raw: &str) -> String {
    // Solo la última parte: "..\..\Windows\x.dll" → "x.dll"; "C:\a\b.txt" → "b.txt".
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut name: String = base
        .chars()
        .filter(|c| !is_bidi_control(*c))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c if (c as u32) < 0x20 || c == '\u{7f}' => '_',
            c => c,
        })
        .collect();
    // Windows ignora puntos y espacios al final ("a.exe. " sería "a.exe").
    name = name.trim_end_matches(['.', ' ']).trim_start().to_string();
    if name.chars().all(|c| c == '.' || c == '_') {
        name = "archivo".to_string();
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        name = format!("_{name}");
    }
    // Largo razonable, conservando la extensión.
    const MAX_CHARS: usize = 150;
    if name.chars().count() > MAX_CHARS {
        let (stem, ext) = split_ext(&name);
        let ext: String = ext.chars().take(20).collect();
        let keep = MAX_CHARS - ext.chars().count();
        let stem: String = stem.chars().take(keep).collect();
        name = format!("{}{ext}", stem.trim_end_matches(['.', ' ']));
    }
    name
}

/// ("informe", ".pdf"). Sin extensión: (nombre, "").
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot..]),
        _ => (name, ""),
    }
}

/// Programas y scripts: el aviso lo dice en rojo antes de aceptar.
pub fn looks_executable(name: &str) -> bool {
    const RISKY: &[&str] = &[
        "exe", "msi", "msix", "appx", "bat", "cmd", "com", "scr", "pif", "cpl", "ps1", "psm1",
        "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url", "reg", "jar", "dll", "msc",
        "inf", "sys", "iso", "img", "vhd", "vhdx", "chm", "xll", "appref-ms",
    ];
    let ext = split_ext(name).1.trim_start_matches('.').to_lowercase();
    RISKY.contains(&ext.as_str())
}

/// Crea el archivo sin sobrescribir nada (" (1)", " (2)"...) y lo marca como descargado.
fn create_marked(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    fs::create_dir_all(dir)?;
    let (stem, ext) = split_ext(name);
    for n in 0..1000 {
        let candidate = if n == 0 {
            name.to_string()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(&candidate);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => {
                // Marca ANTES de escribir un solo byte del contenido. Si no se puede (disco
                // FAT, permisos), el archivo no se guarda.
                if let Err(error) = mark_of_the_web(&path) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(io::Error::new(
                        error.kind(),
                        format!("no pude marcarlo como descargado: {error}"),
                    ));
                }
                return Ok((file, path));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "hay demasiados archivos con ese nombre",
    ))
}

/// Flujo `Zone.Identifier` con ZoneId=3 (internet): lo mismo que deja el navegador.
fn mark_of_the_web(path: &Path) -> io::Result<()> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(PathBuf::from(stream))?;
    file.write_all(b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
    file.flush()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Las pruebas comparten el estado global de la transferencia: van de una en una y en
    /// una carpeta temporal propia, nunca en Descargas.
    pub static SERIAL: Mutex<()> = Mutex::new(());

    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "remotodeks-prueba-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            *lock(&DIR_OVERRIDE) = Some(dir.clone());
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            *lock(&DIR_OVERRIDE) = None;
            abort_all("fin de la prueba");
            take_outcomes();
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn names_are_sanitized() {
        let cases = [
            ("informe.pdf", "informe.pdf"),
            (r"..\..\Windows\System32\evil.dll", "evil.dll"),
            ("../../etc/passwd", "passwd"),
            (r"C:\Users\x\nota.txt", "nota.txt"),
            ("..", "archivo"),
            ("...", "archivo"),
            ("", "archivo"),
            ("dato.txt:secreto.exe", "dato.txt_secreto.exe"),
            ("a<b>c|d?e*f\"g.txt", "a_b_c_d_e_f_g.txt"),
            ("con", "_con"),
            ("CON.txt", "_CON.txt"),
            ("nul .txt", "_nul .txt"),
            ("com1.log", "_com1.log"),
            ("LPT9", "_LPT9"),
            ("consola.txt", "consola.txt"),
            ("foto.exe. . ", "foto.exe"),
            ("  espacios.txt", "espacios.txt"),
            ("tab\tla\u{0}.txt", "tab_la_.txt"),
            ("foto\u{202E}gpj.exe", "fotogpj.exe"),
            ("ñandú café.docx", "ñandú café.docx"),
        ];
        for (raw, expected) in cases {
            assert_eq!(sanitize_name(raw), expected, "entrada {raw:?}");
        }
        let long = format!("{}.xlsx", "x".repeat(400));
        let short = sanitize_name(&long);
        assert!(short.chars().count() <= 150);
        assert!(short.ends_with(".xlsx"));
        for name in ["a.exe", "b.LNK", "c.ps1", "d.Bat"] {
            assert!(looks_executable(name), "{name}");
        }
        assert!(!looks_executable("informe.pdf"));
    }

    fn read_motw(path: &Path) -> String {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        fs::read_to_string(PathBuf::from(stream)).unwrap_or_default()
    }

    fn sha(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    /// Aceptado: se guarda sin sobrescribir, con Mark of the Web y el contenido exacto.
    #[test]
    fn accepted_file_is_saved_marked_and_never_overwrites() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new("guardar");
        fs::create_dir_all(&dir.0).unwrap();
        fs::write(dir.0.join("nota.txt"), b"lo que ya estaba").unwrap();

        let data = b"hola desde el visor".repeat(5000);
        assert_eq!(on_offer(1, r"..\nota.txt", data.len() as u64, "red local"), None);
        assert_eq!(pending_offer().unwrap().name, "nota.txt");
        assert_eq!(answer(1, true), Some(Message::FileAnswer { id: 1, accept: true }));
        for (n, part) in data.chunks(CHUNK).enumerate() {
            assert_eq!(on_chunk(1, (n * CHUNK) as u64, part), None);
        }
        assert_eq!(on_done(1, &sha(&data)), None);
        let outcomes = take_outcomes();
        let Some(Outcome::Saved { path, .. }) = outcomes.first() else {
            panic!("no se guardó: {outcomes:?}");
        };
        assert_eq!(path.file_name().unwrap(), "nota (1).txt");
        assert_eq!(fs::read(path).unwrap(), data);
        assert_eq!(fs::read(dir.0.join("nota.txt")).unwrap(), b"lo que ya estaba");
        assert!(read_motw(path).contains("ZoneId=3"), "falta Mark of the Web");
    }

    #[test]
    fn rejected_or_bad_transfers_leave_nothing_behind() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TempDir::new("malos");
        let count = || fs::read_dir(&dir.0).map(|d| d.count()).unwrap_or(0);

        // Rechazado: no se crea nada.
        on_offer(1, "a.txt", 10, "x");
        assert_eq!(answer(1, false), Some(Message::FileAnswer { id: 1, accept: false }));
        assert_eq!(count(), 0);

        // Trozos sin haber aceptado.
        assert_eq!(on_chunk(2, 0, b"hola"), Some(Message::FileCancel { id: 2 }));

        // Más de lo anunciado.
        on_offer(3, "b.txt", 4, "x");
        answer(3, true);
        assert_eq!(on_chunk(3, 0, b"hola!"), Some(Message::FileCancel { id: 3 }));
        assert_eq!(count(), 0, "quedó el archivo a medias");

        // Fuera de orden.
        on_offer(4, "c.txt", 8, "x");
        answer(4, true);
        assert_eq!(on_chunk(4, 4, b"hola"), Some(Message::FileCancel { id: 4 }));
        assert_eq!(count(), 0);

        // Menos de lo anunciado al terminar.
        on_offer(5, "d.txt", 8, "x");
        answer(5, true);
        assert_eq!(on_chunk(5, 0, b"hola"), None);
        assert_eq!(on_done(5, &sha(b"hola")), Some(Message::FileCancel { id: 5 }));
        assert_eq!(count(), 0);

        // Contenido distinto (SHA-256 no coincide).
        on_offer(6, "e.txt", 4, "x");
        answer(6, true);
        on_chunk(6, 0, b"hola");
        assert_eq!(on_done(6, &sha(b"chau")), Some(Message::FileCancel { id: 6 }));
        assert_eq!(count(), 0);

        // Más de 2 GB: ni se pregunta.
        assert_eq!(
            on_offer(7, "f.iso", MAX_FILE + 1, "x"),
            Some(Message::FileAnswer { id: 7, accept: false })
        );
        assert!(pending_offer().is_none());

        // Uno a la vez.
        assert_eq!(on_offer(8, "g.txt", 1, "x"), None);
        assert_eq!(
            on_offer(9, "h.txt", 1, "x"),
            Some(Message::FileAnswer { id: 9, accept: false })
        );
        // El visor se arrepiente; la sesión termina a mitad de otro.
        on_cancel(8);
        assert!(pending_offer().is_none());
        on_offer(10, "i.txt", 8, "x");
        answer(10, true);
        on_chunk(10, 0, b"hola");
        abort_all("se cortó la sesión");
        assert_eq!(count(), 0);
        assert!(take_outcomes().iter().all(|o| matches!(o, Outcome::Failed { .. })));
    }
}
