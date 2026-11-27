//! Ventana de RemotoDeks (egui/eframe).
//!
//! Criterio de qué se ve y cuándo:
//! - Inicio (sin sesión): todo a la vista. Es donde se decide qué hacer; esconder algo solo
//!   obliga a buscarlo.
//! - Con sesión en ventana: barra delgada fija arriba. Hay espacio de sobra y una barra que
//!   aparece y desaparece en una ventana solo distrae.
//! - Con sesión en pantalla completa: la barra se esconde, cada pixel es de la otra PC.
//!   Se revela al dejar el ratón en el borde superior, en el tercio central, ~200 ms: así no
//!   estorba al ir a la X o a los menús de la PC remota, que están en las esquinas. Al entrar
//!   se muestra 3 s para enseñar dónde vive. Nunca se revela mientras se arrastra algo, y se
//!   esconde 0,6 s después de que el ratón se va, para que pasarse un poco no la haga parpadear.
//! - Avisos (conectado, cambio de pantalla) se van solos; los errores se quedan hasta cerrarlos.
//! - Del lado del anfitrión, "alguien controla esta PC" nunca se esconde: es seguridad.

use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use eframe::egui::{
    self, Align, Align2, Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily,
    FontId, Id, Key, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, TextureHandle,
    TextureOptions, Vec2,
};
use egui_phosphor::regular as icon;

use crate::book;
use crate::clipboard::{ClipSync, Polled};
use crate::trust;
use crate::delta::Canvas;
use crate::host::{self, ChatLine};
use crate::journal;
use crate::kb::{self, Hotkey, KeyEvent};
use crate::paths::{format_id, machine_id, parse_id, relay_config};
use crate::proto::{
    read_msg, write_msg, FrameUpdate, Input, Message, MonitorInfo, TileRect, BUTTON_LEFT,
    BUTTON_MIDDLE, BUTTON_RIGHT,
    REASON_BUSY, REASON_ENDED, REASON_OK, REASON_REJECTED,
};
use crate::secure::{new_password, Role, SecureReader, SecureWriter};
use crate::session::HEARTBEAT;

// ───────────────────────────── paleta ─────────────────────────────

const BG: Color32 = Color32::from_rgb(13, 16, 21);
const SURFACE: Color32 = Color32::from_rgb(21, 26, 33);
const SURFACE_2: Color32 = Color32::from_rgb(30, 37, 47);
const BORDER: Color32 = Color32::from_rgb(42, 50, 62);
const TEXT: Color32 = Color32::from_rgb(230, 234, 240);
const MUTED: Color32 = Color32::from_rgb(139, 150, 165);
const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);
const ACCENT_HOVER: Color32 = Color32::from_rgb(96, 154, 255);
const SUCCESS: Color32 = Color32::from_rgb(34, 197, 94);
const WARNING: Color32 = Color32::from_rgb(245, 158, 11);
const DANGER: Color32 = Color32::from_rgb(239, 68, 68);

const REVEAL_DWELL: f64 = 0.2;
const HIDE_GRACE: f64 = 0.6;
const TEACH_TIME: f64 = 3.0;
const TOAST_TIME: f64 = 2.5;

// ───────────────────────────── estado compartido con los hilos ─────────────────────────────

#[derive(Clone, PartialEq)]
enum Phase {
    Home,
    Connecting { target: String },
    Waiting { target: String },
    Connected { target: String },
    Ended { title: String, detail: String, target: String },
}

struct Shared {
    ctx: egui::Context,
    phase: Mutex<Phase>,
    /// Cada intento de conexión tiene su número; cancelar o desconectar lo cambia y los
    /// hilos de un intento viejo ya no tocan la pantalla.
    attempt: AtomicU64,
    /// Imagen de la otra PC, armada bloque a bloque, y qué partes faltan subir a la textura.
    view: Mutex<ViewState>,
    frame_w: AtomicU32,
    frame_h: AtomicU32,
    frames_in: AtomicU64,
    writer: Mutex<Option<SecureWriter>>,
    monitors: Mutex<Vec<MonitorInfo>>,
    monitors_changed: AtomicBool,
    held_keys: Mutex<HashSet<u16>>,
    hotkeys: Mutex<Vec<Hotkey>>,
    relay_status: Mutex<String>,
    /// `Some` mientras la persona frente a la otra PC tenga encendido el portapapeles compartido.
    clip: Mutex<Option<ClipSync>>,
    /// Archivo que se está enviando a la otra PC (uno a la vez).
    upload: Mutex<Option<Upload>>,
    /// Secreto de un solo uso que dio la otra PC para reanudar si se corta la red.
    resume_token: Mutex<Option<[u8; 32]>>,
    /// Desde cuándo se está intentando reanudar.
    reconnecting: Mutex<Option<std::time::Instant>>,
    chat: Mutex<Vec<ChatLine>>,
    chat_unread: AtomicU32,
    /// Forma del cursor en la otra PC (`CursorShape` como número).
    remote_cursor: AtomicU8,
    /// Dibujo del cursor propio de un programa de la otra PC (juegos...): si hay, se dibuja
    /// este en vez de la forma. Cada imagen nueva sube `cursor_image_gen`.
    remote_cursor_image: Mutex<Option<std::sync::Arc<crate::proto::CursorImage>>>,
    cursor_image_gen: AtomicU32,
    /// La otra PC está en una pantalla protegida de Windows (bloqueo, UAC, protector).
    remote_protected: AtomicBool,
    /// Equipos de confianza y libreta (ver `TrustShared`).
    trust: TrustShared,
}

// ───────────────────────────── equipos de confianza (estado) ─────────────────────────────

/// Lo que comparten los hilos de red con la ventana sobre "Llegar a la PC".
#[derive(Default)]
struct TrustShared {
    /// La conexión actual entró como equipo de confianza (sin contraseña).
    trusted: AtomicBool,
    /// "Recordar esta PC" en la sesión actual.
    pairing: Mutex<PairUi>,
    /// Servidor intermedio de la escucha "solo equipos de confianza".
    bg_status: Mutex<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
enum PairUi {
    #[default]
    Idle,
    /// Se pidió; alguien en la otra PC tiene que aceptar.
    Asked,
    /// Aceptado y guardado: el nombre con que quedó en la libreta.
    Granted(String),
    Denied,
    Failed(String),
}

/// Con qué se entra a la otra PC.
#[derive(Clone)]
enum Credential {
    Password(String),
    Trusted(crate::book::PeerTrust),
}

impl Credential {
    fn dial(&self, target: &str) -> io::Result<(SecureReader, SecureWriter)> {
        match self {
            Credential::Password(password) => dial(target, password),
            Credential::Trusted(trust) => {
                let stream = dial_stream(target)?;
                crate::session::open_trusted(stream, &trust.device, &trust.secret).map_err(|error| {
                    match error.kind() {
                        ErrorKind::PermissionDenied => io::Error::new(
                            ErrorKind::Other,
                            "La otra PC ya no reconoce a este equipo como de confianza (puede que \
                             lo hayan quitado allá). Conéctate con su ID y su contraseña y vuelve \
                             a pulsar «Recordar esta PC».",
                        ),
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset => io::Error::new(
                            error.kind(),
                            "La otra PC cortó la conexión: no está compartiendo ni escuchando a \
                             sus equipos de confianza, está ocupada, o ya no reconoce a este equipo.",
                        ),
                        _ => error,
                    }
                })
            }
        }
    }
}

/// Escucha "solo equipos de confianza" en marcha (cuando no se comparte).
struct Background {
    lan: Option<String>,
    lan_error: Option<String>,
    relay: bool,
    lan_thread: Option<thread::JoinHandle<()>>,
}

/// Estado de la ventana para equipos de confianza y libreta.
#[derive(Default)]
struct TrustUi {
    background: Option<Background>,
    /// "Permitir que mis equipos de confianza entren aunque no esté compartiendo".
    bg_enabled: bool,
    autostart: bool,
    /// Desde cuándo (tiempo de la ventana) no se comparte: la escucha espera un poco a que
    /// se suelte el puerto de la red local.
    idle_since: Option<f64>,
    /// La última conexión, para "Reintentar".
    last: Option<(String, Credential)>,
    name_draft: Option<String>,
    renaming: Option<(String, String)>,
    confirm_forget: Option<String>,
    pair_unattended: bool,
    pair_seen: PairUi,
}

/// "hace 5 min", "ayer", "hace 12 días".
fn ago(secs: u64) -> String {
    if secs == 0 {
        return "nunca".into();
    }
    let d = crate::trust::now_secs().saturating_sub(secs);
    match d {
        0..=59 => "hace un momento".into(),
        60..=3_599 => format!("hace {} min", d / 60),
        3_600..=86_399 => format!("hace {} h", d / 3_600),
        86_400..=172_799 => "ayer".into(),
        _ => format!("hace {} días", d / 86_400),
    }
}

#[derive(Clone, Debug, PartialEq)]
enum UploadState {
    /// Esperando que la persona de la otra PC acepte.
    Offered,
    Sending,
    Sent,
    Rejected,
    Cancelled,
    Failed(String),
}

#[derive(Clone, Debug)]
struct Upload {
    id: u32,
    name: String,
    size: u64,
    sent: u64,
    state: UploadState,
}

impl Upload {
    fn busy(&self) -> bool {
        matches!(self.state, UploadState::Offered | UploadState::Sending)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// La imagen remota la arma el hilo de red; la ventana sube a la textura solo lo que cambió.
/// Los cambios se ACUMULAN hasta que la ventana los toma: si la ventana va más lenta que la
/// red, no se pierde ningún bloque (la misma trampa que el `Slot` del anfitrión).
struct ViewState {
    canvas: Canvas,
    dirty: Vec<TileRect>,
    /// Hay que subir la imagen entera (frame completo, o demasiados bloques sueltos).
    full: bool,
}

impl ViewState {
    fn new() -> Self {
        Self {
            canvas: Canvas::new(),
            dirty: Vec::new(),
            full: false,
        }
    }

    fn apply(&mut self, update: &FrameUpdate) -> Result<(), &'static str> {
        self.canvas.apply(update)?;
        let changed = update.rects.len() + update.moves.len();
        if update.key || self.full || self.dirty.len() + changed > 512 {
            self.full = true;
            self.dirty.clear();
        } else {
            self.dirty.extend_from_slice(&update.rects);
            self.dirty.extend(update.moves.iter().map(|m| TileRect {
                x: m.x,
                y: m.y,
                w: m.w,
                h: m.h,
            }));
        }
        Ok(())
    }
}

impl Shared {
    fn phase(&self) -> Phase {
        lock(&self.phase).clone()
    }

    fn set_phase_if(&self, attempt: u64, phase: Phase) {
        if self.attempt.load(Ordering::Acquire) == attempt {
            *lock(&self.phase) = phase;
            self.ctx.request_repaint();
        }
    }

    /// `false` si no hay conexión o no se pudo enviar.
    fn send(&self, message: &Message) -> bool {
        match lock(&self.writer).as_mut() {
            Some(writer) => write_msg(writer, message).is_ok(),
            None => false,
        }
    }

    fn upload_state(&self, id: u32) -> Option<UploadState> {
        lock(&self.upload)
            .as_ref()
            .filter(|u| u.id == id)
            .map(|u| u.state.clone())
    }

    fn set_upload_state(&self, id: u32, state: UploadState) {
        if let Some(upload) = lock(&self.upload).as_mut().filter(|u| u.id == id) {
            upload.state = state;
        }
        self.ctx.request_repaint();
    }

    /// Suelta en la PC remota todas las teclas que quedaron apretadas.
    fn release_keys(&self) {
        let keys: Vec<u16> = lock(&self.held_keys).drain().collect();
        for scan in keys {
            self.send(&Message::Input(Input::Key { scan, down: false }));
        }
    }

    fn push_chat(&self, mine: bool, text: String) {
        let mut chat = lock(&self.chat);
        if chat.len() >= 100 {
            chat.remove(0);
        }
        chat.push(ChatLine { mine, text });
        drop(chat);
        if !mine {
            self.chat_unread.fetch_add(1, Ordering::AcqRel);
        }
        self.ctx.request_repaint();
    }

    /// Mensaje escrito en esta PC para la otra.
    fn send_chat(&self, text: &str) -> bool {
        let Some(text) = crate::proto::clean_chat(text) else {
            return false;
        };
        if !self.send(&Message::Chat { text: text.clone() }) {
            return false;
        }
        journal::info(&format!(
            "chat: mensaje enviado a la otra PC ({} caracteres)",
            text.chars().count()
        ));
        self.push_chat(true, text);
        true
    }

    /// Una combinación de teclas especial (menú "Atajos"): baja todas y las suelta al revés.
    fn send_combo(&self, name: &str, keys: &[u16]) {
        for &scan in keys {
            self.send(&Message::Input(Input::Key { scan, down: true }));
        }
        for &scan in keys.iter().rev() {
            self.send(&Message::Input(Input::Key { scan, down: false }));
        }
        journal::info(&format!("atajo enviado a la otra PC: {name}"));
    }

    /// Lo que no es video ni pantallas: portapapeles, archivos, chat y reanudación.
    fn on_extra(&self, message: Message) {
        match message {
            Message::Resume { token } => {
                *lock(&self.resume_token) = Some(token);
            }
            Message::ScreenState { protected } => {
                if self.remote_protected.swap(protected, Ordering::Relaxed) != protected {
                    journal::info(if protected {
                        "la otra PC está en una pantalla protegida de Windows (bloqueo, UAC o protector)"
                    } else {
                        "la otra PC salió de la pantalla protegida"
                    });
                    self.ctx.request_repaint();
                }
            }
            Message::Cursor { shape } => {
                let had_image = lock(&self.remote_cursor_image).take().is_some();
                if had_image {
                    self.cursor_image_gen.fetch_add(1, Ordering::Relaxed);
                }
                if self.remote_cursor.swap(shape as u8, Ordering::Relaxed) != shape as u8 || had_image {
                    self.ctx.request_repaint();
                }
            }
            Message::CursorImage(image) => {
                *lock(&self.remote_cursor_image) = Some(std::sync::Arc::new(image));
                self.cursor_image_gen.fetch_add(1, Ordering::Relaxed);
                self.ctx.request_repaint();
            }
            Message::Chat { text } => {
                if let Some(text) = crate::proto::clean_chat(&text) {
                    journal::info(&format!(
                        "chat: mensaje de la otra PC ({} caracteres)",
                        text.chars().count()
                    ));
                    self.push_chat(false, text);
                }
            }
            Message::ClipboardState { enabled } => {
                let mut clip = lock(&self.clip);
                if enabled != clip.is_some() {
                    journal::info(if enabled {
                        "la otra PC activó el portapapeles compartido"
                    } else {
                        "la otra PC apagó el portapapeles compartido"
                    });
                }
                *clip = enabled.then(ClipSync::start);
            }
            Message::Clipboard { text } => match lock(&self.clip).as_mut() {
                Some(sync) => {
                    sync.remote(&text);
                    journal::info(&format!("portapapeles: otra PC → esta, {} bytes", text.len()));
                }
                None => journal::info("portapapeles: llegó texto con el portapapeles apagado; ignorado"),
            },
            Message::FileAnswer { id, accept } => {
                if self.upload_state(id) == Some(UploadState::Offered) {
                    journal::info(if accept {
                        "la otra PC aceptó el archivo"
                    } else {
                        "la otra PC rechazó el archivo"
                    });
                    self.set_upload_state(
                        id,
                        if accept { UploadState::Sending } else { UploadState::Rejected },
                    );
                }
            }
            Message::FileCancel { id } => {
                if self.upload_state(id).is_some() {
                    journal::info("la otra PC canceló el archivo");
                    self.set_upload_state(
                        id,
                        UploadState::Failed(
                            "La otra PC lo canceló (o no llegó completo).".into(),
                        ),
                    );
                }
            }
            message @ (Message::PairGrant { .. } | Message::PairDeny) => self.on_pair_answer(message),
            _ => {}
        }
        self.ctx.request_repaint();
    }

    /// Respuesta a "Recordar esta PC". Solo se acepta si se pidió en esta sesión: la otra PC
    /// no puede meter un secreto en la libreta por su cuenta.
    fn on_pair_answer(&self, message: Message) {
        let mut pairing = lock(&self.trust.pairing);
        if *pairing != PairUi::Asked {
            journal::info("llegó una respuesta de «Recordar esta PC» que no se pidió: ignorada");
            return;
        }
        let target = match self.phase() {
            Phase::Connected { target } | Phase::Waiting { target } => target,
            _ => return,
        };
        *pairing = match message {
            Message::PairGrant { device, secret, unattended, host_name } => {
                let trust = crate::book::PeerTrust { device, secret, unattended };
                match crate::book::set_trust(&target, trust, &host_name) {
                    Ok(name) => PairUi::Granted(name),
                    Err(error) => {
                        journal::error(&format!("no pude guardar el equipo de confianza: {error}"));
                        PairUi::Failed(error)
                    }
                }
            }
            _ => {
                journal::info("la otra PC no quiso recordar este equipo");
                PairUi::Denied
            }
        };
    }
}

/// Envía un archivo ya aceptado en trozos chicos, entre el teclado y el ratón (que van por la
/// misma conexión): la imagen viene en el otro sentido y no se congela.
fn upload_file(shared: Arc<Shared>, attempt: u64, id: u32, path: std::path::PathBuf, size: u64) {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let alive = || shared.attempt.load(Ordering::Acquire) == attempt;
    loop {
        thread::sleep(Duration::from_millis(100));
        if !alive() {
            return;
        }
        match shared.upload_state(id) {
            Some(UploadState::Offered) => continue,
            Some(UploadState::Sending) => break,
            _ => return, // rechazado o cancelado
        }
    }
    let fail = |text: &str| {
        journal::error(&format!("no pude enviar el archivo: {text}"));
        shared.send(&Message::FileCancel { id });
        shared.set_upload_state(id, UploadState::Failed(text.to_string()));
    };
    let mut file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) => return fail(&format!("No se pudo abrir el archivo ({error})")),
    };
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let mut buf = vec![0u8; crate::transfer::CHUNK];
    loop {
        if shared.upload_state(id) == Some(UploadState::Cancelled) || !alive() {
            shared.send(&Message::FileCancel { id });
            journal::info("envío de archivo cancelado");
            return;
        }
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => return fail(&format!("No se pudo leer el archivo ({error})")),
        };
        if offset + n as u64 > size {
            return fail("El archivo cambió mientras se enviaba");
        }
        let chunk = Message::FileChunk {
            id,
            offset,
            data: buf[..n].to_vec(),
        };
        if !shared.send(&chunk) {
            shared.set_upload_state(id, UploadState::Failed("Se cortó la conexión".into()));
            return;
        }
        hasher.update(&buf[..n]);
        offset += n as u64;
        if let Some(upload) = lock(&shared.upload).as_mut().filter(|u| u.id == id) {
            upload.sent = offset;
        }
        shared.ctx.request_repaint();
    }
    if offset != size {
        return fail("El archivo cambió mientras se enviaba");
    }
    let sha256: [u8; 32] = hasher.finalize().into();
    if shared.send(&Message::FileDone { id, sha256 }) {
        journal::info(&format!("archivo enviado: {size} bytes"));
        shared.set_upload_state(id, UploadState::Sent);
    } else {
        shared.set_upload_state(id, UploadState::Failed("Se cortó la conexión".into()));
    }
}

/// Mientras el portapapeles compartido esté encendido, manda lo que se copie en esta PC.
fn clipboard_watch(shared: Arc<Shared>, attempt: u64) {
    while shared.attempt.load(Ordering::Acquire) == attempt {
        thread::sleep(Duration::from_millis(400));
        let polled = match lock(&shared.clip).as_mut() {
            Some(sync) => sync.poll(),
            None => continue,
        };
        match polled {
            Polled::Send(text) => {
                journal::info(&format!("portapapeles: esta PC → otra, {} bytes", text.len()));
                shared.send(&Message::Clipboard { text });
            }
            Polled::TooBig(size) => {
                journal::info(&format!("portapapeles: no envío {size} bytes (más de 1 MB)"))
            }
            Polled::Nothing => {}
        }
    }
}

/// Abre el Explorador en la carpeta de recibidos con el archivo seleccionado. Ruta completa
/// del Explorador (nunca se busca en la carpeta actual) y la ruta es nuestra, ya saneada.
fn open_folder_showing(path: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    let explorer = std::path::Path::new(&windir).join("explorer.exe");
    let result = std::process::Command::new(explorer)
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn();
    if let Err(error) = result {
        journal::error(&format!("no pude abrir la carpeta: {error}"));
    }
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b < KB {
        format!("{bytes} bytes")
    } else if b < KB * KB {
        format!("{:.0} KB", b / KB)
    } else if b < KB * KB * KB {
        format!("{:.1} MB", b / KB / KB)
    } else {
        format!("{:.2} GB", b / KB / KB / KB)
    }
}

// ───────────────────────────── arranque ─────────────────────────────

/// Solo en compilación de desarrollo: `REMOTODEKS_DEMO=share|consent|session|banner` abre la
/// ventana fuera de la pantalla, sin quitar el foco y con datos de ejemplo, para revisar el
/// diseño con capturas sin tocar el escritorio de nadie. En la versión final no existe.
fn demo() -> Option<String> {
    if cfg!(debug_assertions) {
        std::env::var("REMOTODEKS_DEMO").ok()
    } else {
        None
    }
}

/// Lanzado por la entrada de inicio de Windows (`view --inicio`).
fn started_with_windows() -> bool {
    std::env::args().any(|arg| arg == "--inicio")
}

pub fn run(start_target: Option<String>) -> io::Result<()> {
    let options = |renderer| {
        let mut viewport = egui::ViewportBuilder::default()
            // La versión en el título: así se ve de un vistazo qué .exe está abierto.
            .with_title(format!("RemotoDeks · versión {}", env!("REMOTODEKS_BUILD")))
            .with_icon(app_icon())
            .with_inner_size([1120.0, 720.0])
            .with_min_inner_size([760.0, 520.0]);
        if demo().is_some() {
            viewport = viewport.with_position([-4000.0, 60.0]).with_active(false);
            // Solo demostración: ventana más alta para revisar todo el inicio de una vez.
            if let Some(tall) = std::env::var("REMOTODEKS_DEMO_ALTO").ok().and_then(|h| h.parse::<f32>().ok()) {
                viewport = viewport.with_inner_size([1120.0, tall]);
            }
        }
        // Abierto al iniciar Windows ("Abrir RemotoDeks al iniciar Windows"): sin quitar el
        // foco; `App::new` lo minimiza.
        if started_with_windows() {
            viewport = viewport.with_active(false);
        }
        eframe::NativeOptions {
            renderer,
            viewport,
            ..Default::default()
        }
    };
    let first = start_target.clone();
    let result = eframe::run_native(
        "RemotoDeks",
        options(eframe::Renderer::Wgpu),
        Box::new(move |cc| Ok(Box::new(App::new(cc, first)))),
    );
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            journal::error(&format!(
                "Direct3D no disponible ({error}); pruebo con OpenGL"
            ));
            eframe::run_native(
                "RemotoDeks",
                options(eframe::Renderer::Glow),
                Box::new(move |cc| Ok(Box::new(App::new(cc, start_target)))),
            )
            .map_err(|error| {
                io::Error::new(
                    ErrorKind::Other,
                    format!("no pude abrir la ventana: {error}"),
                )
            })
        }
    }
}

/// Ícono dibujado aquí mismo (sin archivos aparte): cuadrado azul redondeado con un monitor
/// blanco y su base.
fn app_icon() -> egui::IconData {
    const S: usize = 64;
    let mut rgba = vec![0u8; S * S * 4];
    let inside_round = |x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32| {
        let cx = x.clamp(x0 + r, x1 - r);
        let cy = y.clamp(y0 + r, y1 - r);
        x >= x0 && x <= x1 && y >= y0 && y <= y1 && (x - cx).powi(2) + (y - cy).powi(2) <= r * r
    };
    for py in 0..S {
        for px in 0..S {
            let (x, y) = (px as f32 + 0.5, py as f32 + 0.5);
            let i = (py * S + px) * 4;
            if !inside_round(x, y, 1.0, 1.0, 63.0, 63.0, 14.0) {
                continue;
            }
            // Degradado azul de arriba a abajo.
            let t = y / 64.0;
            let mut c = [
                (59.0 + (37.0 - 59.0) * t) as u8,
                (130.0 + (99.0 - 130.0) * t) as u8,
                (246.0 + (235.0 - 246.0) * t) as u8,
            ];
            let screen = inside_round(x, y, 13.0, 15.0, 51.0, 41.0, 4.0);
            let glass = inside_round(x, y, 17.0, 19.0, 47.0, 37.0, 2.0);
            let neck = (29.0..=35.0).contains(&x) && (41.0..=47.0).contains(&y);
            let foot = inside_round(x, y, 22.0, 46.0, 42.0, 50.0, 2.0);
            if (screen && !glass) || neck || foot {
                c = [255, 255, 255];
            }
            rgba[i..i + 4].copy_from_slice(&[c[0], c[1], c[2], 255]);
        }
    }
    egui::IconData {
        rgba,
        width: S as u32,
        height: S as u32,
    }
}

fn setup_style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    // Segoe UI viene en todo Windows; si faltara, se queda la fuente de egui.
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    for (name, file) in [("segoe", "segoeui.ttf"), ("segoe_bold", "segoeuib.ttf")] {
        if let Ok(bytes) = std::fs::read(format!(r"{windir}\Fonts\{file}")) {
            fonts
                .font_data
                .insert(name.to_string(), Arc::new(FontData::from_owned(bytes)));
        }
    }
    if fonts.font_data.contains_key("segoe") {
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, "segoe".to_string());
        }
    }
    let mut bold = vec![];
    if fonts.font_data.contains_key("segoe_bold") {
        bold.push("segoe_bold".to_string());
    }
    bold.extend(
        fonts
            .families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default(),
    );
    fonts.families.insert(FontFamily::Name("bold".into()), bold);
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.interact_size.y = 36.0;
    let v = &mut style.visuals;
    *v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.extreme_bg_color = SURFACE_2;
    v.faint_bg_color = SURFACE_2;
    v.override_text_color = Some(TEXT);
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.window_corner_radius = CornerRadius::same(14);
    v.menu_corner_radius = CornerRadius::same(10);
    v.selection.bg_fill = ACCENT;
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT_HOVER);
    v.hyperlink_color = ACCENT_HOVER;
    for (w, fill) in [
        (&mut v.widgets.inactive, SURFACE_2),
        (&mut v.widgets.hovered, Color32::from_rgb(40, 49, 62)),
        (&mut v.widgets.active, Color32::from_rgb(50, 61, 77)),
        (&mut v.widgets.open, SURFACE_2),
    ] {
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
        w.corner_radius = CornerRadius::same(9);
        w.bg_stroke = Stroke::new(1.0_f32, BORDER);
        w.fg_stroke = Stroke::new(1.5_f32, TEXT);
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(9);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    ctx.set_style(style);
}

// ───────────────────────────── la app ─────────────────────────────

struct Sharing {
    id: Option<u32>,
    password: String,
    lan: Option<String>,
    lan_error: Option<String>,
    relay_configured: bool,
    relay_problem: Option<String>,
    /// Turno de `host::begin_sharing`: lo necesita la escucha directa si se activa a mitad.
    generation: u64,
}

impl Sharing {
    /// Abre la escucha directa (red local o Tailscale) con la contraseña de este turno.
    fn start_direct(&mut self) {
        match host::open_lan() {
            Ok((listener, announce)) => {
                self.lan = Some(announce);
                self.lan_error = None;
                let pw = self.password.clone();
                let generation = self.generation;
                thread::spawn(move || {
                    if let Err(error) = host::accept_loop(listener, false, &pw, generation) {
                        journal::error(&format!("la conexión directa falló: {error}"));
                    }
                });
            }
            Err(error) => self.lan_error = Some(error.to_string()),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ToastKind {
    Info,
    Ok,
    Error,
}

struct Toast {
    text: String,
    kind: ToastKind,
    until: Option<f64>,
}

#[derive(Default)]
struct Chrome {
    fullscreen: bool,
    pinned: bool,
    visible: bool,
    reveal_started: Option<f64>,
    left_at: Option<f64>,
    teach_until: f64,
    toolbar_rect: Option<Rect>,
    popup_open: bool,
}

struct App {
    shared: Arc<Shared>,
    target: String,
    password: String,
    show_password: bool,
    lan_enabled: bool,
    /// La conexión directa solo atiende a Tailscale (no a la red local).
    tailscale_only: bool,
    sharing: Option<Sharing>,
    texture: Option<TextureHandle>,
    /// Textura del cursor propio de la otra PC: (generación, textura, tamaño, punto de clic).
    cursor_texture: Option<(u32, TextureHandle, egui::Vec2, egui::Vec2)>,
    chrome: Chrome,
    toasts: Vec<Toast>,
    monitor_index: u8,
    held_buttons: u8,
    last_pos: Option<(i32, i32)>,
    capturing: bool,
    /// Por qué el teclado NO va a la otra PC ahora mismo (`None` = sí va).
    kb_reason: Option<&'static str>,
    /// Última reinstalación del hook de teclado (segundos de egui).
    kb_heal_at: Option<f64>,
    /// Contadores del hook al empezar la sesión, para registrar los de la sesión al terminar.
    kb_base: (u64, u64),
    was_connected: bool,
    fps: (f64, u64, f64),
    consent_seen: bool,
    /// Intento de conexión que ya mostró el aviso "Conectado".
    announced: u64,
    /// Archivos recibidos en esta PC (como anfitrión) que aún no se cerraron.
    host_outcomes: Vec<crate::transfer::Outcome>,
    /// Chat del visor.
    chat_open: bool,
    chat_draft: String,
    /// Mensajes ya avisados con un globo.
    chat_seen: usize,
    /// Chat del aviso "PC controlada".
    host_chat_open: bool,
    host_chat_draft: String,
    /// Solo demostración: el menú de atajos desplegado.
    demo_menu: bool,
    /// Equipos de confianza, libreta y escucha sin compartir.
    trust: TrustUi,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, start_target: Option<String>) -> Self {
        setup_style(&cc.egui_ctx);
        let shared = Arc::new(Shared {
            ctx: cc.egui_ctx.clone(),
            phase: Mutex::new(Phase::Home),
            attempt: AtomicU64::new(0),
            view: Mutex::new(ViewState::new()),
            frame_w: AtomicU32::new(0),
            frame_h: AtomicU32::new(0),
            frames_in: AtomicU64::new(0),
            writer: Mutex::new(None),
            monitors: Mutex::new(Vec::new()),
            monitors_changed: AtomicBool::new(false),
            held_keys: Mutex::new(HashSet::new()),
            hotkeys: Mutex::new(Vec::new()),
            relay_status: Mutex::new(String::new()),
            clip: Mutex::new(None),
            upload: Mutex::new(None),
            resume_token: Mutex::new(None),
            reconnecting: Mutex::new(None),
            chat: Mutex::new(Vec::new()),
            chat_unread: AtomicU32::new(0),
            remote_cursor: AtomicU8::new(crate::proto::CursorShape::Arrow as u8),
            remote_cursor_image: Mutex::new(None),
            cursor_image_gen: AtomicU32::new(0),
            remote_protected: AtomicBool::new(false),
            trust: TrustShared::default(),
        });

        // Avisos del anfitrión (sesión entrante, terminada) despiertan la ventana.
        let ctx = cc.egui_ctx.clone();
        host::attach_ui(Arc::new(move || ctx.request_repaint()));
        // Portapapeles compartido activado al empezar cada sesión (se puede apagar en la barra).
        if demo().is_none() {
            host::set_clipboard_default(true);
        }

        // Teclado: el hook encola, este hilo reenvía. Así el hook nunca espera a la red.
        // En modo demostración no se instala: no debe tocar el teclado de nadie.
        let ctx = cc.egui_ctx.clone();
        let keys = if demo().is_some() {
            std::sync::mpsc::channel().1
        } else {
            // Aquí la ventana de winit ya existe y ya registró el teclado en raw input: se quita
            // para que el hook de teclado funcione con la ventana de RemotoDeks al frente.
            if kb::release_raw_keyboard() {
                journal::info("teclado: lectura directa de winit desactivada (el gancho de sesión podrá capturarlo)");
            } else {
                journal::error("teclado: no pude desactivar la lectura directa de winit; el teclado remoto puede fallar");
            }
            kb::start(move || ctx.request_repaint())
        };
        let forward = Arc::clone(&shared);
        thread::Builder::new()
            .name("reenvío de teclas".into())
            .spawn(move || {
                for event in keys {
                    match event {
                        KeyEvent::Key { scan, down } => {
                            {
                                let mut held = lock(&forward.held_keys);
                                if down {
                                    held.insert(scan);
                                } else {
                                    held.remove(&scan);
                                }
                            }
                            forward.send(&Message::Input(Input::Key { scan, down }));
                        }
                        KeyEvent::Hotkey(hotkey) => {
                            lock(&forward.hotkeys).push(hotkey);
                            forward.ctx.request_repaint();
                        }
                    }
                }
            })
            .ok();

        let mut app = Self {
            shared,
            target: start_target.unwrap_or_default(),
            password: String::new(),
            show_password: false,
            lan_enabled: demo().is_none() && crate::paths::direct_enabled(),
            tailscale_only: {
                let on = crate::paths::tailscale_only();
                host::set_tailscale_only(on);
                on
            },
            sharing: None,
            texture: None,
            cursor_texture: None,
            chrome: Chrome::default(),
            toasts: Vec::new(),
            monitor_index: 0,
            held_buttons: 0,
            last_pos: None,
            capturing: false,
            kb_reason: Some("no hay sesión"),
            kb_heal_at: None,
            kb_base: (0, 0),
            was_connected: false,
            fps: (0.0, 0, 0.0),
            consent_seen: false,
            announced: 0,
            host_outcomes: Vec::new(),
            chat_open: false,
            chat_draft: String::new(),
            chat_seen: 0,
            host_chat_open: false,
            host_chat_draft: String::new(),
            demo_menu: false,
            trust: TrustUi {
                bg_enabled: demo().is_none() && trust::background_enabled(),
                autostart: demo().is_none() && trust::autostart_enabled(),
                ..TrustUi::default()
            },
        };
        if started_with_windows() && demo().is_none() {
            cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            journal::info("abierto al iniciar Windows (minimizado)");
        }
        if let Some(name) = demo() {
            // La demostración nunca lee ni muestra los equipos reales de quien la abre.
            trust::demo_fill();
            book::demo_fill();
            crate::tailnet::demo_fill();
            app.apply_demo(&name);
        }
        app
    }

    /// Datos de ejemplo para el modo demostración (ver `demo()`).
    fn apply_demo(&mut self, name: &str) {
        // Nunca pedir el foco ni llamar la atención en una demostración.
        self.consent_seen = true;
        // "protegida": una sesión con la otra PC en la pantalla de bloqueo.
        let name = if name == "protegida" {
            self.shared.remote_protected.store(true, Ordering::Relaxed);
            "session"
        } else {
            name
        };
        let sharing = || Sharing {
            id: Some(482_193_705),
            password: "k7m2qp9x".into(),
            lan: Some("100.64.12.34:47900".into()),
            lan_error: None,
            relay_configured: true,
            relay_problem: None,
            generation: 0,
        };
        match name {
            "share" => {
                self.sharing = Some(sharing());
                *lock(&self.shared.relay_status) = "online".into();
                self.target = "315 870 224".into();
            }
            "connect" => {
                self.target = "100.64.12.34:47900".into();
                self.password = "k7m2qp9x".into();
            }
            // ─── equipos de confianza ───
            // Inicio con las dos listas y la escucha "aunque no esté compartiendo".
            "trust-home" | "tailnet" => {
                self.trust.bg_enabled = true;
                self.trust.background = Some(Background {
                    lan: Some("100.64.12.34:47900".into()),
                    lan_error: None,
                    relay: true,
                    lan_thread: None,
                });
                *lock(&self.shared.trust.bg_status) = "online".into();
            }
            // Permiso para un equipo de confianza (verificado) y para uno sin verificar.
            "consent-trusted" | "consent-who" => {
                self.sharing = Some(sharing());
                *lock(&self.shared.relay_status) = "online".into();
                host::demo_session(true, "servidor intermedio");
                if name == "consent-trusted" {
                    host::demo_trusted(false);
                }
            }
            // Barra roja de un acceso desatendido.
            "banner-unattended" => {
                host::demo_session(false, "servidor intermedio");
                host::demo_trusted(true);
            }
            // "¿Dejar que «...» vuelva a entrar sin contraseña?"
            "pair" | "pair-unattended" => {
                self.sharing = Some(sharing());
                *lock(&self.shared.relay_status) = "online".into();
                host::demo_session(false, "servidor intermedio");
                host::demo_pair();
                self.trust.pair_unattended = name == "pair-unattended";
            }
            "consent" | "banner" | "banner-reconnect" | "offer" => {
                self.sharing = Some(sharing());
                *lock(&self.shared.relay_status) = "online".into();
                host::demo_session(name == "consent", "servidor intermedio");
                if name != "consent" {
                    host::demo_extras(name == "banner-reconnect");
                    self.host_chat_open = true;
                }
                if name == "offer" {
                    crate::transfer::demo_offer();
                    self.host_outcomes.push(crate::transfer::Outcome::Saved {
                        name: "presupuesto 2027.xlsx".into(),
                        path: std::path::PathBuf::from("presupuesto 2027.xlsx"),
                    });
                }
            }
            "session" | "reconnect" | "menu" | "session-pair" => {
                if name == "session-pair" {
                    *lock(&self.shared.trust.pairing) = PairUi::Asked;
                }
                self.chat_open = name == "session";
                self.demo_menu = name == "menu";
                *lock(&self.shared.clip) = Some(ClipSync::start());
                for (mine, text) in [
                    (false, "Hola, ¿me ayudas con la impresora? No imprime nada."),
                    (true, "Claro, ya entro. Déjame revisar la cola de impresión."),
                    (false, "Gracias. Es la del segundo piso."),
                ] {
                    self.shared.push_chat(mine, text.into());
                }
                self.chat_seen = 3;
                self.shared.chat_unread.store(if name == "session" { 0 } else { 1 }, Ordering::Release);
                *lock(&self.shared.upload) = Some(Upload {
                    id: 1,
                    name: "informe trimestral.pdf".into(),
                    size: 4_800_000,
                    sent: 2_150_000,
                    state: UploadState::Sending,
                });
                if name == "reconnect" {
                    *lock(&self.shared.reconnecting) =
                        Some(std::time::Instant::now() - Duration::from_secs(6));
                }
                let (w, h) = (1600usize, 900usize);
                let mut data = Vec::with_capacity(w * h * 3);
                for y in 0..h {
                    for x in 0..w {
                        // Fondo tipo escritorio con una "ventana" clara al centro.
                        let window = (300..1300).contains(&x) && (150..750).contains(&y);
                        let title = window && y < 190;
                        let [r, g, b] = if title {
                            [32, 32, 36]
                        } else if window {
                            [245, 246, 248]
                        } else {
                            [(20 + x / 20) as u8, (60 + y / 12) as u8, 140]
                        };
                        data.extend_from_slice(&[b, g, r]);
                    }
                }
                let _ = lock(&self.shared.view).apply(&FrameUpdate {
                    width: w as u32,
                    height: h as u32,
                    key: true,
                    xor: false,
                    rects: vec![TileRect { x: 0, y: 0, w: w as u16, h: h as u16 }],
                    moves: Vec::new(),
                    data,
                });
                self.shared.frame_w.store(w as u32, Ordering::Relaxed);
                self.shared.frame_h.store(h as u32, Ordering::Relaxed);
                *lock(&self.shared.monitors) = vec![
                    MonitorInfo { index: 0, primary: true, x: 0, y: 0, width: 1920, height: 1080 },
                    MonitorInfo { index: 1, primary: false, x: 1920, y: 0, width: 1600, height: 900 },
                ];
                self.fps = (30.0, 0, 0.0);
                *lock(&self.shared.phase) = Phase::Connected {
                    target: "315870224".into(),
                };
            }
            _ => {}
        }
    }

    fn toast(&mut self, ctx: &egui::Context, text: impl Into<String>, kind: ToastKind) {
        let now = ctx.input(|i| i.time);
        self.toasts.retain(|t| t.kind == ToastKind::Error && t.until.is_none());
        self.toasts.push(Toast {
            text: text.into(),
            kind,
            until: (kind != ToastKind::Error).then_some(now + TOAST_TIME),
        });
    }

    // ─────────── acciones ───────────

    fn connect(&mut self) {
        let target = self.target.trim().to_string();
        let password = self.password.clone();
        if target.is_empty() || password.trim().is_empty() {
            return;
        }
        self.start_connection(target, Credential::Password(password));
    }

    /// Conecta con la contraseña o, si es un equipo de confianza, con su secreto.
    fn start_connection(&mut self, target: String, credential: Credential) {
        self.trust.last = Some((target.clone(), credential.clone()));
        let trusted = matches!(credential, Credential::Trusted(_));
        self.shared.trust.trusted.store(trusted, Ordering::Release);
        *lock(&self.shared.trust.pairing) = PairUi::Idle;
        let shared = Arc::clone(&self.shared);
        let attempt = shared.attempt.fetch_add(1, Ordering::AcqRel) + 1;
        *lock(&shared.phase) = Phase::Connecting {
            target: target.clone(),
        };
        self.texture = None;
        *lock(&shared.view) = ViewState::new();
        self.monitor_index = 0;
        lock(&shared.monitors).clear();
        shared.frame_w.store(0, Ordering::Relaxed);
        shared.frame_h.store(0, Ordering::Relaxed);
        thread::spawn(move || {
            let result = credential.dial(&target);
            if shared.attempt.load(Ordering::Acquire) != attempt {
                return; // cancelado mientras conectaba
            }
            match result {
                Ok((reader_half, writer_half)) => {
                    // Se registra también lo que sale bien: para reconstruir desde esta PC a
                    // qué equipo se conectó y cuándo (auditoría F-11).
                    journal::info(&format!(
                        "conectado a {target} ({}, esperando permiso)",
                        if trusted { "como equipo de confianza, sin contraseña" } else { "contraseña correcta" }
                    ));
                    book::note_connected(&target);
                    *lock(&shared.writer) = Some(writer_half);
                    shared.set_phase_if(
                        attempt,
                        Phase::Waiting {
                            target: target.clone(),
                        },
                    );
                    let watch = Arc::clone(&shared);
                    thread::spawn(move || clipboard_watch(watch, attempt));
                    let pulse = Arc::clone(&shared);
                    thread::spawn(move || {
                        while pulse.attempt.load(Ordering::Acquire) == attempt {
                            thread::sleep(HEARTBEAT);
                            // Sin conexión (reanudando) se espera: la nueva también necesita latidos.
                            if let Some(writer) = lock(&pulse.writer).as_mut() {
                                let _ = write_msg(writer, &Message::Ping { millis: 0 });
                            }
                        }
                    });
                    run_connection(reader_half, &shared, attempt, &target);
                }
                Err(error) => {
                    journal::error(&format!("no pude conectar con {target}: {error}"));
                    shared.set_phase_if(
                        attempt,
                        Phase::Ended {
                            title: "No se pudo conectar".into(),
                            detail: friendly_error(&error),
                            target,
                        },
                    );
                }
            }
        });
    }

    fn disconnect(&mut self) {
        let shared = &self.shared;
        shared.release_keys();
        shared.send(&Message::Bye { reason: REASON_OK });
        if let Some(writer) = lock(&shared.writer).take() {
            writer.shutdown();
        }
        shared.attempt.fetch_add(1, Ordering::AcqRel);
        end_extras(shared);
        *lock(&shared.upload) = None;
        lock(&shared.chat).clear();
        shared.chat_unread.store(0, Ordering::Release);
        self.chat_open = false;
        shared.trust.trusted.store(false, Ordering::Release);
        *lock(&shared.trust.pairing) = PairUi::Idle;
        *lock(&shared.phase) = Phase::Home;
        self.texture = None;
        kb::set_capture(false);
        self.capturing = false;
        if self.chrome.fullscreen {
            self.set_fullscreen(&shared.ctx.clone(), false);
        }
    }

    fn start_sharing(&mut self) {
        // Al compartir, las escuchas de "compartir" atienden también a los equipos de
        // confianza: la escucha aparte se para (si no, las dos pelearían por el ID y el puerto).
        self.stop_background();
        let generation = host::begin_sharing();
        // Mientras se comparte, la PC no se suspende (si se durmiera, nadie podría entrar).
        crate::awake::while_sharing(generation);
        let password = new_password();
        let id = machine_id().ok();
        let (relay, relay_problem) = match relay_config() {
            Ok(config) => (config, None),
            Err(error) => (None, Some(error)),
        };
        let mut sharing = Sharing {
            id,
            password: password.clone(),
            lan: None,
            lan_error: None,
            relay_configured: relay.is_some(),
            relay_problem,
            generation,
        };
        if let (Some(id), Some(relay)) = (id, relay) {
            *lock(&self.shared.relay_status) = "conectando...".into();
            let shared = Arc::clone(&self.shared);
            let status: host::Status = Arc::new(move |text: &str| {
                *lock(&shared.relay_status) = text.to_string();
                shared.ctx.request_repaint();
            });
            let pw = password.clone();
            thread::spawn(move || host::run_relay(&relay, id, &pw, status, generation));
        }
        if self.lan_enabled {
            sharing.start_direct();
        }
        self.sharing = Some(sharing);
    }

    fn stop_sharing(&mut self) {
        host::stop_sharing();
        self.sharing = None;
        lock(&self.shared.relay_status).clear();
    }

    fn set_fullscreen(&mut self, ctx: &egui::Context, on: bool) {
        self.chrome.fullscreen = on;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(on));
        let now = ctx.input(|i| i.time);
        if on {
            self.chrome.visible = true;
            self.chrome.teach_until = now + TEACH_TIME;
            self.chrome.left_at = None;
        }
    }

    fn select_monitor(&mut self, ctx: &egui::Context, index: u8) {
        let info = lock(&self.shared.monitors)
            .iter()
            .find(|m| m.index == index)
            .cloned();
        self.monitor_index = index;
        self.shared.send(&Message::SelectMonitor { index });
        if let Some(m) = info {
            self.toast(
                ctx,
                format!("Pantalla {} · {}×{}", m.index + 1, m.width, m.height),
                ToastKind::Info,
            );
        }
    }

    fn cycle_monitor(&mut self, ctx: &egui::Context, step: i32) {
        let count = lock(&self.shared.monitors).len() as i32;
        if count > 1 {
            let next = (self.monitor_index as i32 + step).rem_euclid(count) as u8;
            self.select_monitor(ctx, next);
        }
    }
}

// ───────────────────────────── red (hilos) ─────────────────────────────

/// Un ID de 9 dígitos va por el servidor intermedio; cualquier otra cosa se toma como IP:puerto
/// de la red local.
fn dial_stream(target: &str) -> io::Result<TcpStream> {
    match parse_id(target) {
        Some(id) => {
            let relay = relay_config()
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?
                .ok_or_else(|| {
                    io::Error::new(
                        ErrorKind::NotFound,
                        "no hay servidor intermedio configurado (falta relay.txt)",
                    )
                })?;
            crate::relay::connect(&relay, id)
        }
        None => {
            // Una IP sola (la que ofrece la lista de Tailscale): sin puerto, se prueban los de
            // RemotoDeks en orden y se usa el primero que contesta.
            if let Ok(ip) = target.trim().parse::<std::net::Ipv4Addr>() {
                return crate::tailnet::connect_scan(ip);
            }
            // IP:puerto de RemotoDeks (lo que guarda la libreta): si la otra PC cambió de puerto
            // desde la última vez, se busca en el resto del rango en vez de fallar.
            if let Ok(addr) = target.trim().parse::<std::net::SocketAddrV4>() {
                if (host::LAN_PORT_FIRST..=host::LAN_PORT_LAST).contains(&addr.port()) {
                    return crate::tailnet::connect_preferring(*addr.ip(), addr.port());
                }
            }
            let addr = target
                .to_socket_addrs()
                .map_err(|_| {
                    io::Error::new(
                        ErrorKind::InvalidInput,
                        "escribe un ID de 9 dígitos o una dirección IP:puerto",
                    )
                })?
                .next()
                .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "dirección sin IP"))?;
            TcpStream::connect_timeout(&addr, Duration::from_secs(8))
        }
    }
}

fn dial(target: &str, password: &str) -> io::Result<(SecureReader, SecureWriter)> {
    crate::session::open(dial_stream(target)?, Role::View, password)
}

/// Cuánto se intenta reanudar tras un corte (lo mismo que espera el anfitrión).
const RECONNECT_FOR: Duration = Duration::from_secs(30);

/// Se cortó la red: vuelve por el mismo camino (relay o directo) con el secreto de un solo uso
/// que dio la otra PC, sin contraseña ni permiso nuevos. `None` si no se pudo en 30 s.
fn reconnect(shared: &Arc<Shared>, attempt: u64, target: &str) -> Option<(SecureReader, SecureWriter)> {
    let token = lock(&shared.resume_token).take()?;
    if let Some(writer) = lock(&shared.writer).take() {
        writer.shutdown();
    }
    // La otra PC suelta sola las teclas de la conexión perdida.
    lock(&shared.held_keys).clear();
    *lock(&shared.reconnecting) = Some(std::time::Instant::now());
    shared.ctx.request_repaint();
    journal::info("se perdió la conexión: intento reanudar la sesión (hasta 30 s)");
    let started = std::time::Instant::now();
    let mut result = None;
    let mut last_error = String::new();
    while started.elapsed() < RECONNECT_FOR && shared.attempt.load(Ordering::Acquire) == attempt {
        match dial_stream(target).and_then(|stream| crate::session::open_resume(stream, &token)) {
            Ok(halves) => {
                journal::info(&format!(
                    "sesión reanudada tras {:.0} s",
                    started.elapsed().as_secs_f32()
                ));
                result = Some(halves);
                break;
            }
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                journal::error("la otra PC no aceptó el secreto para reanudar");
                break;
            }
            Err(error) => {
                let text = error.to_string();
                if text != last_error {
                    journal::info(&format!("todavía no se puede reanudar: {text}"));
                    last_error = text;
                }
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
    *lock(&shared.reconnecting) = None;
    shared.ctx.request_repaint();
    result
}

fn friendly_error(error: &io::Error) -> String {
    match error.kind() {
        ErrorKind::PermissionDenied if error.to_string().contains("contraseña") => {
            "La contraseña no es correcta y ya quedó invalidada. En la otra PC hay que pulsar \
             «Generar contraseña nueva» antes de volver a intentarlo."
                .into()
        }
        ErrorKind::TimedOut => format!("La otra PC no respondió a tiempo ({error})."),
        _ => {
            let mut text = error.to_string();
            if let Some(first) = text.get(0..1) {
                text = first.to_uppercase() + &text[1..];
            }
            text
        }
    }
}

/// Al terminar la sesión: portapapeles apagado y un envío a medias queda como fallido.
fn end_extras(shared: &Shared) {
    shared.remote_protected.store(false, Ordering::Relaxed);
    if lock(&shared.remote_cursor_image).take().is_some() {
        shared.cursor_image_gen.fetch_add(1, Ordering::Relaxed);
    }
    *lock(&shared.clip) = None;
    *lock(&shared.resume_token) = None;
    if let Some(upload) = lock(&shared.upload).as_mut().filter(|u| u.busy()) {
        upload.state = UploadState::Failed("Terminó la sesión".into());
    }
}

/// Cómo terminó la lectura de una conexión.
enum Ended {
    /// La otra PC cerró, rechazó o mandó algo inválido: no se reintenta.
    Final(&'static str, &'static str),
    /// Se cortó la red: se puede intentar reanudar.
    Lost,
}

/// Lee la sesión; si la red se corta, la reanuda y sigue leyendo por la conexión nueva.
fn run_connection(mut stream: SecureReader, shared: &Arc<Shared>, attempt: u64, target: &str) {
    let mut arrived = false;
    let ended = loop {
        match read_session(&mut stream, shared, attempt, target, &mut arrived) {
            Ended::Final(title, detail) => break (title, detail),
            Ended::Lost => {
                // Un envío de archivo a medias no sobrevive al corte (la otra PC lo borra).
                if let Some(upload) = lock(&shared.upload).as_mut().filter(|u| u.busy()) {
                    upload.state = UploadState::Failed("Se cortó la conexión".into());
                }
                let resumed = if arrived {
                    reconnect(shared, attempt, target)
                } else {
                    None
                };
                match resumed {
                    Some((reader, writer)) => {
                        *lock(&shared.writer) = Some(writer);
                        stream = reader;
                    }
                    None => {
                        break (
                            "Se perdió la conexión",
                            if arrived {
                                "La red se cortó y no se pudo reanudar la sesión en 30 segundos."
                            } else {
                                "No llegó nada de la otra PC en 20 segundos o la red se cortó."
                            },
                        )
                    }
                }
            }
        }
    };
    if let Some(writer) = lock(&shared.writer).take() {
        writer.shutdown();
    }
    end_extras(shared);
    shared.set_phase_if(
        attempt,
        Phase::Ended {
            title: ended.0.into(),
            detail: ended.1.into(),
            target: target.to_string(),
        },
    );
}

fn read_session(
    stream: &mut SecureReader,
    shared: &Arc<Shared>,
    attempt: u64,
    target: &str,
    arrived: &mut bool,
) -> Ended {
    let mut mark_connected = |shared: &Shared| {
        if !*arrived {
            *arrived = true;
            shared.set_phase_if(
                attempt,
                Phase::Connected {
                    target: target.to_string(),
                },
            );
        }
    };
    loop {
        if shared.attempt.load(Ordering::Acquire) != attempt {
            return Ended::Final("Sesión terminada", "Te desconectaste.");
        }
        match read_msg(stream) {
            Ok(Message::Frame(update)) => {
                mark_connected(shared);
                if let Err(problem) = lock(&shared.view).apply(&update) {
                    journal::error(&format!("imagen remota inválida: {problem}"));
                    return Ended::Final(
                        "La imagen llegó dañada",
                        "La otra PC mandó una imagen que no se pudo armar. Vuelve a conectar.",
                    );
                }
                shared.frame_w.store(update.width, Ordering::Relaxed);
                shared.frame_h.store(update.height, Ordering::Relaxed);
                shared.frames_in.fetch_add(1, Ordering::Relaxed);
                shared.ctx.request_repaint();
            }
            Ok(Message::Monitors(monitors)) => {
                mark_connected(shared);
                *lock(&shared.monitors) = monitors;
                shared.monitors_changed.store(true, Ordering::Release);
                shared.ctx.request_repaint();
            }
            Ok(
                message @ (Message::ClipboardState { .. }
                | Message::Clipboard { .. }
                | Message::FileAnswer { .. }
                | Message::FileCancel { .. }
                | Message::Resume { .. }
                | Message::Cursor { .. }
                | Message::CursorImage(_)
                | Message::ScreenState { .. }
                | Message::Chat { .. }
                | Message::PairGrant { .. }
                | Message::PairDeny),
            ) => shared.on_extra(message),
            Ok(Message::Bye { reason }) => {
                return match reason {
                    REASON_REJECTED => Ended::Final(
                        "Conexión rechazada",
                        "La persona frente a la otra PC no aceptó la conexión (o no respondió a tiempo).",
                    ),
                    REASON_ENDED => Ended::Final(
                        "Sesión terminada",
                        "La persona frente a la otra PC terminó la sesión.",
                    ),
                    REASON_BUSY => Ended::Final(
                        "La otra PC está ocupada",
                        "Ya tiene otra sesión abierta. Inténtalo cuando termine.",
                    ),
                    _ => Ended::Final("Sesión terminada", "La otra PC cerró la sesión."),
                };
            }
            Ok(_) => {}
            Err(error) => {
                journal::info(&format!("conexión cerrada: {error}"));
                return Ended::Lost;
            }
        }
    }
}

// ───────────────────────────── atajos y chat ─────────────────────────────

/// Teclas especiales que no conviene (o no se puede) pulsar en el teclado propio.
#[derive(Clone, Copy)]
enum Shortcut {
    Keys(&'static str, &'static [u16]),
    Lock,
}

const SC_CTRL: u16 = 0x1D;
const SC_SHIFT: u16 = 0x2A;
const SC_ALT: u16 = 0x38;
const SC_ESC: u16 = 0x01;
const SC_TAB: u16 = 0x0F;
const SC_WIN: u16 = 0x5B | crate::proto::SCAN_EXTENDED;
const SC_R: u16 = 0x13;
const SC_E: u16 = 0x12;

const SHORTCUTS: &[(&str, &str, &[u16])] = &[
    ("Administrador de tareas", "Ctrl+Mayús+Esc", &[SC_CTRL, SC_SHIFT, SC_ESC]),
    ("Cambiar de ventana", "Alt+Tab", &[SC_ALT, SC_TAB]),
    ("Menú Inicio", "tecla Windows", &[SC_WIN]),
    ("Ejecutar", "Win+R", &[SC_WIN, SC_R]),
    ("Explorador de archivos", "Win+E", &[SC_WIN, SC_E]),
];

/// Contenido del menú "Atajos". Devuelve lo elegido.
fn shortcut_menu(ui: &mut egui::Ui) -> Option<Shortcut> {
    ui.set_min_width(290.0);
    let mut chosen = None;
    for (name, keys_text, keys) in SHORTCUTS {
        let text = RichText::new(format!("{name}   ·   {keys_text}")).size(14.0);
        if ui.add(egui::Button::new(text).frame(false)).clicked() {
            chosen = Some(Shortcut::Keys(name, keys));
        }
    }
    ui.separator();
    if ui
        .add(egui::Button::new(RichText::new(format!("{}  Bloquear la PC", icon::LOCK_KEY)).size(14.0)).frame(false))
        .on_hover_text("Como Win+L en la otra PC: para volver a entrar hace falta su contraseña de Windows")
        .clicked()
    {
        chosen = Some(Shortcut::Lock);
    }
    ui.add_enabled(
        false,
        egui::Button::new(RichText::new("Ctrl+Alt+Supr").size(14.0)).frame(false),
    )
    .on_disabled_hover_text(
        "Windows no deja que un programa envíe Ctrl+Alt+Supr: haría falta instalar un servicio \
         en la otra PC. Para bloquearla usa «Bloquear la PC»; para cerrar programas, el \
         Administrador de tareas.",
    );
    ui.label(
        RichText::new("Ctrl+Alt+Supr no se puede enviar (Windows lo reserva).")
            .size(12.0)
            .color(MUTED),
    );
    chosen
}

/// Identificador de la caja de la contraseña (para llevar el cursor ahí desde otras partes).
const PASSWORD_FIELD: &str = "campo-contrasena";

/// Lleva el cursor a la caja de la contraseña, con la dirección ya escrita.
fn ask_password(ctx: &egui::Context, _name: &str) {
    ctx.memory_mut(|mem| mem.request_focus(egui::Id::new(PASSWORD_FIELD)));
}

/// Lo que se le dice a quien pulsó «Conectar» en un equipo que todavía no es de confianza.
fn not_trusted_yet(name: &str) -> String {
    format!(
        "«{name}» todavía no es de confianza: escribe su contraseña esta vez. Ya dentro, pulsa \
         «Recordar esta PC» y la próxima vez entrarás con un solo clic."
    )
}

/// Suelta el foco de cualquier caja de texto de esta ventana. Mientras una caja tiene el foco,
/// el teclado se queda aquí y no se envía a la otra PC.
fn release_text_focus(ctx: &egui::Context) {
    ctx.memory_mut(|mem| {
        if let Some(id) = mem.focused() {
            mem.surrender_focus(id);
        }
    });
}

/// Conversación con la otra persona. Devuelve el texto a enviar si se pulsó Enviar o Intro.
fn chat_view(ui: &mut egui::Ui, lines: &[ChatLine], draft: &mut String, them: &str, height: f32) -> Option<String> {
    egui::ScrollArea::vertical()
        .max_height(height)
        .stick_to_bottom(true)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            if lines.is_empty() {
                ui.label(RichText::new("Todavía no hay mensajes.").size(13.0).color(MUTED));
            }
            for line in lines {
                let layout = if line.mine {
                    Layout::right_to_left(Align::TOP)
                } else {
                    Layout::left_to_right(Align::TOP)
                };
                ui.with_layout(layout, |ui| {
                    egui::Frame::new()
                        .fill(if line.mine { Color32::from_rgb(30, 64, 120) } else { SURFACE_2 })
                        .corner_radius(10)
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_max_width(ui.available_width() * 0.85);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(if line.mine { "Tú" } else { them })
                                        .size(11.0)
                                        .color(MUTED),
                                );
                                // Texto plano: se muestra tal cual, nunca como enlace ni formato.
                                ui.add(egui::Label::new(RichText::new(&line.text).size(14.0)).wrap());
                            });
                        });
                });
            }
        });
    let mut send = false;
    ui.horizontal(|ui| {
        let edit = ui.add(
            egui::TextEdit::singleline(draft)
                .hint_text("Escribe un mensaje…")
                .char_limit(crate::proto::MAX_CHAT_CHARS)
                .desired_width(ui.available_width() - 90.0),
        );
        if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            send = true;
            edit.request_focus();
        }
        if ui.button(format!("{} Enviar", icon::PAPER_PLANE_RIGHT)).clicked() {
            send = true;
        }
    });
    if send && !draft.trim().is_empty() {
        Some(std::mem::take(draft))
    } else {
        None
    }
}

// ───────────────────────────── piezas visuales ─────────────────────────────

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(16)
        .inner_margin(Margin::same(24))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
}

fn heading(ui: &mut egui::Ui, glyph: &str, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        egui::Frame::new()
            .fill(Color32::from_rgba_unmultiplied(59, 130, 246, 36))
            .corner_radius(10)
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                ui.label(RichText::new(glyph).size(20.0).color(ACCENT_HOVER));
            });
        ui.vertical(|ui| {
            ui.label(bold(title, 18.0));
            // Subtítulo solo si aporta algo: menos texto en pantalla.
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).size(13.0).color(MUTED));
            }
        });
    });
    ui.add_space(8.0);
}

fn bold(text: &str, size: f32) -> RichText {
    RichText::new(text).family(FontFamily::Name("bold".into())).size(size)
}

fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let fill = if enabled { ACCENT } else { SURFACE_2 };
    ui.add_enabled(
        enabled,
        egui::Button::new(bold(text, 15.0).color(Color32::WHITE))
            .fill(fill)
            .min_size(Vec2::new(ui.available_width(), 42.0)),
    )
}

fn danger_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).size(14.0))
            .fill(Color32::from_rgb(185, 38, 38)),
    )
}

fn chip(ui: &mut egui::Ui, color: Color32, text: &str) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.14))
        .corner_radius(20)
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(RichText::new("●").size(10.0).color(color));
                ui.label(RichText::new(text).size(12.5).color(TEXT));
            });
        });
}

fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).color(MUTED));
}

// ───────────────────────────── pantallas ─────────────────────────────

impl App {
    fn home(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        // Centrado vertical aproximado: en ventanas altas el contenido no queda pegado arriba.
        ui.add_space(((ui.available_height() - 900.0) * 0.35).clamp(8.0, 140.0));
        ui.horizontal(|ui| {
            ui.label(bold("RemotoDeks", 26.0));
            ui.add_space(6.0);
            chip(ui, SUCCESS, "Cifrado de extremo a extremo");
        });
        ui.add_space(14.0);

        let wide = ui.available_width() >= 820.0;
        if wide {
            ui.columns(2, |cols| {
                self.share_card(&mut cols[0], &ctx);
                self.connect_card(&mut cols[1]);
            });
        } else {
            self.share_card(ui, &ctx);
            ui.add_space(12.0);
            self.connect_card(ui);
        }
        self.trust_row(ui, &ctx);

        // El servidor intermedio solo se menciona si está configurado o tiene un problema.
        let relay_text = match relay_config() {
            Ok(Some(config)) => Some(format!("{}  Servidor intermedio: {}", icon::CLOUD_CHECK, config.addr)),
            Ok(None) => None,
            Err(error) => Some(format!("{}  {}", icon::WARNING, error)),
        };
        if let Some(text) = relay_text {
            ui.add_space(16.0);
            ui.label(RichText::new(text).size(12.5).color(MUTED));
        }
    }

    fn share_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card(ui, |ui| {
            heading(ui, icon::DESKTOP, "Esta PC", "");
            if self.sharing.is_none() {
                // Con un equipo de confianza dentro (entró sin compartir), compartir cortaría
                // su sesión: se espera a que termine.
                let free = host::active_session().is_none();
                if primary_button(ui, &format!("{}  Compartir esta PC", icon::SHARE_NETWORK), free)
                    .on_hover_text(
                        "Genera una contraseña nueva. Cada vez que alguien intente entrar, esta PC \
                         te pedirá permiso.",
                    )
                    .on_disabled_hover_text(
                        "Uno de tus equipos de confianza está conectado. Podrás compartir cuando \
                         termine su sesión.",
                    )
                    .clicked()
                {
                    self.start_sharing();
                }
                ui.add_space(6.0);
                let summary = if !self.lan_enabled {
                    "solo servidor intermedio"
                } else if self.tailscale_only {
                    "directa por Tailscale"
                } else {
                    "directa (red local y Tailscale)"
                };
                egui::CollapsingHeader::new(
                    RichText::new(format!("Opciones · {summary}")).size(13.0).color(MUTED),
                )
                .id_salt("opciones-compartir")
                .default_open(false)
                .show(ui, |ui| {
                let toggled = ui
                    .checkbox(
                        &mut self.lan_enabled,
                        RichText::new("Permitir conexiones directas (red local o Tailscale)")
                            .size(13.5),
                    )
                    .on_hover_text(
                        "Desactivado es más seguro: solo se entra por tu servidor intermedio, \
                         que exige su clave. Actívalo si ambas PCs están en la misma red o \
                         las dos tienen Tailscale con la misma cuenta.",
                    )
                    .changed();
                if toggled {
                    if let Err(error) = crate::paths::set_direct_enabled(self.lan_enabled) {
                        journal::error(&format!("no pude recordar la casilla: {error}"));
                    }
                }
                // Dentro de la conexión directa: aceptar solo Tailscale. Una wifi pública o la
                // red de la oficina también usan IPs privadas; así ni siquiera llegan al saludo.
                ui.horizontal(|ui| {
                    ui.add_space(24.0);
                    let only = ui
                        .add_enabled(
                            self.lan_enabled,
                            egui::Checkbox::new(
                                &mut self.tailscale_only,
                                RichText::new("Solo por Tailscale (recomendado)").size(13.0),
                            ),
                        )
                        .on_hover_text(
                            "Solo tus equipos de Tailscale llegan a esta PC. Desmárcalo solo si \
                             necesitas conectarte desde la misma red local sin Tailscale.",
                        )
                        .changed();
                    if only {
                        host::set_tailscale_only(self.tailscale_only);
                        journal::info(if self.tailscale_only {
                            "conexión directa: solo por Tailscale"
                        } else {
                            "conexión directa: también desde la red local"
                        });
                        if let Err(error) = crate::paths::set_tailscale_only(self.tailscale_only) {
                            journal::error(&format!("no pude recordar la casilla: {error}"));
                        }
                    }
                });
                });
                return;
            }

            let relay_status = lock(&self.shared.relay_status).clone();
            let mut stop = false;
            let mut regenerate = false;
            let mut enable_direct = false;
            if let Some(sharing) = &self.sharing {
                field_label(ui, "Tu ID");
                let id_text = sharing
                    .id
                    .map(format_id)
                    .unwrap_or_else(|| "—".to_string());
                ui.horizontal(|ui| {
                    ui.label(bold(&id_text, 34.0).color(TEXT));
                    if sharing.id.is_some()
                        && ui
                            .button(RichText::new(icon::COPY).size(16.0))
                            .on_hover_text("Copiar ID")
                            .clicked()
                    {
                        ctx.copy_text(id_text.replace(' ', ""));
                        self.toasts.push(Toast {
                            text: "ID copiado".into(),
                            kind: ToastKind::Ok,
                            until: Some(ctx.input(|i| i.time) + TOAST_TIME),
                        });
                    }
                });
                ui.add_space(4.0);
                field_label(ui, "Contraseña de un solo uso");
                let burned = host::password_burned();
                // "Usada" solo se avisa al terminar la sesión: el botón de generar otra la cortaría.
                let notice = match burned {
                    Some(host::Burned::Failed) => Some((
                        WARNING,
                        "Alguien intentó entrar con una contraseña incorrecta. Esta \
                         contraseña ya no sirve y no se acepta ninguna conexión hasta que \
                         generes otra.",
                    )),
                    Some(host::Burned::Used) if host::active_session().is_none() => Some((
                        MUTED,
                        "Esta contraseña ya se usó y no vale para otra conexión. Genera \
                         otra cuando quieras volver a permitir el acceso.",
                    )),
                    _ => None,
                };
                ui.horizontal(|ui| {
                    let shown = RichText::new(&sharing.password)
                        .family(FontFamily::Monospace)
                        .size(26.0);
                    ui.label(if burned.is_some() {
                        shown.strikethrough().color(MUTED)
                    } else {
                        shown.color(ACCENT_HOVER)
                    });
                    if ui
                        .button(RichText::new(icon::COPY).size(16.0))
                        .on_hover_text("Copiar contraseña")
                        .clicked()
                    {
                        ctx.copy_text(sharing.password.clone());
                    }
                    if ui
                        .button(RichText::new(icon::ARROW_CLOCKWISE).size(16.0))
                        .on_hover_text("Generar otra (corta la sesión actual)")
                        .clicked()
                    {
                        regenerate = true;
                    }
                });
                if let Some((color, text)) = notice {
                    let glyph = if color == WARNING { icon::WARNING } else { icon::INFO };
                    ui.label(
                        RichText::new(format!("{glyph}  {text}"))
                            .size(13.0)
                            .color(color),
                    );
                    ui.add_space(4.0);
                    if primary_button(
                        ui,
                        &format!("{}  Generar contraseña nueva", icon::ARROW_CLOCKWISE),
                        true,
                    )
                    .clicked()
                    {
                        regenerate = true;
                    }
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if sharing.relay_configured {
                        let (color, text) = if relay_status == "online" {
                            (SUCCESS, "Servidor intermedio: en línea".to_string())
                        } else if relay_status.starts_with("offline") {
                            (WARNING, "Servidor intermedio: reintentando".to_string())
                        } else {
                            (MUTED, "Servidor intermedio: conectando".to_string())
                        };
                        chip(ui, color, &text);
                    } else {
                        chip(ui, WARNING, "Sin servidor intermedio");
                    }
                    match (&sharing.lan, &sharing.lan_error) {
                        (Some(addr), _) => chip(ui, SUCCESS, &format!("Directa: {addr}")),
                        (None, Some(_)) => chip(ui, DANGER, "Directa: no disponible"),
                        (None, None) => chip(ui, MUTED, "Directa: desactivada"),
                    }
                    if sharing.lan.is_none()
                        && ui
                            .button(RichText::new("Activar conexión directa").size(13.0))
                            .on_hover_text(
                                "Para entrar con IP:puerto (red local o Tailscale). \
                                 No cambia la contraseña.",
                            )
                            .clicked()
                    {
                        enable_direct = true;
                    }
                });
                if let Some(error) = &sharing.lan_error {
                    ui.label(RichText::new(error).size(12.5).color(DANGER));
                }
                if relay_status.starts_with("offline") {
                    ui.label(
                        RichText::new(relay_status.trim_start_matches("offline: "))
                            .size(12.5)
                            .color(WARNING),
                    );
                }
                if let Some(problem) = &sharing.relay_problem {
                    ui.label(RichText::new(problem).size(12.5).color(WARNING));
                }
                ui.add_space(10.0);
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(format!("{}  Dejar de compartir", icon::STOP_CIRCLE))
                                .size(14.0),
                        )
                        .min_size(Vec2::new(ui.available_width(), 38.0)),
                    )
                    .clicked()
                {
                    stop = true;
                }
            }
            if enable_direct {
                self.lan_enabled = true;
                if let Err(error) = crate::paths::set_direct_enabled(true) {
                    journal::error(&format!("no pude recordar la casilla: {error}"));
                }
                if let Some(sharing) = &mut self.sharing {
                    sharing.start_direct();
                }
            }
            if stop {
                self.stop_sharing();
            } else if regenerate {
                self.stop_sharing();
                self.start_sharing();
            }
        });
    }

    fn connect_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            heading(
                ui,
                icon::PLUGS_CONNECTED,
                "Conectar a otra PC",
                "",
            );
            field_label(ui, "ID o IP de la otra PC");
            let id_edit = ui.add(
                egui::TextEdit::singleline(&mut self.target)
                    .hint_text("123 456 789  o  100.x.x.x")
                    .font(FontId::proportional(20.0))
                    .margin(Margin::symmetric(12, 10))
                    // El ancho pedido no incluye el relleno interno (12 + 12).
                    .desired_width(ui.available_width() - 24.0),
            );
            ui.add_space(4.0);
            field_label(ui, "Contraseña");
            let mut submit = false;
            ui.horizontal(|ui| {
                let eye_w = 44.0;
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .id(egui::Id::new(PASSWORD_FIELD))
                        .password(!self.show_password)
                        .hint_text("la que muestra la otra PC")
                        .font(FontId::proportional(18.0))
                        .margin(Margin::symmetric(12, 10))
                        .desired_width(ui.available_width() - eye_w - 10.0 - 24.0),
                );
                let glyph = if self.show_password { icon::EYE_SLASH } else { icon::EYE };
                if ui
                    .add_sized([eye_w, 42.0], egui::Button::new(RichText::new(glyph).size(18.0)))
                    .on_hover_text(if self.show_password { "Ocultar" } else { "Mostrar" })
                    .clicked()
                {
                    self.show_password = !self.show_password;
                }
                if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    submit = true;
                }
            });
            if id_edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                submit = true;
            }

            let target = self.target.trim();
            let valid_target = parse_id(target).is_some()
                || target.contains(':')
                || target.parse::<std::net::Ipv4Addr>().is_ok();
            let ready = valid_target && !self.password.trim().is_empty();
            if !target.is_empty() && !valid_target {
                ui.label(
                    RichText::new("El ID son 9 dígitos (o la IP de la otra PC, con o sin :puerto)")
                        .size(12.5)
                        .color(WARNING),
                );
            }
            ui.add_space(10.0);
            if primary_button(ui, &format!("{}  Conectar", icon::ARROW_RIGHT), ready).clicked()
                || (submit && ready)
            {
                self.connect();
            }
        });
    }

    fn status_screen(&mut self, ui: &mut egui::Ui, phase: &Phase) {
        let mut action = None;
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.28).max(20.0));
            ui.set_max_width(460.0);
            card(ui, |ui| {
                ui.vertical_centered(|ui| match phase {
                    Phase::Connecting { target } | Phase::Waiting { target } => {
                        ui.add(egui::Spinner::new().size(36.0).color(ACCENT));
                        ui.add_space(10.0);
                        let shown = parse_id(target).map(format_id).unwrap_or(target.clone());
                        let (title, detail) = if matches!(phase, Phase::Waiting { .. }) {
                            (
                                "Esperando permiso",
                                if self.shared.trust.trusted.load(Ordering::Acquire) {
                                    "Equipo de confianza verificado. Si la otra PC lo pide, alguien allá tiene que aceptar."
                                } else {
                                    "Contraseña correcta. La persona frente a la otra PC tiene que aceptar."
                                },
                            )
                        } else {
                            ("Conectando", "Buscando la otra PC y acordando el cifrado…")
                        };
                        ui.label(bold(&format!("{title} · {shown}"), 18.0));
                        ui.label(RichText::new(detail).color(MUTED).size(13.5));
                        ui.add_space(12.0);
                        if ui.button("Cancelar").clicked() {
                            action = Some("cancel");
                        }
                    }
                    Phase::Ended { title, detail, target } => {
                        ui.label(RichText::new(icon::PLUGS).size(40.0).color(WARNING));
                        ui.add_space(6.0);
                        ui.label(bold(title, 19.0));
                        ui.label(RichText::new(detail).color(MUTED).size(13.5));
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if !target.is_empty() && ui.button(format!("{}  Reintentar", icon::ARROW_CLOCKWISE)).clicked() {
                                action = Some("retry");
                            }
                            if ui.button("Volver al inicio").clicked() {
                                action = Some("home");
                            }
                        });
                    }
                    _ => {}
                });
            });
        });
        match action {
            Some("cancel") | Some("home") => self.disconnect(),
            Some("retry") => self.retry(),
            _ => {}
        }
    }

    /// Barra de sesión. En ventana va fija; en pantalla completa flota y se esconde sola.
    fn toolbar_contents(&mut self, ui: &mut egui::Ui, target: &str) {
        let ctx = ui.ctx().clone();
        let mut shortcut = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.label(RichText::new(icon::LOCK_SIMPLE).color(SUCCESS).size(16.0))
                .on_hover_text("Cifrado de extremo a extremo: el servidor intermedio no ve nada");
            let shown = parse_id(target).map(format_id).unwrap_or(target.to_string());
            ui.label(bold(&shown, 15.0))
                .on_hover_text("Para enviar un archivo, arrástralo sobre esta ventana.");
            // Indicadores como iconos de color: verde = activo. El detalle, al pasar el ratón.
            let sent = kb::stats().1.saturating_sub(self.kb_base.1);
            let (kb_color, kb_tip) = match self.kb_reason {
                None => (
                    SUCCESS,
                    format!("Teclado → otra PC. Teclas enviadas en esta sesión: {sent}"),
                ),
                Some(reason) => (
                    WARNING,
                    format!("El teclado no va a la otra PC: {reason}. Teclas enviadas: {sent}"),
                ),
            };
            ui.label(RichText::new(icon::KEYBOARD).size(17.0).color(kb_color))
                .on_hover_text(kb_tip);
            let clip_on = lock(&self.shared.clip).is_some();
            let (clip_color, clip_tip) = if clip_on {
                (
                    SUCCESS,
                    "Portapapeles compartido: el texto que copies aquí se puede pegar en la otra \
                     PC, y al revés (solo texto, hasta 1 MB).",
                )
            } else {
                (
                    MUTED,
                    "Portapapeles compartido apagado. Lo enciende la persona frente a la otra PC.",
                )
            };
            ui.label(RichText::new(icon::CLIPBOARD_TEXT).size(17.0).color(clip_color))
                .on_hover_text(clip_tip);
            // Solo llegan imágenes cuando algo cambia allá: con la pantalla quieta no se muestra
            // nada (no significa que vaya lento).
            if self.fps.0 >= 0.5 {
                ui.label(RichText::new(format!("{:.0} img/s", self.fps.0)).size(12.0).color(MUTED))
                    .on_hover_text("Actualizaciones de imagen por segundo: solo se envía lo que cambia.");
            }
            ui.separator();

            let monitors = lock(&self.shared.monitors).clone();
            if monitors.len() > 1 {
                ui.label(RichText::new(icon::MONITOR).size(16.0).color(MUTED));
                for m in &monitors {
                    let selected = m.index == self.monitor_index;
                    let text = RichText::new(format!("{}", m.index + 1)).size(14.0);
                    if ui
                        .add(egui::Button::new(text).selected(selected).min_size(Vec2::new(32.0, 30.0)))
                        .on_hover_text(format!(
                            "Pantalla {} {}· {}×{}",
                            m.index + 1,
                            if m.primary { "(principal) " } else { "" },
                            m.width,
                            m.height
                        ))
                        .clicked()
                    {
                        self.select_monitor(&ctx, m.index);
                    }
                }
                ui.separator();
            }

            let menu = ui.menu_button(
                RichText::new(icon::LIGHTNING).size(16.0),
                |ui| {
                    if let Some(chosen) = shortcut_menu(ui) {
                        shortcut = Some(chosen);
                        ui.close_menu();
                    }
                },
            );
            let menu_open = menu.inner.is_some();
            menu.response.on_hover_text("Atajos: Administrador de tareas, Alt+Tab, Win+R, bloquear la PC…");
            self.chrome.popup_open = menu_open;
            let unread = self.shared.chat_unread.load(Ordering::Acquire);
            let chat_label = if unread > 0 && !self.chat_open {
                format!("{} {unread}", icon::CHAT_CIRCLE_TEXT)
            } else {
                icon::CHAT_CIRCLE_TEXT.to_string()
            };
            self.pair_button(ui, &ctx);
            let chat_text = RichText::new(chat_label).size(16.0);
            if ui
                .add(egui::Button::new(if unread > 0 && !self.chat_open {
                    chat_text.color(WARNING)
                } else {
                    chat_text
                }).selected(self.chat_open))
                .on_hover_text("Mensajes con la persona frente a la otra PC")
                .clicked()
            {
                self.chat_open = !self.chat_open;
            }
            ui.separator();

            let (glyph, tip) = if self.chrome.fullscreen {
                (icon::ARROWS_IN, "Salir de pantalla completa (Ctrl+Alt+Mayús+W)")
            } else {
                (icon::ARROWS_OUT, "Pantalla completa (Ctrl+Alt+Mayús+W)")
            };
            if ui.button(RichText::new(glyph).size(16.0)).on_hover_text(tip).clicked() {
                let on = !self.chrome.fullscreen;
                self.set_fullscreen(&ctx, on);
            }
            if self.chrome.fullscreen {
                let (glyph, tip) = if self.chrome.pinned {
                    (icon::PUSH_PIN_SLASH, "Dejar que la barra se esconda")
                } else {
                    (icon::PUSH_PIN, "Fijar la barra")
                };
                if ui.button(RichText::new(glyph).size(16.0)).on_hover_text(tip).clicked() {
                    self.chrome.pinned = !self.chrome.pinned;
                }
            }
            if danger_button(ui, &format!("{}  Desconectar", icon::X))
                .on_hover_text("Ctrl+Alt+Mayús+Q")
                .clicked()
            {
                self.disconnect();
            }
        });
        if let Some(chosen) = shortcut {
            self.run_shortcut(&ctx, chosen);
        }
    }

    fn run_shortcut(&mut self, ctx: &egui::Context, chosen: Shortcut) {
        match chosen {
            Shortcut::Keys(name, keys) => self.shared.send_combo(name, keys),
            Shortcut::Lock => {
                if self.shared.send(&Message::Lock) {
                    journal::info("pedí bloquear la otra PC");
                    self.toast(ctx, "Se pidió bloquear la otra PC", ToastKind::Info);
                }
            }
        }
    }

    fn session(&mut self, ctx: &egui::Context, target: &str) {
        let now = ctx.input(|i| i.time);
        // FPS de lo que llega.
        let total = self.shared.frames_in.load(Ordering::Relaxed);
        if now - self.fps.2 >= 1.0 {
            self.fps.0 = (total - self.fps.1) as f64 / (now - self.fps.2).max(0.001);
            self.fps.1 = total;
            self.fps.2 = now;
        }

        if !self.chrome.fullscreen {
            egui::TopBottomPanel::top("barra")
                .frame(
                    egui::Frame::new()
                        .fill(SURFACE)
                        .inner_margin(Margin::symmetric(14, 8))
                        .stroke(Stroke::new(1.0_f32, BORDER)),
                )
                .show(ctx, |ui| self.toolbar_contents(ui, target));
            self.chrome.toolbar_rect = None;
        }

        if self.chat_open {
            self.shared.chat_unread.store(0, Ordering::Release);
            let lines = lock(&self.shared.chat).clone();
            let mut close = false;
            let mut outgoing = None;
            egui::SidePanel::right("chat")
                .resizable(false)
                .exact_width(320.0)
                .frame(
                    egui::Frame::new()
                        .fill(SURFACE)
                        .inner_margin(Margin::same(12))
                        .stroke(Stroke::new(1.0_f32, BORDER)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(bold(&format!("{}  Mensajes", icon::CHAT_CIRCLE_TEXT), 15.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.small_button(icon::X).on_hover_text("Cerrar").clicked() {
                                close = true;
                            }
                        });
                    });
                    ui.label(
                        RichText::new(
                            "Mientras escribes aquí, el teclado no se envía a la otra PC. \
                             Haz clic en la pantalla remota para volver a controlarla.",
                        )
                        .size(12.0)
                        .color(MUTED),
                    );
                    ui.add_space(4.0);
                    let height = ui.available_height() - 48.0;
                    outgoing = chat_view(ui, &lines, &mut self.chat_draft, "Otra PC", height);
                });
            if let Some(text) = outgoing {
                if !self.shared.send_chat(&text) {
                    self.chat_draft = text;
                    self.toast(ctx, "No se pudo enviar el mensaje", ToastKind::Error);
                }
            }
            if close {
                self.chat_open = false;
            }
        }

        let mut video_rect = Rect::NOTHING;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(Color32::BLACK))
            .show(ctx, |ui| {
                let area = ui.max_rect();
                let screen = ui.allocate_rect(area, Sense::click_and_drag());
                // Un clic en la pantalla remota devuelve el teclado a la otra PC (sale del chat).
                if screen.clicked() || screen.drag_started() || screen.is_pointer_button_down_on() {
                    release_text_focus(ctx);
                }
                if let Some(texture) = &self.texture {
                    let size = texture.size_vec2();
                    let scale = (area.width() / size.x).min(area.height() / size.y);
                    let shown = size * scale;
                    video_rect = Rect::from_center_size(area.center(), shown);
                    ui.painter().image(
                        texture.id(),
                        video_rect,
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                } else {
                    ui.scope_builder(egui::UiBuilder::new().max_rect(area), |ui| {
                        ui.centered_and_justified(|ui| {
                            ui.add(egui::Spinner::new().size(32.0).color(ACCENT));
                        });
                    });
                }
            });

        if self.chrome.fullscreen {
            self.floating_toolbar(ctx, target, now);
        }
        self.forward_pointer(ctx, video_rect);
        self.show_remote_cursor(ctx, video_rect);
        self.file_drop(ctx);
        self.upload_panel(ctx);
        self.reconnecting_overlay(ctx, video_rect);
        self.protected_overlay(ctx, video_rect);
        if self.demo_menu {
            // Solo demostración: el menú "Atajos" abierto, para revisarlo en una captura.
            egui::Area::new(Id::new("demo_atajos"))
                .fixed_pos(Pos2::new(420.0, 52.0))
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::menu(ui.style()).show(ui, |ui| {
                        let _ = shortcut_menu(ui);
                    });
                });
        }
    }

    /// La red se cortó: la imagen se queda quieta y encima se explica qué pasa.
    /// La otra PC está en una pantalla protegida: en vez de una imagen congelada sin
    /// explicación, se dice qué pasa y qué hacer.
    fn protected_overlay(&mut self, ctx: &egui::Context, video: Rect) {
        if !self.shared.remote_protected.load(Ordering::Relaxed)
            || lock(&self.shared.reconnecting).is_some()
        {
            return;
        }
        if video.width() > 0.0 {
            ctx.layer_painter(egui::LayerId::new(egui::Order::Middle, Id::new("velo-protegida")))
                .rect_filled(video, 0.0, Color32::from_black_alpha(170));
        }
        egui::Area::new(Id::new("pantalla-protegida"))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(SURFACE)
                    .stroke(Stroke::new(1.0_f32, WARNING))
                    .corner_radius(14)
                    .inner_margin(Margin::same(20))
                    .show(ui, |ui| {
                        ui.set_width(400.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new(icon::LOCK_KEY).size(30.0).color(WARNING));
                            ui.add_space(4.0);
                            ui.label(bold("La otra PC está en una pantalla protegida", 18.0));
                        });
                        ui.add_space(4.0);
                        // Párrafo alineado a la izquierda: centrado, egui deja huecos raros.
                        ui.with_layout(Layout::top_down(Align::Min), |ui| {
                            ui.label(
                                RichText::new(
                                    "Windows muestra allá la pantalla de bloqueo, una ventana de permiso de administrador o el protector de pantalla. Windows no deja que RemotoDeks la vea ni la controle hasta que alguien la desbloquee allá. La imagen vuelve sola al salir de ella.",
                                )
                                .size(13.0)
                                .color(MUTED),
                            );
                        });
                    });
            });
    }

    fn reconnecting_overlay(&mut self, ctx: &egui::Context, video: Rect) {
        let Some(since) = *lock(&self.shared.reconnecting) else {
            return;
        };
        ctx.request_repaint_after(Duration::from_millis(250));
        if video.width() > 0.0 {
            ctx.layer_painter(egui::LayerId::new(egui::Order::Middle, Id::new("velo")))
                .rect_filled(video, 0.0, Color32::from_black_alpha(140));
        }
        let left = RECONNECT_FOR.saturating_sub(since.elapsed()).as_secs();
        let mut give_up = false;
        egui::Area::new(Id::new("reconectando"))
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .corner_radius(14)
                    .inner_margin(Margin::same(20))
                    .show(ui, |ui| {
                        ui.set_width(360.0);
                        ui.vertical_centered(|ui| {
                            ui.add(egui::Spinner::new().size(30.0).color(ACCENT));
                            ui.add_space(6.0);
                            ui.label(bold("Reconectando…", 18.0));
                            ui.label(
                                RichText::new(format!(
                                    "Se cortó la red. Se reanuda sola, sin contraseña ni permiso \
                                     nuevos, si vuelve en los próximos {left} s."
                                ))
                                .size(13.0)
                                .color(MUTED),
                            );
                            ui.add_space(8.0);
                            if ui.button("Desconectar").clicked() {
                                give_up = true;
                            }
                        });
                    });
            });
        if give_up {
            self.disconnect();
        }
    }

    /// Archivos arrastrados sobre la ventana de la sesión → se ofrecen a la otra PC.
    fn file_drop(&mut self, ctx: &egui::Context) {
        let (hovering, dropped) = ctx.input(|i| {
            (!i.raw.hovered_files.is_empty(), i.raw.dropped_files.clone())
        });
        if hovering {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, Id::new("soltar")));
            painter.rect_filled(screen, 0.0, Color32::from_black_alpha(150));
            painter.text(
                screen.center(),
                Align2::CENTER_CENTER,
                format!("{}  Suelta el archivo para enviarlo a la otra PC", icon::FILE_ARROW_UP),
                FontId::proportional(22.0),
                Color32::WHITE,
            );
        }
        let Some(file) = dropped.into_iter().next() else {
            return;
        };
        let Some(path) = file.path else {
            return;
        };
        self.offer_file(ctx, path);
    }

    fn offer_file(&mut self, ctx: &egui::Context, path: std::path::PathBuf) {
        if lock(&self.shared.upload).as_ref().is_some_and(Upload::busy) {
            self.toast(ctx, "Espera a que termine el envío en curso", ToastKind::Error);
            return;
        }
        let meta = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => {
                self.toast(ctx, "Solo se pueden enviar archivos, no carpetas", ToastKind::Error);
                return;
            }
            Err(error) => {
                self.toast(ctx, format!("No se pudo leer el archivo: {error}"), ToastKind::Error);
                return;
            }
        };
        let size = meta.len();
        if size > crate::proto::MAX_FILE {
            self.toast(ctx, "El archivo pasa de 2 GB: no se puede enviar", ToastKind::Error);
            return;
        }
        let mut name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archivo".into());
        while name.len() > crate::proto::MAX_FILE_NAME {
            name.pop();
        }
        let mut id_bytes = [0u8; 4];
        let _ = getrandom::getrandom(&mut id_bytes);
        let id = u32::from_le_bytes(id_bytes);
        *lock(&self.shared.upload) = Some(Upload {
            id,
            name: name.clone(),
            size,
            sent: 0,
            state: UploadState::Offered,
        });
        if !self.shared.send(&Message::FileOffer { id, size, name: name.clone() }) {
            *lock(&self.shared.upload) = None;
            self.toast(ctx, "No hay conexión con la otra PC", ToastKind::Error);
            return;
        }
        journal::info(&format!("ofrezco un archivo a la otra PC: {name} ({size} bytes)"));
        let shared = Arc::clone(&self.shared);
        let attempt = shared.attempt.load(Ordering::Acquire);
        thread::spawn(move || upload_file(shared, attempt, id, path, size));
    }

    /// Progreso del archivo que se está enviando, abajo a la izquierda.
    fn upload_panel(&mut self, ctx: &egui::Context) {
        let Some(upload) = lock(&self.shared.upload).clone() else {
            return;
        };
        let mut close = false;
        let mut cancel = false;
        egui::Area::new(Id::new("envio"))
            .anchor(Align2::LEFT_BOTTOM, Vec2::new(16.0, -16.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(SURFACE_2)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .corner_radius(12)
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_width(320.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(icon::FILE_ARROW_UP).size(18.0).color(ACCENT_HOVER));
                            ui.label(bold(&upload.name, 14.0));
                        });
                        let (text, color) = match &upload.state {
                            UploadState::Offered => (
                                "Esperando que la otra PC lo acepte…".to_string(),
                                MUTED,
                            ),
                            UploadState::Sending => (
                                format!(
                                    "Enviando {} de {}",
                                    format_size(upload.sent),
                                    format_size(upload.size)
                                ),
                                TEXT,
                            ),
                            UploadState::Sent => ("Enviado".to_string(), SUCCESS),
                            UploadState::Rejected => ("La otra PC no lo aceptó".to_string(), WARNING),
                            UploadState::Cancelled => ("Cancelado".to_string(), MUTED),
                            UploadState::Failed(why) => (why.clone(), DANGER),
                        };
                        if matches!(upload.state, UploadState::Sending | UploadState::Sent) {
                            let fraction = if upload.size == 0 {
                                1.0
                            } else {
                                upload.sent as f32 / upload.size as f32
                            };
                            ui.add(egui::ProgressBar::new(fraction).desired_height(8.0));
                        }
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(text).size(13.0).color(color));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if upload.busy() {
                                    if ui.small_button("Cancelar").clicked() {
                                        cancel = true;
                                    }
                                } else if ui.small_button(icon::X).clicked() {
                                    close = true;
                                }
                            });
                        });
                    });
            });
        if cancel {
            self.shared.set_upload_state(upload.id, UploadState::Cancelled);
            // Si aún no se aceptó, el hilo no está enviando: el aviso sale desde aquí.
            if upload.state == UploadState::Offered {
                self.shared.send(&Message::FileCancel { id: upload.id });
            }
        }
        if close {
            *lock(&self.shared.upload) = None;
        }
    }

    fn floating_toolbar(&mut self, ctx: &egui::Context, target: &str, now: f64) {
        let (pos, dragging) = ctx.input(|i| (i.pointer.hover_pos(), i.pointer.any_down()));
        let screen = ctx.screen_rect();
        let in_zone = pos.is_some_and(|p| {
            p.y <= screen.top() + 3.0
                && p.x >= screen.left() + screen.width() * 0.3
                && p.x <= screen.left() + screen.width() * 0.7
        });
        let over_bar = match (pos, self.chrome.toolbar_rect) {
            (Some(p), Some(r)) => r.expand(12.0).contains(p),
            _ => false,
        };

        if !self.chrome.visible {
            if in_zone && !dragging {
                let started = *self.chrome.reveal_started.get_or_insert(now);
                if now - started >= REVEAL_DWELL {
                    self.chrome.visible = true;
                    self.chrome.left_at = None;
                }
                ctx.request_repaint_after(Duration::from_millis(60));
            } else {
                self.chrome.reveal_started = None;
            }
        } else {
            let keep = self.chrome.pinned || over_bar || self.chrome.popup_open || now < self.chrome.teach_until;
            if keep {
                self.chrome.left_at = None;
                if now < self.chrome.teach_until {
                    ctx.request_repaint_after(Duration::from_millis(200));
                }
            } else {
                let left = *self.chrome.left_at.get_or_insert(now);
                if now - left >= HIDE_GRACE {
                    self.chrome.visible = false;
                    self.chrome.reveal_started = None;
                    self.chrome.toolbar_rect = None;
                } else {
                    ctx.request_repaint_after(Duration::from_millis(80));
                }
            }
        }

        if self.chrome.visible {
            let response = egui::Area::new(Id::new("barra_flotante"))
                .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 10.0))
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::new()
                        .fill(SURFACE.gamma_multiply(0.96))
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(14)
                        .inner_margin(Margin::symmetric(14, 8))
                        .shadow(egui::epaint::Shadow {
                            offset: [0, 6],
                            blur: 24,
                            spread: 0,
                            color: Color32::from_black_alpha(140),
                        })
                        .show(ui, |ui| self.toolbar_contents(ui, target));
                });
            self.chrome.toolbar_rect = Some(response.response.rect);
        } else {
            // Pestaña mínima: recuerda que la barra existe sin tapar nada.
            let tab = Rect::from_center_size(
                Pos2::new(screen.center().x, screen.top() + 2.0),
                Vec2::new(64.0, 4.0),
            );
            ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, Id::new("pestaña")))
                .rect_filled(tab, 2.0, Color32::from_white_alpha(70));
        }
    }

    /// Ratón: solo sobre la imagen y nunca sobre la barra. Lo que se soltó fuera también se envía,
    /// para que en la otra PC no quede un botón apretado.
    /// Sobre la pantalla remota, el cursor de esta PC toma la forma que tiene en la otra
    /// (manita en un enlace, flechas al redimensionar, texto...). La captura de Windows no
    /// incluye el puntero, así que sin esto siempre se vería la flecha.
    fn show_remote_cursor(&mut self, ctx: &egui::Context, video: Rect) {
        use crate::proto::CursorShape;
        use egui::CursorIcon;
        self.sync_cursor_texture(ctx);
        let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
            return;
        };
        if !video.contains(pos) || self.chrome.toolbar_rect.is_some_and(|r| r.contains(pos)) {
            return;
        }
        // Encima de algo flotante de esta ventana (menú de atajos, avisos, barra en pantalla
        // completa) manda la forma de eso, no la de la otra PC.
        if ctx
            .layer_id_at(pos)
            .is_some_and(|layer| layer.order != egui::Order::Background)
        {
            return;
        }
        // Cursor propio de un programa de la otra PC (p. ej. el de un juego): se esconde el de
        // esta PC y se dibuja su imagen, con el punto de clic justo donde está el ratón. Tamaño
        // real en píxeles, como se ve en la otra PC.
        if let Some((_, texture, size, hot)) = &self.cursor_texture {
            ctx.set_cursor_icon(CursorIcon::None);
            let ppp = ctx.pixels_per_point();
            let top_left = pos - *hot / ppp;
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Tooltip,
                egui::Id::new("cursor-remoto"),
            ));
            painter.image(
                texture.id(),
                Rect::from_min_size(top_left, *size / ppp),
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
            // Que se mueva con el ratón aunque no llegue video nuevo.
            ctx.request_repaint();
            return;
        }
        let shape = CursorShape::from_u8(self.shared.remote_cursor.load(Ordering::Relaxed))
            .unwrap_or(CursorShape::Arrow);
        let icon = match shape {
            CursorShape::Arrow | CursorShape::UpArrow => CursorIcon::Default,
            CursorShape::Text => CursorIcon::Text,
            CursorShape::Wait => CursorIcon::Wait,
            CursorShape::Progress => CursorIcon::Progress,
            CursorShape::Crosshair => CursorIcon::Crosshair,
            CursorShape::Hand => CursorIcon::PointingHand,
            CursorShape::Help => CursorIcon::Help,
            CursorShape::NotAllowed => CursorIcon::NotAllowed,
            CursorShape::Move => CursorIcon::Move,
            CursorShape::ResizeHorizontal => CursorIcon::ResizeHorizontal,
            CursorShape::ResizeVertical => CursorIcon::ResizeVertical,
            CursorShape::ResizeNwSe => CursorIcon::ResizeNwSe,
            CursorShape::ResizeNeSw => CursorIcon::ResizeNeSw,
            CursorShape::Hidden => CursorIcon::None,
        };
        ctx.set_cursor_icon(icon);
    }

    /// Sube a la tarjeta gráfica la imagen del cursor propio cuando cambia (o la quita).
    fn sync_cursor_texture(&mut self, ctx: &egui::Context) {
        let generation = self.shared.cursor_image_gen.load(Ordering::Relaxed);
        if self.cursor_texture.as_ref().map(|t| t.0) == Some(generation)
            || (self.cursor_texture.is_none() && lock(&self.shared.remote_cursor_image).is_none())
        {
            return;
        }
        let image = lock(&self.shared.remote_cursor_image).clone();
        self.cursor_texture = image.filter(|image| image.is_valid()).map(|image| {
            let size = [image.width as usize, image.height as usize];
            let pixels = egui::ColorImage::from_rgba_unmultiplied(size, &image.rgba);
            let texture = ctx.load_texture("cursor-remoto", pixels, egui::TextureOptions::NEAREST);
            (
                generation,
                texture,
                egui::vec2(image.width as f32, image.height as f32),
                egui::vec2(image.hot_x as f32, image.hot_y as f32),
            )
        });
    }

    fn forward_pointer(&mut self, ctx: &egui::Context, video: Rect) {
        let width = self.shared.frame_w.load(Ordering::Relaxed);
        let height = self.shared.frame_h.load(Ordering::Relaxed);
        if width == 0 || height == 0 || video.width() <= 0.0 {
            return;
        }
        let over_bar = |p: Pos2| self.chrome.toolbar_rect.is_some_and(|r| r.contains(p));
        let map = |p: Pos2| -> (i32, i32) {
            let fx = ((p.x - video.min.x) / video.width()).clamp(0.0, 1.0);
            let fy = ((p.y - video.min.y) / video.height()).clamp(0.0, 1.0);
            (
                ((fx * width as f32) as i32).min(width as i32 - 1),
                ((fy * height as f32) as i32).min(height as i32 - 1),
            )
        };
        let usable = |p: Pos2| video.contains(p) && !over_bar(p);
        let events = ctx.input(|i| i.events.clone());
        for event in events {
            match event {
                egui::Event::PointerMoved(p) if usable(p) || self.held_buttons != 0 => {
                    let point = map(p);
                    if self.last_pos != Some(point) {
                        self.last_pos = Some(point);
                        self.shared.send(&Message::Input(Input::MouseMove {
                            x: point.0,
                            y: point.1,
                        }));
                    }
                }
                egui::Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } => {
                    let code = match button {
                        egui::PointerButton::Primary => BUTTON_LEFT,
                        egui::PointerButton::Secondary => BUTTON_RIGHT,
                        egui::PointerButton::Middle => BUTTON_MIDDLE,
                        _ => continue,
                    };
                    let bit = 1u8 << code;
                    if pressed && usable(pos) {
                        let (x, y) = map(pos);
                        self.shared.send(&Message::Input(Input::MouseMove { x, y }));
                        self.shared.send(&Message::Input(Input::MouseButton { button: code, down: true }));
                        self.held_buttons |= bit;
                    } else if !pressed && self.held_buttons & bit != 0 {
                        self.shared.send(&Message::Input(Input::MouseButton { button: code, down: false }));
                        self.held_buttons &= !bit;
                    }
                }
                egui::Event::MouseWheel { unit, delta, .. } => {
                    let over = ctx.input(|i| i.pointer.hover_pos()).is_some_and(usable);
                    if over && delta.y != 0.0 {
                        let notches = match unit {
                            egui::MouseWheelUnit::Line => delta.y,
                            egui::MouseWheelUnit::Page => delta.y * 3.0,
                            egui::MouseWheelUnit::Point => delta.y / 40.0,
                        };
                        let value = (notches * 120.0).round().clamp(-32000.0, 32000.0) as i16;
                        if value != 0 {
                            self.shared.send(&Message::Input(Input::Wheel { delta: value }));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Barra roja del anfitrión y el diálogo de permiso. Se dibujan encima de todo.
    fn host_overlays(&mut self, ctx: &egui::Context) {
        let Some(active) = host::active_session() else {
            self.consent_seen = false;
            self.host_chat_open = false;
            self.host_chat_draft.clear();
            return;
        };
        if active.asking {
            if !self.consent_seen {
                self.consent_seen = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                    egui::UserAttentionType::Critical,
                ));
            }
            let left = 15.0 - active.since.elapsed().as_secs_f32();
            ctx.request_repaint_after(Duration::from_millis(250));
            egui::Modal::new(Id::new("permiso")).show(ctx, |ui| {
                ui.set_width(420.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon::HAND).size(30.0).color(WARNING));
                    ui.label(bold("¿Permitir el acceso a esta PC?", 19.0));
                });
                ui.add_space(6.0);
                consent_details(ui, &active);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Se rechaza solo en {:.0} s", left.max(0.0)))
                        .size(12.5)
                        .color(MUTED),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new(RichText::new("Rechazar").size(15.0)).min_size(Vec2::new(150.0, 40.0)))
                        .clicked()
                    {
                        host::decide(false);
                    }
                    if ui
                        .add(
                            egui::Button::new(bold("Permitir", 15.0).color(Color32::WHITE))
                                .fill(ACCENT)
                                .min_size(Vec2::new(150.0, 40.0)),
                        )
                        .clicked()
                    {
                        host::decide(true);
                    }
                });
            });
        } else {
            let secs = active.since.elapsed().as_secs();
            let mut kick = false;
            ctx.request_repaint_after(Duration::from_secs(1));
            // Un mensaje nuevo abre el chat: el aviso de "PC controlada" nunca lo esconde.
            if host::chat_unread(false) > 0 {
                self.host_chat_open = true;
            }
            let who = if active.who.is_empty() { "alguien sin nombre".to_string() } else { format!("«{}»", active.who) };
            let (fill, glyph, title) = if active.reconnecting {
                (
                    Color32::from_rgb(146, 64, 14),
                    icon::WIFI_SLASH,
                    "Reconectando… nadie controla esta PC mientras tanto".to_string(),
                )
            } else {
                (
                    Color32::from_rgb(127, 29, 29),
                    icon::EYE,
                    format!("Controlada por {who} · {:02}:{:02}", secs / 60, secs % 60),
                )
            };
            let mut toggle_chat = false;
            let mut revoke = false;
            egui::TopBottomPanel::top("controlada")
                .frame(
                    egui::Frame::new()
                        .fill(fill)
                        .inner_margin(Margin::symmetric(16, 8)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(glyph).size(17.0).color(Color32::WHITE));
                        ui.label(bold(&title, 14.0).color(Color32::WHITE))
                            .on_hover_text(format!("Esta PC está siendo vista y controlada · llegó por {}", active.via));
                        // Quién controla: siempre a la vista (también en acceso desatendido).
                        who_badges(ui, &active, &mut revoke);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(format!("{}  Terminar sesión", icon::X_CIRCLE))
                                            .color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(185, 28, 28)),
                                )
                                .clicked()
                            {
                                kick = true;
                            }
                            let mut clip = host::clipboard_enabled();
                            if ui
                                .checkbox(
                                    &mut clip,
                                    RichText::new(icon::CLIPBOARD_TEXT).color(Color32::WHITE).size(16.0),
                                )
                                .on_hover_text(
                                    "Portapapeles compartido: el texto que se copie en una PC se \
                                     puede pegar en la otra (solo texto, hasta 1 MB). Lo que ya \
                                     tenías copiado no se envía.",
                                )
                                .changed()
                            {
                                host::set_clipboard(clip);
                            }
                            let unread = host::chat_unread(false);
                            let label = if unread > 0 {
                                format!("{} {unread}", icon::CHAT_CIRCLE_TEXT)
                            } else {
                                icon::CHAT_CIRCLE_TEXT.to_string()
                            };
                            if ui
                                .add(
                                    egui::Button::new(RichText::new(label).color(Color32::WHITE).size(16.0))
                                        .fill(Color32::from_white_alpha(28))
                                        .selected(self.host_chat_open),
                                )
                                .on_hover_text("Mensajes con quien controla esta PC")
                                .clicked()
                            {
                                toggle_chat = true;
                            }
                        });
                    });
                    if let Some((name, got, total)) = crate::transfer::receiving() {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{}  Recibiendo {name}: {} de {}",
                                    icon::DOWNLOAD_SIMPLE,
                                    format_size(got),
                                    format_size(total)
                                ))
                                .color(Color32::WHITE)
                                .size(13.0),
                            );
                            let fraction = if total == 0 { 1.0 } else { got as f32 / total as f32 };
                            ui.add(egui::ProgressBar::new(fraction).desired_width(220.0).desired_height(8.0));
                        });
                    }
                });
            if toggle_chat {
                self.host_chat_open = !self.host_chat_open;
            }
            if self.host_chat_open {
                host::chat_unread(true);
                let lines = host::chat_lines();
                let mut outgoing = None;
                egui::TopBottomPanel::top("chat_anfitrion")
                    .frame(
                        egui::Frame::new()
                            .fill(SURFACE)
                            .inner_margin(Margin::symmetric(16, 10))
                            .stroke(Stroke::new(1.0_f32, BORDER)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(bold(
                                &format!("{}  Mensajes con quien controla esta PC", icon::CHAT_CIRCLE_TEXT),
                                14.0,
                            ));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button(icon::X).on_hover_text("Ocultar").clicked() {
                                    self.host_chat_open = false;
                                }
                            });
                        });
                        outgoing = chat_view(ui, &lines, &mut self.host_chat_draft, "Visor", 160.0);
                    });
                if let Some(text) = outgoing {
                    if !host::send_chat(&text) {
                        self.host_chat_draft = text;
                    }
                }
            }
            self.file_offer(ctx, &active.via);
            self.pair_modal(ctx);
            if let (true, Some(device)) = (revoke, active.device) {
                match host::revoke_trusted(&device) {
                    Ok(()) => self.toast(
                        ctx,
                        format!("Sesión terminada. «{}» ya no es de confianza.", active.who),
                        ToastKind::Ok,
                    ),
                    Err(error) => self.toast(ctx, format!("No se pudo quitar: {error}"), ToastKind::Error),
                }
            }
            if kick {
                host::end_session();
                // Quien fue expulsado conoce la contraseña: se cambia para que no vuelva a
                // pedir entrada con ella.
                if self.sharing.is_some() {
                    self.stop_sharing();
                    self.start_sharing();
                    self.toast(
                        ctx,
                        "Sesión terminada. Se generó una contraseña nueva.",
                        ToastKind::Ok,
                    );
                }
            }
        }
    }

    /// Sube a la textura lo que cambió desde el último cuadro: todo, o solo esos bloques.
    fn upload_video(&mut self, ctx: &egui::Context) {
        let mut view = lock(&self.shared.view);
        let (w, h) = (view.canvas.width as usize, view.canvas.height as usize);
        if w == 0 || h == 0 || (!view.full && view.dirty.is_empty()) {
            return;
        }
        let same_size = self.texture.as_ref().is_some_and(|t| t.size() == [w, h]);
        if view.full || !same_size {
            let image = ColorImage::from_rgba_unmultiplied([w, h], &view.canvas.rgba);
            match &mut self.texture {
                Some(texture) if same_size => texture.set(image, TextureOptions::LINEAR),
                _ => {
                    self.texture = Some(ctx.load_texture("video", image, TextureOptions::LINEAR));
                }
            }
        } else if let Some(texture) = &mut self.texture {
            for r in &view.dirty {
                let image = ColorImage::from_rgba_unmultiplied(
                    [r.w as usize, r.h as usize],
                    &view.canvas.region(r),
                );
                texture.set_partial([r.x as usize, r.y as usize], image, TextureOptions::LINEAR);
            }
        }
        view.full = false;
        view.dirty.clear();
    }

    /// "Quieren enviarte un archivo": nada se guarda sin este clic.
    fn file_offer(&mut self, ctx: &egui::Context, via: &str) {
        let Some(offer) = crate::transfer::pending_offer() else {
            return;
        };
        egui::Modal::new(Id::new("archivo_entrante")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(icon::FILE_ARROW_DOWN).size(28.0).color(ACCENT_HOVER));
                ui.label(bold("Te quieren enviar un archivo", 18.0));
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "La PC conectada ({via}) quiere enviarte {} ({}).",
                    offer.name,
                    format_size(offer.size)
                ))
                .size(14.0),
            );
            ui.label(
                RichText::new(format!(
                    "Se guardará en Descargas\\{} y Windows lo tratará como descargado de internet.",
                    crate::transfer::FOLDER_NAME
                ))
                .size(12.5)
                .color(MUTED),
            );
            if crate::transfer::looks_executable(&offer.name) {
                ui.label(
                    RichText::new(format!(
                        "{}  Es un programa o script: ábrelo solo si sabes qué es.",
                        icon::WARNING
                    ))
                    .size(13.0)
                    .color(WARNING),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new(RichText::new("Rechazar").size(15.0)).min_size(Vec2::new(150.0, 38.0)))
                    .clicked()
                {
                    host::answer_file(offer.id, false);
                }
                if ui
                    .add(
                        egui::Button::new(bold("Aceptar", 15.0).color(Color32::WHITE))
                            .fill(ACCENT)
                            .min_size(Vec2::new(150.0, 38.0)),
                    )
                    .clicked()
                {
                    host::answer_file(offer.id, true);
                }
            });
        });
    }

    /// Archivos recibidos (o que fallaron): aviso con "Abrir carpeta" hasta cerrarlo.
    fn received_files(&mut self, ctx: &egui::Context) {
        self.host_outcomes.extend(crate::transfer::take_outcomes());
        if self.host_outcomes.is_empty() {
            return;
        }
        let mut close = None;
        egui::Area::new(Id::new("recibidos"))
            .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (i, outcome) in self.host_outcomes.iter().enumerate().rev().take(3) {
                    egui::Frame::new()
                        .fill(SURFACE_2)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(12)
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_width(340.0);
                            match outcome {
                                crate::transfer::Outcome::Saved { name, path } => {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(icon::CHECK_CIRCLE).color(SUCCESS).size(17.0));
                                        ui.label(bold(&format!("Recibido: {name}"), 14.0));
                                    });
                                    ui.horizontal(|ui| {
                                        if ui.button(format!("{}  Abrir carpeta", icon::FOLDER_OPEN)).clicked() {
                                            open_folder_showing(path);
                                        }
                                        if ui.button("Cerrar").clicked() {
                                            close = Some(i);
                                        }
                                    });
                                }
                                crate::transfer::Outcome::Failed { name, reason } => {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(icon::WARNING_CIRCLE).color(DANGER).size(17.0));
                                        ui.label(bold(&format!("No se guardó {name}"), 14.0));
                                    });
                                    ui.label(RichText::new(reason).size(12.5).color(MUTED));
                                    if ui.button("Cerrar").clicked() {
                                        close = Some(i);
                                    }
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
            });
        if let Some(i) = close {
            self.host_outcomes.remove(i);
        }
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        self.toasts.retain(|t| t.until.is_none_or(|u| now < u));
        if self.toasts.is_empty() {
            return;
        }
        if let Some(next) = self.toasts.iter().filter_map(|t| t.until).reduce(f64::min) {
            ctx.request_repaint_after(Duration::from_secs_f64((next - now).max(0.05)));
        }
        let mut close = None;
        egui::Area::new(Id::new("avisos"))
            .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
            .order(egui::Order::Tooltip)
            .show(ctx, |ui| {
                for (i, toast) in self.toasts.iter().enumerate() {
                    let (glyph, color) = match toast.kind {
                        ToastKind::Info => (icon::INFO, ACCENT_HOVER),
                        ToastKind::Ok => (icon::CHECK_CIRCLE, SUCCESS),
                        ToastKind::Error => (icon::WARNING_CIRCLE, DANGER),
                    };
                    egui::Frame::new()
                        .fill(SURFACE_2)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .corner_radius(12)
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(glyph).color(color).size(17.0));
                                ui.label(RichText::new(&toast.text).size(14.0));
                                if toast.until.is_none() && ui.small_button(icon::X).clicked() {
                                    close = Some(i);
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });
        if let Some(i) = close {
            self.toasts.remove(i);
        }
    }
}

// ───────────────────────────── llegar a la PC: equipos de confianza y libreta ─────────────────────────────

/// Texto del aviso de permiso: quién llama y si está verificado.
fn consent_details(ui: &mut egui::Ui, active: &host::ActiveSession) {
    let who = if active.who.is_empty() { "Alguien" } else { active.who.as_str() };
    ui.label(bold(&format!("«{who}» quiere conectarse"), 16.0));
    if active.verified {
        chip(ui, SUCCESS, "Verificado: es uno de tus equipos de confianza");
        ui.label(
            RichText::new(format!(
                "Entra sin contraseña porque lo recordaste antes, pero necesita tu permiso \
                 (llegó por {}). Si no lo esperabas, recházalo y quítalo de tus equipos de \
                 confianza.",
                active.via
            ))
            .size(14.0)
            .color(MUTED),
        );
    } else {
        chip(ui, WARNING, "No verificado: el nombre lo dice la otra PC");
        ui.label(
            RichText::new(format!(
                "Alguien con tu ID y tu contraseña quiere ver y controlar esta PC \
                 (llegó por {}). Si no lo esperabas, recházalo.",
                active.via
            ))
            .size(14.0)
            .color(MUTED),
        );
    }
}

/// Junto al título de la barra roja: si quien controla está verificado, si entró sin permiso
/// (acceso desatendido) y, si es de confianza, el botón para quitarlo. Iconos con explicación.
fn who_badges(ui: &mut egui::Ui, active: &host::ActiveSession, revoke: &mut bool) {
    let (glyph, tip) = if active.verified {
        (icon::SHIELD_CHECK, "Verificado: es uno de tus equipos de confianza")
    } else {
        (icon::WARNING, "Nombre no verificado: lo dice la otra PC")
    };
    ui.label(RichText::new(glyph).size(16.0).color(Color32::WHITE)).on_hover_text(tip);
    if active.unattended {
        ui.label(RichText::new("sin permiso").size(12.5).color(Color32::WHITE))
            .on_hover_text("Acceso desatendido: entró sin que nadie aceptara");
    }
    if active.device.is_some()
        && ui
            .add(
                egui::Button::new(RichText::new(icon::SHIELD_SLASH).color(Color32::WHITE).size(15.0))
                    .fill(Color32::from_white_alpha(28)),
            )
            .on_hover_text(
                "Quitar confianza: termina la sesión y quita a este equipo de tus equipos de \
                 confianza. Para volver a entrar necesitará una contraseña.",
            )
            .clicked()
    {
        *revoke = true;
    }
}

fn row_frame(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(SURFACE_2)
        .corner_radius(10)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
}

/// Lo que se pulsó en la libreta (se aplica después de dibujarla).
enum BookAction {
    Connect(book::Peer),
    /// Un equipo de la lista de Tailscale.
    Tail(crate::tailnet::Device),
    StartRename(String, String),
    Rename(String, String),
    CancelRename,
    Save(String),
    AskForget(String),
    Forget(String),
    CancelForget,
}

impl App {
    /// "Reintentar" con lo mismo que la última vez (contraseña o equipo de confianza).
    fn retry(&mut self) {
        match self.trust.last.clone() {
            Some((target, credential @ Credential::Trusted(_))) => {
                self.start_connection(target, credential)
            }
            _ => self.connect(),
        }
    }

    // ─── escucha "aunque no esté compartiendo" ───

    /// Arranca o para la escucha solo para equipos de confianza según la opción, si se está
    /// compartiendo y si hay algún equipo de confianza.
    fn sync_background(&mut self, ctx: &egui::Context) {
        if demo().is_some() {
            return;
        }
        let now = ctx.input(|i| i.time);
        if self.sharing.is_some() {
            self.trust.idle_since = None;
        } else if self.trust.idle_since.is_none() {
            self.trust.idle_since = Some(now);
        }
        let want = self.trust.bg_enabled && self.sharing.is_none() && trust::any_trusted();
        match (self.trust.background.is_some(), want) {
            (false, true) => {
                // Recién se dejó de compartir: un momento para que se suelte el puerto.
                let settled = self.trust.idle_since.is_some_and(|since| now - since >= 1.0);
                if settled {
                    self.start_background();
                } else {
                    ctx.request_repaint_after(Duration::from_millis(300));
                }
            }
            (true, false) => self.stop_background(),
            _ => {}
        }
    }

    fn start_background(&mut self) {
        let generation = host::begin_trusted_listening();
        // Si la PC se durmiera, nadie podría entrar.
        crate::awake::while_sharing(generation);
        let mut background = Background {
            lan: None,
            lan_error: None,
            relay: false,
            lan_thread: None,
        };
        if let (Ok(id), Ok(Some(relay))) = (machine_id(), relay_config()) {
            background.relay = true;
            *lock(&self.shared.trust.bg_status) = "conectando...".into();
            let shared = Arc::clone(&self.shared);
            let status: host::Status = Arc::new(move |text: &str| {
                *lock(&shared.trust.bg_status) = text.to_string();
                shared.ctx.request_repaint();
            });
            thread::spawn(move || {
                host::run_relay(&relay, id, host::TRUSTED_ONLY, status, generation)
            });
        }
        if self.lan_enabled {
            match host::open_lan() {
                Ok((listener, announce)) => {
                    background.lan = Some(announce);
                    background.lan_thread = Some(thread::spawn(move || {
                        if let Err(error) =
                            host::accept_loop(listener, false, host::TRUSTED_ONLY, generation)
                        {
                            journal::error(&format!("la escucha de equipos de confianza falló: {error}"));
                        }
                    }));
                }
                Err(error) => background.lan_error = Some(error.to_string()),
            }
        }
        journal::info("escuchando SOLO a los equipos de confianza (sin compartir; las contraseñas no sirven)");
        self.trust.background = Some(background);
    }

    fn stop_background(&mut self) {
        let Some(background) = self.trust.background.take() else {
            return;
        };
        host::stop_trusted_listening();
        lock(&self.shared.trust.bg_status).clear();
        // Se espera a que suelte el puerto de la red local (como mucho ~150 ms), para que
        // "Compartir" lo vuelva a tomar y la dirección guardada siga sirviendo.
        if let Some(handle) = background.lan_thread {
            let _ = handle.join();
        }
        journal::info("dejé de escuchar a los equipos de confianza por separado");
    }

    // ─── "Recordar esta PC" (visor) ───

    fn pair_toasts(&mut self, ctx: &egui::Context) {
        let state = lock(&self.shared.trust.pairing).clone();
        if state == self.trust.pair_seen {
            return;
        }
        self.trust.pair_seen = state.clone();
        match state {
            PairUi::Granted(name) => self.toast(
                ctx,
                format!(
                    "Listo: «{name}» te recuerda. La próxima vez entra desde «Mis equipos», sin contraseña."
                ),
                ToastKind::Ok,
            ),
            PairUi::Denied => self.toast(
                ctx,
                "La otra PC no quiso recordar este equipo (o nadie respondió).",
                ToastKind::Info,
            ),
            PairUi::Failed(error) => self.toast(ctx, error, ToastKind::Error),
            PairUi::Idle | PairUi::Asked => {}
        }
    }

    fn pair_button(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.shared.trust.trusted.load(Ordering::Acquire) {
            ui.label(RichText::new(icon::SHIELD_CHECK).size(16.0).color(SUCCESS))
                .on_hover_text("Entraste como equipo de confianza (sin contraseña)");
            return;
        }
        let state = lock(&self.shared.trust.pairing).clone();
        match state {
            PairUi::Asked => {
                ui.add_enabled(
                    false,
                    egui::Button::new(RichText::new(format!("{}  Esperando…", icon::STAR)).size(14.0)),
                )
                .on_disabled_hover_text("Alguien en la otra PC tiene que aceptar");
            }
            PairUi::Granted(_) => {
                ui.label(RichText::new(icon::SHIELD_CHECK).size(16.0).color(SUCCESS))
                    .on_hover_text("Esta PC te recuerda: la próxima vez entras sin contraseña");
            }
            _ => {
                if ui
                    .button(RichText::new(format!("{}  Recordar", icon::STAR)).size(14.0))
                    .on_hover_text(
                        "Pide a la otra PC que te deje volver a entrar sin contraseña. Alguien \
                         allá tiene que aceptarlo; no se guarda ninguna contraseña.",
                    )
                    .clicked()
                {
                    if self.shared.send(&Message::PairRequest) {
                        *lock(&self.shared.trust.pairing) = PairUi::Asked;
                        journal::info("pedí a la otra PC que recuerde este equipo");
                        self.toast(
                            ctx,
                            "Pedido enviado: alguien en la otra PC tiene que aceptarlo.",
                            ToastKind::Info,
                        );
                    } else {
                        self.toast(ctx, "No se pudo enviar el pedido", ToastKind::Error);
                    }
                }
            }
        }
    }

    // ─── "¿Dejar que «…» vuelva a entrar sin contraseña?" (anfitrión) ───

    fn pair_modal(&mut self, ctx: &egui::Context) {
        let Some(ask) = host::pending_pair() else {
            // Cada pregunta empieza con el acceso sin permiso MARCADO (decisión del usuario):
            // el permiso es de PC a PC, solo ese equipo y solo en esta PC.
            if demo().is_none() {
                self.trust.pair_unattended = true;
            }
            return;
        };
        ctx.request_repaint_after(Duration::from_millis(250));
        let left = host::PAIR_TIMEOUT.as_secs_f32() - ask.since.elapsed().as_secs_f32();
        let who = if ask.who.is_empty() { "este equipo".to_string() } else { ask.who.clone() };
        let mut answer = None;
        egui::Modal::new(Id::new("emparejar")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(icon::SHIELD_CHECK).size(28.0).color(ACCENT_HOVER));
                ui.add(
                    egui::Label::new(bold(
                        &format!("¿Dejar que «{who}» vuelva a entrar sin contraseña?"),
                        18.0,
                    ))
                    .wrap(),
                );
            });
            ui.add_space(4.0);
            chip(ui, WARNING, "No verificado: el nombre lo dice la otra PC");
            ui.label(
                RichText::new(format!(
                    "Quien está conectado ahora pide que esta PC lo recuerde. El permiso es de PC \
                     a PC: vale SOLO para «{who}» y SOLO para entrar a esta PC; no sirve para \
                     ningún otro equipo. Puedes quitarlo cuando quieras en «Equipos de confianza»."
                ))
                .size(13.5)
                .color(MUTED),
            );
            ui.add_space(6.0);
            ui.checkbox(
                &mut self.trust.pair_unattended,
                RichText::new("…y sin que nadie tenga que aceptar (acceso desatendido)").size(14.0),
            );
            if self.trust.pair_unattended {
                ui.label(
                    RichText::new(format!(
                        "{}  «{who}» podrá entrar a esta PC sin contraseña y sin esperar permiso, \
                         aunque no haya nadie enfrente. Siempre verás la barra roja con su nombre y \
                         el botón «Terminar sesión».",
                        icon::WARNING
                    ))
                    .size(13.0)
                    .color(WARNING),
                );
            } else {
                ui.label(
                    RichText::new("Entrará sin contraseña, pero se te pedirá permiso en pantalla cada vez.")
                        .size(13.0)
                        .color(MUTED),
                );
            }
            ui.label(
                RichText::new(format!("Se responde «No» solo en {:.0} s", left.max(0.0)))
                    .size(12.5)
                    .color(MUTED),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new(RichText::new("No").size(15.0)).min_size(Vec2::new(150.0, 40.0)))
                    .clicked()
                {
                    answer = Some(false);
                }
                if ui
                    .add(
                        egui::Button::new(bold("Sí, recordar", 15.0).color(Color32::WHITE))
                            .fill(ACCENT)
                            .min_size(Vec2::new(150.0, 40.0)),
                    )
                    .clicked()
                {
                    answer = Some(true);
                }
            });
        });
        if let Some(accept) = answer {
            let unattended = accept && self.trust.pair_unattended;
            self.trust.pair_unattended = true;
            match host::answer_pair(accept, unattended) {
                Ok(Some(name)) => self.toast(
                    ctx,
                    format!("«{name}» quedó como equipo de confianza"),
                    ToastKind::Ok,
                ),
                Ok(None) => {}
                Err(error) => self.toast(ctx, error, ToastKind::Error),
            }
        }
    }

    // ─── inicio: equipos de confianza (anfitrión) y libreta (visor) ───

    fn trust_row(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(12.0);
        if ui.available_width() >= 820.0 {
            ui.columns(2, |cols| {
                self.trusted_card(&mut cols[0], ctx);
                self.book_card(&mut cols[1], ctx);
            });
        } else {
            self.trusted_card(ui, ctx);
            ui.add_space(12.0);
            self.book_card(ui, ctx);
        }
    }

    fn trusted_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let devices = trust::list();
        let mut remove = None;
        let mut toggle = None;
        let mut background = self.trust.bg_enabled;
        let mut autostart = self.trust.autostart;
        card(ui, |ui| {
            heading(ui, icon::SHIELD_CHECK, "Equipos de confianza", "");
            if devices.is_empty() {
                ui.label(RichText::new("Ninguno todavía").size(13.0).color(MUTED)).on_hover_text(
                    "Durante una sesión, quien se conecta puede pedir «Recordar esta PC» y tú \
                     decides si aceptas.",
                );
            }
            // Una fila por equipo: nombre y último acceso a la izquierda; "sin permiso" y quitar
            // a la derecha. Los detalles van en las explicaciones al pasar el ratón.
            for device in &devices {
                row_frame(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .small_button(RichText::new(icon::TRASH).size(14.0))
                                .on_hover_text(
                                    "Quitar: deja de ser de confianza al instante. Si está \
                                     conectado, se corta su sesión.",
                                )
                                .clicked()
                            {
                                remove = Some(device.id);
                            }
                            let mut unattended = device.unattended;
                            let text = RichText::new("Sin permiso").size(12.5);
                            if ui
                                .checkbox(&mut unattended, if device.unattended { text.color(WARNING) } else { text.color(MUTED) })
                                .on_hover_text(
                                    "Entra sin que nadie pulse «Permitir». Igual se ve la barra \
                                     roja con su nombre y se puede terminar la sesión.",
                                )
                                .changed()
                            {
                                toggle = Some((device.id, unattended));
                            }
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.add(egui::Label::new(bold(&device.name, 14.5)).truncate())
                                    .on_hover_text(format!(
                                        "De confianza desde {} · último acceso: {}",
                                        ago(device.since),
                                        ago(device.last)
                                    ));
                                ui.label(RichText::new(ago(device.last)).size(12.0).color(MUTED));
                            });
                        });
                    });
                });
            }
            ui.add_space(4.0);
            let summary = if self.trust.bg_enabled {
                "escucha aunque no compartas"
            } else {
                "solo al compartir"
            };
            egui::CollapsingHeader::new(
                RichText::new(format!("Opciones · {summary}")).size(13.0).color(MUTED),
            )
            .id_salt("opciones-confianza")
            .default_open(false)
            .show(ui, |ui| {
            ui.checkbox(
                &mut background,
                RichText::new("Dejarlos entrar aunque no esté compartiendo").size(13.0),
            )
            .on_hover_text(
                "Con RemotoDeks abierto, esta PC escucha SOLO a tus equipos de confianza (las \
                 contraseñas siguen necesitando «Compartir esta PC»). Mientras tanto la PC no \
                 se suspende.",
            );
            if self.trust.bg_enabled {
                // Un estado por línea: los chips no se ajustan solos al ancho.
                let mut states: Vec<(Color32, String)> = Vec::new();
                match &self.trust.background {
                    Some(listening) => {
                        if listening.relay {
                            let status = lock(&self.shared.trust.bg_status).clone();
                            states.push(if status == "online" {
                                (SUCCESS, "Escuchando por el servidor intermedio".into())
                            } else if status.starts_with("offline") {
                                (WARNING, "Servidor intermedio: reintentando".into())
                            } else {
                                (MUTED, "Servidor intermedio: conectando".into())
                            });
                        }
                        match (&listening.lan, &listening.lan_error) {
                            (Some(addr), _) => states.push((SUCCESS, format!("Directa: {addr}"))),
                            (None, Some(_)) => states.push((DANGER, "Directa: no disponible".into())),
                            (None, None) => {}
                        }
                        if !listening.relay && listening.lan.is_none() {
                            states.push((WARNING, "Sin servidor ni conexión directa: nadie llega".into()));
                        }
                    }
                    None if self.sharing.is_some() => {
                        states.push((MUTED, "Ahora entran por «Compartir esta PC»".into()))
                    }
                    None if devices.is_empty() => {
                        states.push((MUTED, "Escuchará cuando tengas un equipo".into()))
                    }
                    None => states.push((MUTED, "Preparando…".into())),
                }
                ui.horizontal_wrapped(|ui| {
                    for (color, text) in states {
                        chip(ui, color, &text);
                    }
                });
                ui.checkbox(&mut autostart, RichText::new("Abrir al iniciar Windows").size(13.0))
                    .on_hover_text(
                        "Se abre minimizado al entrar en tu cuenta de Windows, para que tus \
                         equipos de confianza puedan llegar. Solo para tu usuario; no pide \
                         administrador.",
                    );
            }
            });
        });
        if let Some(id) = remove {
            match host::revoke_trusted(&id) {
                Ok(()) => self.toast(ctx, "Equipo quitado: ya no puede entrar", ToastKind::Ok),
                Err(error) => self.toast(ctx, format!("No se pudo quitar: {error}"), ToastKind::Error),
            }
        }
        if let Some((id, on)) = toggle {
            if let Err(error) = trust::set_unattended(&id, on) {
                self.toast(ctx, format!("No se pudo guardar: {error}"), ToastKind::Error);
            }
        }
        if background != self.trust.bg_enabled && demo().is_none() {
            match trust::set_background_enabled(background) {
                Ok(()) => self.trust.bg_enabled = background,
                Err(error) => self.toast(ctx, format!("No se pudo guardar: {error}"), ToastKind::Error),
            }
            // Sin escucha, abrir con Windows ya no sirve de nada.
            if !background && self.trust.autostart {
                autostart = false;
            }
        }
        if autostart != self.trust.autostart && demo().is_none() {
            match trust::set_autostart(autostart) {
                Ok(()) => self.trust.autostart = autostart,
                Err(error) => self.toast(ctx, format!("No se pudo cambiar el inicio con Windows: {error}"), ToastKind::Error),
            }
        }
    }

    fn book_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let peers = book::peers();
        // Equipos de tu red Tailscale (se pregunta en segundo plano, sin bloquear la ventana).
        crate::tailnet::refresh();
        let tail = crate::tailnet::view();
        ctx.request_repaint_after(Duration::from_secs(5));
        let mut action = None;
        let mut save_name = false;
        let mut cancel_name = false;
        card(ui, |ui| {
            heading(ui, icon::ADDRESS_BOOK, "Mis equipos", "");
            ui.horizontal(|ui| match &mut self.trust.name_draft {
                None => {
                    ui.label(
                        RichText::new(format!("Te ven como «{}»", trust::my_name()))
                            .size(12.5)
                            .color(MUTED),
                    )
                    .on_hover_text("El nombre con el que te ven las otras PCs al conectarte. Nunca se guarda una contraseña.");
                    if ui
                        .small_button(icon::PENCIL_SIMPLE)
                        .on_hover_text("Cambiar cómo te ven (p. ej. «Ángel · PC-CASA»)")
                        .clicked()
                    {
                        self.trust.name_draft = Some(trust::my_name());
                    }
                }
                Some(draft) => {
                    let edit = ui.add(
                        egui::TextEdit::singleline(draft)
                            .char_limit(crate::proto::MAX_NAME_CHARS)
                            .desired_width(220.0),
                    );
                    if ui.small_button(icon::CHECK).on_hover_text("Guardar").clicked()
                        || (edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                    {
                        save_name = true;
                    }
                    if ui.small_button(icon::X).on_hover_text("Cancelar").clicked() {
                        cancel_name = true;
                    }
                }
            });
            ui.add_space(4.0);
            // ─── En tu red Tailscale: las otras PCs Windows y si están en línea ───
            if !matches!(tail, crate::tailnet::View::NotInstalled) {
                use crate::tailnet::View as Tail;
                ui.add_space(4.0);
                ui.label(bold("En tu red Tailscale", 13.5)).on_hover_text(
                    "Verde: la PC está encendida con Tailscale. Para entrar, RemotoDeks debe estar \
                     abierto allá.",
                );
                let note = |ui: &mut egui::Ui, text: &str| {
                    ui.label(RichText::new(text).size(12.5).color(MUTED));
                };
                match &tail {
                    Tail::Unknown => note(ui, "Buscando…"),
                    Tail::Off => note(ui, "Tailscale está apagado o sin sesión."),
                    Tail::Ready(devices) if devices.is_empty() => {
                        note(ui, "No hay otras PCs con Windows.")
                    }
                    Tail::Ready(devices) => {
                        for device in devices.iter().take(8) {
                            let is_trusted = peers
                                .iter()
                                .any(|p| p.trust.is_some() && book::host_of(&p.target) == device.ip);
                            row_frame(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let button = egui::Button::new(
                                            RichText::new("Conectar").color(Color32::WHITE).size(13.0),
                                        )
                                        .fill(ACCENT);
                                        let tip = if !device.online {
                                            "Sin conexión: esa PC está apagada o sin Tailscale"
                                        } else if is_trusted {
                                            "Entra sin contraseña (equipo de confianza)"
                                        } else {
                                            "Pone la dirección arriba: falta la contraseña que muestra esa PC"
                                        };
                                        if ui
                                            .add_enabled(device.online, button)
                                            .on_hover_text(tip)
                                            .on_disabled_hover_text(tip)
                                            .clicked()
                                        {
                                            action = Some(BookAction::Tail(device.clone()));
                                        }
                                        // Punto de estado, nombre, escudo si es de confianza e IP: una línea.
                                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            let (dot, state) = if device.online {
                                                (SUCCESS, "En línea")
                                            } else {
                                                (MUTED, "Sin conexión")
                                            };
                                            ui.label(RichText::new("●").size(11.0).color(dot)).on_hover_text(state);
                                            ui.add(egui::Label::new(bold(&device.name, 14.5)).truncate());
                                            if is_trusted {
                                                ui.label(RichText::new(icon::SHIELD_CHECK).size(14.0).color(SUCCESS))
                                                    .on_hover_text("De confianza: entra sin contraseña");
                                            }
                                            ui.label(RichText::new(&device.ip).size(12.0).color(MUTED));
                                        });
                                    });
                                });
                            });
                        }
                    }
                    Tail::NotInstalled => {}
                }
                ui.add_space(8.0);
                if !peers.is_empty() {
                    ui.label(bold("Mis conexiones", 13.5));
                }
            }
            if peers.is_empty() {
                ui.label(RichText::new("Aún no te has conectado a ninguna PC.").size(12.5).color(MUTED))
                    .on_hover_text(
                        "Durante una sesión, pulsa «Recordar esta PC» para poder volver sin \
                         contraseña.",
                    );
            }
            for peer in &peers {
                row_frame(ui, |ui| {
                    if let Some((target, draft)) = &mut self.trust.renaming {
                        if *target == peer.target {
                            ui.horizontal(|ui| {
                                let edit = ui.add(
                                    egui::TextEdit::singleline(draft)
                                        .char_limit(crate::proto::MAX_NAME_CHARS)
                                        .desired_width(ui.available_width() - 90.0),
                                );
                                if ui.small_button(icon::CHECK).on_hover_text("Guardar").clicked()
                                    || (edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)))
                                {
                                    action = Some(BookAction::Rename(target.clone(), draft.clone()));
                                }
                                if ui.small_button(icon::X).on_hover_text("Cancelar").clicked() {
                                    action = Some(BookAction::CancelRename);
                                }
                            });
                            return;
                        }
                    }
                    ui.horizontal(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if peer.trust.is_some() { "Conectar" } else { "Con contraseña" })
                                            .color(Color32::WHITE)
                                            .size(13.0),
                                    )
                                    .fill(ACCENT),
                                )
                                .on_hover_text(if peer.trust.is_some() {
                                    "Entra sin contraseña (equipo de confianza)"
                                } else {
                                    "Pone la dirección arriba: falta la contraseña que muestra esa PC"
                                })
                                .clicked()
                            {
                                action = Some(BookAction::Connect(peer.clone()));
                            }
                            let forget_tip = if peer.trust.is_some() {
                                "Olvidar esta PC (y su permiso para entrar sin contraseña)"
                            } else {
                                "Quitar de la libreta"
                            };
                            if ui.small_button(icon::TRASH).on_hover_text(forget_tip).clicked() {
                                action = Some(BookAction::AskForget(peer.target.clone()));
                            }
                            if ui.small_button(icon::PENCIL_SIMPLE).on_hover_text("Renombrar").clicked() {
                                action = Some(BookAction::StartRename(peer.target.clone(), peer.name.clone()));
                            }
                            if !peer.saved
                                && peer.trust.is_none()
                                && ui.small_button(icon::STAR).on_hover_text("Guardar en la libreta").clicked()
                            {
                                action = Some(BookAction::Save(peer.target.clone()));
                            }
                            // Escudo si es de confianza, nombre y cuándo: una línea. La dirección y
                            // los detalles, al pasar el ratón por el nombre.
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if peer.trust.is_some() {
                                    ui.label(RichText::new(icon::SHIELD_CHECK).size(14.0).color(SUCCESS))
                                        .on_hover_text("De confianza: entra sin contraseña");
                                }
                                let unattended = peer.trust.as_ref().is_some_and(|t| t.unattended);
                                let details = format!(
                                    "{}{}{} · última conexión: {}",
                                    book::shown_target(&peer.target),
                                    if peer.trust.is_none() && !peer.saved { " · reciente" } else { "" },
                                    if unattended { " · entra sin pedir permiso" } else { "" },
                                    ago(peer.last)
                                );
                                ui.add(egui::Label::new(bold(&peer.name, 14.5)).truncate())
                                    .on_hover_text(details);
                                ui.label(RichText::new(ago(peer.last)).size(12.0).color(MUTED));
                            });
                        });
                    });
                    if self.trust.confirm_forget.as_deref() == Some(peer.target.as_str()) {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(if peer.trust.is_some() {
                                    "¿Olvidar esta PC? Para volver a entrar hará falta su contraseña."
                                } else {
                                    "¿Quitarla de la libreta?"
                                })
                                .size(13.0)
                                .color(WARNING),
                            );
                            if danger_button(ui, if peer.trust.is_some() { "Olvidar" } else { "Quitar" }).clicked() {
                                action = Some(BookAction::Forget(peer.target.clone()));
                            }
                            if ui.button("Cancelar").clicked() {
                                action = Some(BookAction::CancelForget);
                            }
                        });
                    }
                });
            }
        });
        if save_name {
            if let Some(draft) = self.trust.name_draft.take() {
                match trust::set_my_name(&draft) {
                    Ok(name) => self.toast(ctx, format!("Ahora te ven como «{name}»"), ToastKind::Ok),
                    Err(error) => {
                        self.trust.name_draft = Some(draft);
                        self.toast(ctx, error, ToastKind::Error);
                    }
                }
            }
        }
        if cancel_name {
            self.trust.name_draft = None;
        }
        let Some(action) = action else {
            return;
        };
        let result = match action {
            BookAction::Tail(device) => {
                // Si ya es de confianza, entra sin contraseña por su dirección guardada.
                let trusted = peers
                    .iter()
                    .find(|p| book::host_of(&p.target) == device.ip && p.trust.is_some());
                match trusted {
                    Some(peer) => {
                        let trust = peer.trust.clone().expect("comprobado arriba");
                        self.start_connection(peer.target.clone(), Credential::Trusted(trust));
                    }
                    None => {
                        self.target = device.ip.clone();
                        self.password.clear();
                        ask_password(ctx, &device.name);
                        self.toast(ctx, not_trusted_yet(&device.name), ToastKind::Info);
                    }
                }
                Ok(())
            }
            BookAction::Connect(peer) => {
                match peer.trust {
                    Some(trust) => self.start_connection(peer.target, Credential::Trusted(trust)),
                    None => {
                        self.target = book::shown_target(&peer.target);
                        self.password.clear();
                        ask_password(ctx, &peer.name);
                        self.toast(ctx, not_trusted_yet(&peer.name), ToastKind::Info);
                    }
                }
                Ok(())
            }
            BookAction::StartRename(target, name) => {
                self.trust.renaming = Some((target, name));
                Ok(())
            }
            BookAction::Rename(target, name) => {
                let result = book::rename(&target, &name).map(|_| ());
                if result.is_ok() {
                    self.trust.renaming = None;
                }
                result
            }
            BookAction::CancelRename => {
                self.trust.renaming = None;
                Ok(())
            }
            BookAction::Save(target) => book::save(&target, None),
            BookAction::AskForget(target) => {
                self.trust.confirm_forget = Some(target);
                Ok(())
            }
            BookAction::Forget(target) => {
                self.trust.confirm_forget = None;
                book::remove(&target)
            }
            BookAction::CancelForget => {
                self.trust.confirm_forget = None;
                Ok(())
            }
        };
        if let Err(error) = result {
            self.toast(ctx, error, ToastKind::Error);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.upload_video(ctx);
        self.sync_background(ctx);
        self.pair_toasts(ctx);

        let phase = self.shared.phase();
        let connected = matches!(phase, Phase::Connected { .. });
        if let Phase::Connected { target } = &phase {
            let attempt = self.shared.attempt.load(Ordering::Acquire);
            if self.announced != attempt {
                self.announced = attempt;
                // Recién conectado: el teclado va a la otra PC, no a la caja de la contraseña.
                release_text_focus(ctx);
                let shown = parse_id(target).map(format_id).unwrap_or(target.clone());
                self.toast(ctx, format!("Conectado a {shown} · cifrado"), ToastKind::Ok);
            }
        }

        // Atajos del teclado capturado.
        let hotkeys: Vec<Hotkey> = lock(&self.shared.hotkeys).drain(..).collect();
        for hotkey in hotkeys {
            match hotkey {
                Hotkey::Quit if connected => self.disconnect(),
                Hotkey::Fullscreen if connected => {
                    let on = !self.chrome.fullscreen;
                    self.set_fullscreen(ctx, on);
                }
                Hotkey::PrevMonitor if connected => self.cycle_monitor(ctx, -1),
                Hotkey::NextMonitor if connected => self.cycle_monitor(ctx, 1),
                _ => {}
            }
        }
        if self.shared.monitors_changed.swap(false, Ordering::AcqRel) {
            let count = lock(&self.shared.monitors).len();
            if count > 1 {
                self.toast(ctx, format!("La otra PC tiene {count} pantallas: elígelas arriba"), ToastKind::Info);
            }
        }

        // Si la sesión terminó en pantalla completa, volver a la ventana.
        if !connected && self.chrome.fullscreen {
            self.set_fullscreen(ctx, false);
        }

        let consent_open = host::active_session().is_some_and(|s| s.asking);
        self.host_overlays(ctx);

        // Mensaje nuevo de la otra PC con el chat cerrado: un globo.
        let chat_len = lock(&self.shared.chat).len();
        if chat_len < self.chat_seen {
            self.chat_seen = 0;
        }
        if chat_len > self.chat_seen {
            let last = lock(&self.shared.chat).last().cloned();
            self.chat_seen = chat_len;
            if let Some(line) = last.filter(|l| !l.mine && !self.chat_open) {
                let mut preview: String = line.text.chars().take(80).collect();
                if line.text.chars().count() > 80 {
                    preview.push('…');
                }
                self.toast(ctx, format!("Mensaje de la otra PC: {preview}"), ToastKind::Info);
            }
        }

        // Captura de teclado: con sesión, ventana al frente, sin diálogos encima, sin estar
        // escribiendo en el chat y sin estar reconectando.
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let reconnecting = lock(&self.shared.reconnecting).is_some();
        // Solo el chat del visor puede quedarse con el teclado. Antes bastaba con que cualquier
        // caja de texto conservara el foco (p. ej. la contraseña con la que se pulsó Intro para
        // conectar) para que ninguna tecla llegara a la otra PC.
        let typing = connected && self.chat_open && ctx.wants_keyboard_input();
        let capture = connected && focused && !consent_open && !reconnecting && !typing;
        self.kb_reason = if capture {
            None
        } else if !connected {
            Some("no hay sesión")
        } else if !focused {
            Some("la ventana de RemotoDeks no está al frente: haz clic en ella")
        } else if consent_open {
            Some("hay una pregunta de permiso abierta en esta PC")
        } else if reconnecting {
            Some("reconectando")
        } else {
            Some("estás escribiendo en el chat: haz clic en la pantalla remota")
        };
        // Si capturando le llegan teclas a esta ventana, el hook de teclado no está funcionando
        // (Windows lo quita sin avisar si alguna vez tarda): se reinstala solo.
        if self.capturing && capture {
            let leaked = ctx.input(|i| {
                i.events
                    .iter()
                    .any(|e| matches!(e, egui::Event::Key { pressed: true, .. }))
            });
            let now = ctx.input(|i| i.time);
            if leaked && self.kb_heal_at.is_none_or(|at| now - at > 5.0) {
                self.kb_heal_at = Some(now);
                journal::error(&format!(
                    "el teclado no se estaba enviando a la otra PC (a la ventana le llegan teclas \
                     que debía tragarse el gancho): lo reinstalo · {}",
                    kb::diagnostics()
                ));
                kb::reinstall();
                self.toast(
                    ctx,
                    "El teclado se había desconectado y ya está reparado. Vuelve a escribir.",
                    ToastKind::Info,
                );
            }
        }
        if capture != self.capturing {
            if !capture {
                self.shared.release_keys();
            }
            self.capturing = capture;
            kb::set_capture(capture);
        }
        // Registro por sesión: cuántas teclas salieron de esta PC.
        if connected && !self.was_connected {
            // El hook de teclado existe SOLO durante la sesión (fuera de ella esta PC no vigila
            // el teclado). En la demostración no se instala nunca.
            if demo().is_none() {
                kb::begin_session();
            }
            self.kb_base = kb::stats();
            journal::info("sesión abierta: el teclado de esta PC irá a la otra mientras la ventana esté al frente");
            if demo().is_none() {
                journal::info(&format!("teclado al empezar la sesión: {}", kb::diagnostics()));
            }
        } else if !connected && self.was_connected {
            kb::end_session();
            let (seen, sent) = kb::stats();
            journal::info(&format!(
                "sesión cerrada: {} teclas enviadas a la otra PC ({} eventos de teclado vistos)",
                sent - self.kb_base.1,
                seen - self.kb_base.0
            ));
        }
        self.was_connected = connected;

        match &phase {
            Phase::Home => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(32, 24)))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| self.home(ui));
                    });
            }
            Phase::Connected { target } => {
                let target = target.clone();
                self.session(ctx, &target);
            }
            other => {
                let other = other.clone();
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(BG))
                    .show(ctx, |ui| self.status_screen(ui, &other));
            }
        }
        self.received_files(ctx);
        self.toasts(ctx);
    }
}
