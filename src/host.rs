use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::{capture_screen, list_monitors, Capturer};
use crate::clipboard::{ClipSync, Polled};
use crate::input::{apply_input, Screen};
use crate::journal;
use crate::proto::{
    write_msg, CursorShape, DesktopFrame, Input, Message, MonitorInfo, BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT,
    REASON_BUSY, REASON_ENDED, REASON_REJECTED,
};
use crate::relay::{self, RelayConfig};
use crate::secure::{Kind, SecureReader, SecureWriter};
use crate::session::{HEARTBEAT, SESSION_IDLE};
use crate::slot::{Slot, Taken};

pub const LAN_PORT_FIRST: u16 = 47900;
pub const LAN_PORT_LAST: u16 = 47910;
/// Tras tantos fallos de contraseña desde un mismo origen, ese origen espera un rato.
const MAX_FAILS: usize = 5;
const FAIL_WINDOW: Duration = Duration::from_secs(300);
/// Primera espera 30 s; cada bloqueo nuevo del mismo origen dura el doble, hasta 15 min.
/// Un acierto la reinicia. Así un intruso no puede dejarte fuera 5 minutos de golpe y para
/// siempre, y adivinar sigue siendo inútil (auditoría #3).
const BLOCK_FIRST: Duration = Duration::from_secs(30);
const BLOCK_MAX: Duration = Duration::from_secs(900);
/// Saludos (contraseña) en curso a la vez. El turno de sesión se toma DESPUÉS de confirmar la
/// contraseña: alguien sin ella ya no puede ocupar la PC (auditoría #3).
const MAX_HANDSHAKES: usize = 2;
/// Tiempo para que la persona frente al anfitrión acepte. Menor que `SESSION_IDLE` del visor,
/// para que este reciba un rechazo claro y no un "se agotó el tiempo".
const CONSENT_TIMEOUT: Duration = Duration::from_secs(15);

/// Una sesión a la vez, venga por la LAN o por el relay.
static BUSY: AtomicBool = AtomicBool::new(false);
static HANDSHAKES: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct Failures {
    recent: Vec<Instant>,
    blocked_until: Option<Instant>,
    blocks: u32,
}

/// Fallos por origen: "servidor intermedio" o la IP de la red local.
static FAILS: Mutex<Option<HashMap<String, Failures>>> = Mutex::new(None);

/// Un solo intento de contraseña por cada contraseña generada. Si falla, la contraseña queda
/// quemada: no se acepta ningún saludo más (ni con la contraseña buena) hasta que la persona
/// frente a esta PC pulse "Generar contraseña nueva", que empieza otra tanda (`generation`).
/// También se quema al ACERTAR: es de un solo uso de verdad, y quien la usó o la vio en
/// pantalla no puede volver más tarde con ella (auditoría F-04).
/// Además, un solo saludo a la vez: así nadie prueba dos contraseñas en paralelo.
struct PasswordGate {
    generation: u64,
    burned: Option<Burned>,
    in_flight: bool,
}

/// Por qué la contraseña actual ya no sirve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Burned {
    /// Alguien la escribió mal.
    Failed,
    /// Ya abrió una sesión.
    Used,
}

static GATE: Mutex<PasswordGate> = Mutex::new(PasswordGate {
    generation: 0,
    burned: None,
    in_flight: false,
});

/// Reserva el único intento en curso. `false` si la contraseña ya se quemó, hay otro saludo,
/// o el saludo pertenece a una tanda VIEJA: un hilo rezagado tras "Generar contraseña nueva"
/// no puede reiniciar el candado de la tanda actual (auditoría F-09).
fn gate_begin(generation: u64) -> bool {
    let mut gate = lock(&GATE);
    if generation < gate.generation {
        return false;
    }
    if generation > gate.generation {
        *gate = PasswordGate {
            generation,
            burned: None,
            in_flight: false,
        };
    }
    if gate.burned.is_some() || gate.in_flight {
        return false;
    }
    gate.in_flight = true;
    true
}

/// Cierra el intento. `outcome`: `Some(Failed)` contraseña mala, `Some(Used)` acertada,
/// `None` el saludo no llegó a probar nada (se cortó o se agotó el tiempo).
fn gate_end(generation: u64, outcome: Option<Burned>) {
    let mut gate = lock(&GATE);
    if gate.generation != generation {
        return;
    }
    gate.in_flight = false;
    let Some(reason) = outcome else {
        return;
    };
    gate.burned = Some(reason);
    drop(gate);
    match reason {
        Burned::Failed => journal::error(
            "contraseña incorrecta: queda invalidada hasta generar una nueva en esta PC",
        ),
        Burned::Used => journal::info(
            "contraseña usada: no vale para otra conexión, hay que generar una nueva",
        ),
    }
    notify_ui();
}

/// Libera el intento aunque `session::open` entre en pánico: el candado nunca queda
/// atascado en "saludo en curso" (auditoría F-10).
struct GateAttempt {
    generation: u64,
    outcome: Option<Burned>,
}

impl Drop for GateAttempt {
    fn drop(&mut self) {
        gate_end(self.generation, self.outcome);
    }
}

fn burned_for(generation: u64) -> bool {
    burned_reason(generation).is_some()
}

fn burned_reason(generation: u64) -> Option<Burned> {
    let gate = lock(&GATE);
    if gate.generation == generation {
        gate.burned
    } else {
        None
    }
}

/// Para la ventana: si la contraseña que se está mostrando ya no sirve, y por qué.
pub fn password_burned() -> Option<Burned> {
    burned_reason(current_generation())
}

/// Cada vez que se empieza o se deja de compartir sube en uno. Los hilos de una tanda anterior
/// lo ven distinto al suyo y terminan solos.
static SHARE_GEN: AtomicU64 = AtomicU64::new(1);
/// Pedido desde la ventana: cortar la sesión activa.
static END_SESSION: AtomicBool = AtomicBool::new(false);
/// Si la ventana está abierta, cada sesión nueva espera a que alguien la acepte en pantalla.
static ASK_CONSENT: AtomicBool = AtomicBool::new(false);

pub type Status = Arc<dyn Fn(&str) + Send + Sync>;
pub type Notify = Arc<dyn Fn() + Send + Sync>;

static NOTIFY: Mutex<Option<Notify>> = Mutex::new(None);

#[derive(Clone, Debug)]
pub struct ActiveSession {
    /// Por dónde llegó: "red local 192.168.1.20" o "servidor intermedio".
    pub via: String,
    pub since: Instant,
    /// true mientras espera que la persona frente a esta PC la acepte.
    pub asking: bool,
    /// Se cortó la red: la sesión está en pausa esperando que el visor vuelva.
    pub reconnecting: bool,
    // ─── quién llama ───
    /// Nombre de quien se conecta: el que dice el visor o, si es un equipo de confianza, el
    /// que se guardó al emparejarlo (verificado).
    pub who: String,
    /// Entró como equipo de confianza: su identidad está verificada por su secreto.
    pub verified: bool,
    /// Equipo de confianza con acceso desatendido: entró sin que nadie aceptara.
    pub unattended: bool,
    /// Id del equipo de confianza (también si se emparejó durante esta sesión): "Quitar"
    /// corta su sesión.
    pub device: Option<crate::trust::DeviceId>,
}

/// Quién se está conectando, para mostrarlo y decidir si se pregunta.
#[derive(Clone, Debug)]
struct Peer {
    who: String,
    verified: bool,
    unattended: bool,
    device: Option<crate::trust::DeviceId>,
}

struct ActiveState {
    session: Option<ActiveSession>,
    decision: Option<bool>,
}

static ACTIVE: Mutex<ActiveState> = Mutex::new(ActiveState {
    session: None,
    decision: None,
});
static DECIDED: Condvar = Condvar::new();

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn notify_ui() {
    if let Some(notify) = lock(&NOTIFY).clone() {
        notify();
    }
}

/// La ventana se registra: pide confirmación antes de cada sesión y recibe avisos de cambios.
pub fn attach_ui(notify: Notify) {
    ASK_CONSENT.store(true, Ordering::Release);
    *lock(&NOTIFY) = Some(notify);
}

/// Sesión entrante o activa en este momento, para mostrarla en pantalla.
pub fn active_session() -> Option<ActiveSession> {
    lock(&ACTIVE).session.clone()
}

/// Solo para el modo demostración de la ventana (compilación de desarrollo).
#[cfg(debug_assertions)]
pub fn demo_session(asking: bool, via: &str) {
    lock(&ACTIVE).session = Some(ActiveSession {
        via: via.to_string(),
        since: Instant::now() - Duration::from_secs(if asking { 4 } else { 194 }),
        asking,
        reconnecting: false,
        who: "Ángel · PC-CASA".into(),
        verified: false,
        unattended: false,
        device: None,
    });
}

#[cfg(not(debug_assertions))]
pub fn demo_session(_asking: bool, _via: &str) {}

/// Solo demostración: la sesión en pantalla viene de un equipo de confianza.
#[cfg(debug_assertions)]
pub fn demo_trusted(unattended: bool) {
    if let Some(session) = lock(&ACTIVE).session.as_mut() {
        session.verified = true;
        session.unattended = unattended;
        session.device = Some([1; crate::secure::DEVICE_LEN]);
    }
}

/// Solo demostración: "Recordar esta PC" esperando respuesta en pantalla.
#[cfg(debug_assertions)]
pub fn demo_pair() {
    let mut pairing = lock(&PAIRING);
    pairing.allowed = true;
    pairing.pending = Some(PairAsk {
        who: "Ángel · PC-CASA".into(),
        since: Instant::now(),
        session: pairing.session,
    });
}

#[cfg(not(debug_assertions))]
pub fn demo_trusted(_unattended: bool) {}

#[cfg(not(debug_assertions))]
pub fn demo_pair() {}

/// Solo demostración: chat de ejemplo, portapapeles encendido y "reconectando".
#[cfg(debug_assertions)]
pub fn demo_extras(reconnecting: bool) {
    CLIPBOARD_ON.store(true, Ordering::Release);
    push_chat(false, "Hola, ¿me ayudas con la impresora? No imprime nada.".into());
    push_chat(true, "Claro, ya entro. Déjame revisar la cola de impresión.".into());
    push_chat(false, "Gracias. Es la del segundo piso.".into());
    if let Some(session) = lock(&ACTIVE).session.as_mut() {
        session.reconnecting = reconnecting;
    }
}

#[cfg(not(debug_assertions))]
pub fn demo_extras(_reconnecting: bool) {}

/// Respuesta de la persona frente a esta PC a "¿Permitir el acceso?".
pub fn decide(allow: bool) {
    lock(&ACTIVE).decision = Some(allow);
    DECIDED.notify_all();
}

/// Expulsa al visor conectado (botón "Terminar sesión").
pub fn end_session() {
    END_SESSION.store(true, Ordering::Release);
    decide(false);
}

/// Empieza una tanda nueva de "compartir". Devuelve su número para pasarlo a los bucles.
pub fn begin_sharing() -> u64 {
    SHARE_GEN.fetch_add(1, Ordering::AcqRel) + 1
}

/// Deja de compartir: los bucles de red terminan y se corta la sesión que hubiera.
pub fn stop_sharing() {
    SHARE_GEN.fetch_add(1, Ordering::AcqRel);
    end_session();
}

pub fn current_generation() -> u64 {
    SHARE_GEN.load(Ordering::Acquire)
}

fn alive(generation: u64) -> bool {
    if generation & TRUST_BIT != 0 {
        return TRUST_GEN.load(Ordering::Acquire) == generation;
    }
    SHARE_GEN.load(Ordering::Acquire) == generation
}

// ───────────── escuchar solo a los equipos de confianza ("aunque no esté compartiendo") ─────────────
//
// Es una tanda aparte, con su propio contador: sus números llevan `TRUST_BIT`, así que nunca
// coinciden con una tanda de "compartir" y `PasswordGate` jamás los ve (un saludo con
// contraseña se rechaza antes, ver `serve`). Se usa la contraseña vacía `TRUSTED_ONLY`, que
// `serve` trata como "aquí no entra nadie con contraseña".

const TRUST_BIT: u64 = 1 << 62;
static TRUST_GEN: AtomicU64 = AtomicU64::new(TRUST_BIT);
/// Contraseña de las escuchas que solo atienden equipos de confianza: ninguna contraseña vale.
pub const TRUSTED_ONLY: &str = "";

/// Empieza a escuchar solo a los equipos de confianza. Devuelve el número de la tanda para
/// pasarlo a `run_relay` / `accept_loop` con `TRUSTED_ONLY`.
pub fn begin_trusted_listening() -> u64 {
    TRUST_GEN.fetch_add(1, Ordering::AcqRel) + 1
}

/// Deja de escuchar: los bucles de esa tanda terminan y su sesión, si había, se corta.
pub fn stop_trusted_listening() {
    TRUST_GEN.fetch_add(1, Ordering::AcqRel);
}

/// ¿Sigue viva esta tanda (de compartir o de escuchar a los equipos de confianza)?
pub fn generation_alive(generation: u64) -> bool {
    alive(generation)
}

/// En esta escucha no se aceptan contraseñas: o es la tanda de "solo confianza", o se
/// lanzó sin contraseña.
fn trusted_only(password: &str, generation: u64) -> bool {
    generation & TRUST_BIT != 0 || password.trim().is_empty()
}

/// Duerme en pasos cortos para poder salir enseguida si se deja de compartir.
fn nap(total: Duration, generation: u64) {
    let until = Instant::now() + total;
    while alive(generation) && Instant::now() < until {
        thread::sleep(Duration::from_millis(150));
    }
}

pub fn run(addr: &str, once: bool, password: &str) -> io::Result<()> {
    let listener = TcpListener::bind(addr).map_err(|error| {
        io::Error::new(error.kind(), format!("no pude escuchar en {addr}: {error}"))
    })?;
    accept_loop(listener, once, password, current_generation())
}

/// Escucha en la red local. Empieza en el puerto 47900 y, si está ocupado, prueba el siguiente.
pub fn run_lan(once: bool, password: &str) -> io::Result<()> {
    let (listener, _announce) = open_lan()?;
    accept_loop(listener, once, password, current_generation())
}

/// Mantiene esta PC registrada en el servidor intermedio y atiende a los visores que llegan por él.
/// Termina cuando se deja de compartir (`generation` caduca); si se corta la red, reintenta.
pub fn run_relay(relay: &RelayConfig, id: u32, password: &str, status: Status, generation: u64) {
    let mut wait = Duration::from_secs(2);
    let mut announced_error = String::new();
    let owner = match crate::paths::owner_proof() {
        Ok(owner) => owner,
        Err(error) => {
            status(&format!("offline: no pude leer la clave local ({error})"));
            return;
        }
    };
    while alive(generation) {
        match relay::register(relay, id, owner) {
            Ok(control) => {
                wait = Duration::from_secs(2);
                announced_error.clear();
                status("online");
                journal::info(&format!(
                    "registrado en {} con el ID {}",
                    relay.addr,
                    crate::paths::format_id(id)
                ));
                if let Err(error) = control_loop(control, relay, password, generation) {
                    journal::info(&format!("se cortó el servidor intermedio: {error}"));
                }
                if !alive(generation) {
                    break;
                }
                status("offline: se cortó la conexión con el servidor intermedio, reintentando...");
            }
            Err(error) => {
                let text = error.to_string();
                if text != announced_error {
                    journal::error(&text);
                    status(&format!("offline: {text}. Reintentando..."));
                    announced_error = text;
                }
            }
        }
        nap(wait, generation);
        wait = (wait * 2).min(Duration::from_secs(30));
    }
    journal::info("dejé de escuchar en el servidor intermedio");
}

const VIA_RELAY: &str = "servidor intermedio";

fn control_loop(
    control: relay::Chan,
    relay: &RelayConfig,
    password: &str,
    generation: u64,
) -> io::Result<()> {
    let relay::Chan {
        reader: mut control,
        mut writer,
    } = control;
    // Lecturas cortas para notar enseguida que se dejó de compartir. El lector conserva lo
    // leído a medias, así que un tiempo agotado no pierde bytes.
    control.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut last_heard = Instant::now();
    let mut last_ping = Instant::now();
    while alive(generation) {
        match control.recv() {
            Ok(relay::Msg::Incoming { token }) => {
                last_heard = Instant::now();
                // Ocupada, en espera por fallos o con demasiados saludos en curso: se rechaza
                // sin abrir nada. Una ráfaga de peticiones no abre más de 2 conexiones.
                let slot = if may_handshake(VIA_RELAY, generation) {
                    HandshakeSlot::take()
                } else {
                    None
                };
                let Some(slot) = slot else {
                    writer.send(&relay::Msg::Decline { token })?;
                    continue;
                };
                let relay = relay.clone();
                let password = password.to_string();
                thread::spawn(move || match relay::accept(&relay, token) {
                    Ok(stream) => {
                        journal::info("sesión entrante por el servidor intermedio");
                        finish_session(serve(
                            stream, &password, slot, VIA_RELAY, VIA_RELAY, generation,
                        ));
                    }
                    Err(error) => journal::error(&format!("no pude aceptar la sesión: {error}")),
                });
            }
            Ok(_) => last_heard = Instant::now(),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if last_heard.elapsed() > relay::KEEPALIVE * 3 {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "el servidor intermedio dejó de responder",
                    ));
                }
                if last_ping.elapsed() >= relay::KEEPALIVE {
                    writer.send(&relay::Msg::Ping)?;
                    last_ping = Instant::now();
                }
            }
            Err(error) => return Err(error),
        }
    }
    writer.shutdown();
    Ok(())
}

/// ¿Vale la pena abrir un saludo? Sí si la PC está libre con la contraseña sin usar, o si hay
/// una sesión en pausa esperando a su visor (que vuelve con su secreto, no con la contraseña:
/// `serve` comprueba cuál de los dos es y con qué candado).
fn may_handshake(origin: &str, generation: u64) -> bool {
    if locked_out(origin) {
        return false;
    }
    // Con equipos de confianza, aunque la contraseña ya no sirva, ellos sí pueden entrar:
    // `serve` sigue exigiendo el candado de la contraseña a los saludos normales.
    let fresh = !BUSY.load(Ordering::Acquire)
        && (!burned_for(generation) || crate::trust::any_trusted());
    fresh || resume_open(generation)
}

/// ¿Este origen está en espera por contraseñas fallidas?
fn locked_out(origin: &str) -> bool {
    let mut table = lock(&FAILS);
    let table = table.get_or_insert_with(HashMap::new);
    table
        .get(origin)
        .and_then(|f| f.blocked_until)
        .is_some_and(|until| Instant::now() < until)
}

fn record_failure(origin: &str) {
    // Por el relay todos los visores comparten el mismo origen: contar sus fallos dejaría que
    // un intruso bloquease al dueño hasta 15 min (auditoría F-05). Ahí ya protege el candado
    // de la contraseña: un solo intento, y si falla queda invalidada.
    if origin == VIA_RELAY {
        return;
    }
    let mut table = lock(&FAILS);
    let table = table.get_or_insert_with(HashMap::new);
    if table.len() > 1000 {
        table.retain(|_, f| f.blocked_until.is_some_and(|u| Instant::now() < u));
    }
    let entry = table.entry(origin.to_string()).or_default();
    entry.recent.retain(|t| t.elapsed() < FAIL_WINDOW);
    entry.recent.push(Instant::now());
    if entry.recent.len() >= MAX_FAILS {
        let wait = (BLOCK_FIRST * 2u32.saturating_pow(entry.blocks)).min(BLOCK_MAX);
        entry.blocks = entry.blocks.saturating_add(1);
        entry.blocked_until = Some(Instant::now() + wait);
        entry.recent.clear();
        journal::error(&format!(
            "demasiados intentos fallidos desde {origin}: espera de {} s",
            wait.as_secs()
        ));
    }
}

fn record_success(origin: &str) {
    if let Some(table) = lock(&FAILS).as_mut() {
        table.remove(origin);
    }
}

fn finish_session(result: io::Result<()>) {
    match result {
        Ok(()) => journal::info("sesión cerrada"),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            journal::error("un visor intentó entrar con una contraseña incorrecta");
        }
        Err(error) => journal::error(&format!("la sesión terminó: {error}")),
    }
}

/// Uno de los pocos saludos (contraseña) que pueden estar en curso a la vez.
struct HandshakeSlot;

impl HandshakeSlot {
    fn take() -> Option<Self> {
        if HANDSHAKES.fetch_add(1, Ordering::AcqRel) >= MAX_HANDSHAKES {
            HANDSHAKES.fetch_sub(1, Ordering::AcqRel);
            None
        } else {
            Some(Self)
        }
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        HANDSHAKES.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn open_lan() -> io::Result<(TcpListener, String)> {
    let mut occupied = None;
    for port in LAN_PORT_FIRST..=LAN_PORT_LAST {
        match TcpListener::bind(("0.0.0.0", port)) {
            Ok(listener) => {
                let ip = tailscale_ip().unwrap_or_else(lan_ip);
                let announce = format!("{ip}:{port}");
                return Ok((listener, announce));
            }
            Err(error) if port_busy(&error) => occupied = Some(error),
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("no pude escuchar en el puerto {port}: {error}"),
                ));
            }
        }
    }
    Err(io::Error::new(
        ErrorKind::AddrInUse,
        format!(
            "los puertos {LAN_PORT_FIRST}-{LAN_PORT_LAST} están ocupados{}",
            occupied
                .map(|error| format!(": {error}"))
                .unwrap_or_default()
        ),
    ))
}

/// IP de esta PC en la red local. Se pregunta primero por destinos privados porque las VPN
/// (Cloudflare WARP, etc.) capturan la ruta a internet y darían su IP virtual, no la de la LAN.
pub fn lan_ip() -> String {
    use std::net::{IpAddr, UdpSocket};
    let probe = |target: &str| -> Option<IpAddr> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect(target).ok()?;
        let ip = socket.local_addr().ok()?.ip();
        match ip {
            IpAddr::V4(v4) if v4.is_unspecified() || v4.is_link_local() => None,
            other => Some(other),
        }
    };
    ["192.168.255.254:80", "10.255.255.254:80", "8.8.8.8:80"]
        .iter()
        .find_map(|target| probe(target))
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "esta PC".to_string())
}

/// IP de Tailscale de esta PC (rango 100.64.0.0/10), si Tailscale está activo. Se averigua
/// preguntando qué IP local usaría Windows para llegar a 100.100.100.100, que solo se enruta
/// por la interfaz de Tailscale. No se envía nada: connect() en UDP no manda paquetes.
pub fn tailscale_ip() -> Option<String> {
    use std::net::{IpAddr, UdpSocket};
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("100.100.100.100:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]) => {
            Some(v4.to_string())
        }
        _ => None,
    }
}

/// "Solo por Tailscale": la conexión directa ignora la red local (casa, oficina, wifi pública,
/// que también usan IPs privadas) y solo atiende a Tailscale y a esta misma PC. La ventana lo
/// fija al arrancar según la opción guardada.
static TAILSCALE_ONLY: AtomicBool = AtomicBool::new(false);

pub fn set_tailscale_only(on: bool) {
    TAILSCALE_ONLY.store(on, Ordering::Release);
}

/// ¿Se atiende a un visor directo desde esta IP? Según el modo vigente.
fn allowed_peer(ip: std::net::IpAddr) -> bool {
    peer_allowed(ip, TAILSCALE_ONLY.load(Ordering::Acquire))
}

/// Siempre esta PC y Tailscale (100.64.0.0/10); las redes privadas (10/8, 172.16/12,
/// 192.168/16) solo si NO es "solo por Tailscale".
fn peer_allowed(ip: std::net::IpAddr, tailscale_only: bool) -> bool {
    use std::net::IpAddr;
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        // Un IPv4 escrito como IPv6 (::ffff:a.b.c.d) se juzga como IPv4.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return v6.is_loopback(),
        },
    };
    let [a, b, ..] = v4.octets();
    let tailscale = a == 100 && (64..128).contains(&b);
    v4.is_loopback() || tailscale || (!tailscale_only && v4.is_private())
}

fn port_busy(error: &io::Error) -> bool {
    error.kind() == ErrorKind::AddrInUse || error.raw_os_error() == Some(10048)
}

pub fn accept_loop(
    listener: TcpListener,
    once: bool,
    password: &str,
    generation: u64,
) -> io::Result<()> {
    if let Ok(local) = listener.local_addr() {
        journal::info(&format!("escuchando en {local}. Una sesión a la vez"));
        if local.ip().is_unspecified() {
            journal::info(&format!(
                "en la misma red usa {}:{}",
                lan_ip(),
                local.port()
            ));
        }
    }
    // Sin bloquear, para soltar el puerto en cuanto se deja de compartir.
    listener.set_nonblocking(true)?;
    while alive(generation) {
        let (stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(150));
                continue;
            }
            Err(error) => return Err(error),
        };
        // Se escucha en todas las interfaces, pero solo se atiende a redes privadas, Tailscale
        // y esta misma PC: desde una IP pública (wifi de un café, módem con el puerto abierto
        // por error) ni siquiera se llega a pedir la contraseña (auditoría F-07).
        if !allowed_peer(peer.ip()) {
            journal::error(&format!(
                "rechazo {peer}: {}",
                if TAILSCALE_ONLY.load(Ordering::Acquire) {
                    "solo se aceptan conexiones por Tailscale"
                } else {
                    "no viene de una red privada ni de Tailscale"
                }
            ));
            drop(stream);
            continue;
        }
        stream.set_nonblocking(false)?;
        // En la red local, la espera por fallos es por IP: un vecino no bloquea a los demás.
        let origin = format!("red local {}", peer.ip());
        let slot = if may_handshake(&origin, generation) {
            HandshakeSlot::take()
        } else {
            None
        };
        let Some(slot) = slot else {
            journal::info(&format!("rechazo {peer}: ocupado o en espera por intentos fallidos"));
            drop(stream);
            continue;
        };
        journal::info(&format!("conexión desde {peer}"));
        // Cada conexión en su hilo: con una sesión en curso, el visor que se reconecta tras
        // un corte tiene que poder entrar por aquí mismo.
        let password = password.to_string();
        let handle = thread::spawn(move || {
            finish_session(serve(stream, &password, slot, &origin, &origin, generation));
        });
        if once {
            let _ = handle.join();
            break;
        }
    }
    journal::info("dejé de escuchar en la red local");
    Ok(())
}

struct BusyGuard;

impl BusyGuard {
    fn take() -> Option<Self> {
        (!BUSY.swap(true, Ordering::AcqRel)).then_some(Self)
    }
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// Mientras exista, la sesión aparece en pantalla. Al soltarse, desaparece.
struct ShownSession;

impl ShownSession {
    fn show(via: &str, asking: bool, peer: &Peer) -> Self {
        let mut state = lock(&ACTIVE);
        state.session = Some(ActiveSession {
            via: via.to_string(),
            since: Instant::now(),
            asking,
            reconnecting: false,
            who: peer.who.clone(),
            verified: peer.verified,
            unattended: peer.unattended,
            device: peer.device,
        });
        state.decision = None;
        drop(state);
        notify_ui();
        Self
    }

    fn mark_active(&self) {
        if let Some(session) = lock(&ACTIVE).session.as_mut() {
            session.asking = false;
            session.since = Instant::now();
        }
        notify_ui();
    }
}

impl Drop for ShownSession {
    fn drop(&mut self) {
        let mut state = lock(&ACTIVE);
        state.session = None;
        state.decision = None;
        drop(state);
        notify_ui();
    }
}

/// Espera a que la persona frente a esta PC acepte. Sin ventana abierta (modo consola) se
/// acepta directo: quien lo lanzó así eligió el acceso sin supervisión.
fn wait_for_consent(generation: u64) -> bool {
    if !ASK_CONSENT.load(Ordering::Acquire) {
        return alive(generation);
    }
    let deadline = Instant::now() + CONSENT_TIMEOUT;
    let mut state = lock(&ACTIVE);
    loop {
        if let Some(answer) = state.decision {
            return answer && alive(generation);
        }
        // Dejaste de compartir mientras preguntaba: no.
        if !alive(generation) {
            return false;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        state = DECIDED
            .wait_timeout(state, left.min(Duration::from_millis(250)))
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// Lo que mandó el visor mientras se le preguntaba a la persona frente a esta PC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// Solo latidos (o nada): lo normal.
    Nothing,
    /// Teclado o ratón antes de ser aceptado: un visor legítimo no puede hacerlo, porque no
    /// controla nada hasta recibir la primera imagen, y esa solo sale tras aceptar.
    Input,
    /// Cerró o se despidió antes de la respuesta.
    Gone,
}

/// Retira la pregunta "¿Permitir?" si sigue sin respuesta (cuenta como "no").
fn withdraw_question() {
    let mut state = lock(&ACTIVE);
    if state.decision.is_none() {
        state.decision = Some(false);
    }
    drop(state);
    DECIDED.notify_all();
}

/// Lee al visor mientras dura la pregunta. Nada de lo que llegue se aplica: así no puede
/// dejar teclas encoladas que se ejecuten en ráfaga al pulsar "Permitir" (auditoría F-03).
/// Devuelve el lector para la sesión.
fn watch_before_consent(mut reader: SecureReader, done: &AtomicBool) -> (SecureReader, Early) {
    let _ = reader.set_read_timeout(Some(Duration::from_millis(200)));
    while !done.load(Ordering::Acquire) {
        match crate::proto::read_msg(&mut reader) {
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            // Teclado, ratón, portapapeles o archivos antes de aceptar: nada de eso puede
            // venir de un visor legítimo, que todavía no tiene ni la imagen.
            Ok(message) if message.needs_consent() => {
                withdraw_question();
                return (reader, Early::Input);
            }
            Ok(Message::Bye { .. }) | Err(_) => {
                withdraw_question();
                return (reader, Early::Gone);
            }
            // Latidos y demás: se descartan.
            Ok(_) => {}
        }
    }
    (reader, Early::Nothing)
}

// ───────────── mensajes de la sesión: avisos, portapapeles, archivos ─────────────

/// Lo que esta PC le manda al visor aparte del video (monitores, respuestas, portapapeles).
/// Una sesión a la vez, así que basta una cola. El escritor la vacía antes de cada imagen.
static OUTBOX: Mutex<VecDeque<Message>> = Mutex::new(VecDeque::new());
/// Para despertar al escritor de la sesión en curso cuando hay algo en la cola.
static WAKE_WRITER: Mutex<Option<Arc<Slot<DesktopFrame>>>> = Mutex::new(None);
const OUTBOX_MAX: usize = 256;

/// Portapapeles compartido: la persona frente a esta PC lo apaga o enciende cuando quiera.
/// Cada sesión empieza con `CLIPBOARD_DEFAULT`.
static CLIPBOARD_ON: AtomicBool = AtomicBool::new(false);
/// Encendido al empezar cada sesión (decisión del usuario: activado). La ventana lo fija al
/// arrancar; las pruebas lo dejan apagado para no tocar el portapapeles real de esta PC.
static CLIPBOARD_DEFAULT: AtomicBool = AtomicBool::new(false);

pub fn set_clipboard_default(on: bool) {
    CLIPBOARD_DEFAULT.store(on, Ordering::Release);
}
static HOST_CLIP: Mutex<Option<ClipSync>> = Mutex::new(None);

/// Pone un mensaje en la cola hacia el visor de la sesión en curso.
fn send_to_viewer(message: Message) {
    {
        let mut queue = lock(&OUTBOX);
        if queue.len() >= OUTBOX_MAX {
            journal::error("demasiados avisos pendientes para el visor; descarto uno");
            return;
        }
        queue.push_back(message);
    }
    if let Some(slot) = lock(&WAKE_WRITER).as_ref() {
        slot.poke();
    }
}

pub fn clipboard_enabled() -> bool {
    CLIPBOARD_ON.load(Ordering::Acquire)
}

/// Interruptor del aviso "PC controlada".
pub fn set_clipboard(on: bool) {
    if active_session().is_none_or(|s| s.asking) {
        return;
    }
    if CLIPBOARD_ON.swap(on, Ordering::AcqRel) == on {
        return;
    }
    *lock(&HOST_CLIP) = on.then(ClipSync::start);
    journal::info(if on {
        "portapapeles compartido ACTIVADO por la persona frente a esta PC"
    } else {
        "portapapeles compartido desactivado"
    });
    send_to_viewer(Message::ClipboardState { enabled: on });
    notify_ui();
}

/// Respuesta a "X quiere enviarte...".
pub fn answer_file(id: u32, accept: bool) {
    if let Some(reply) = crate::transfer::answer(id, accept) {
        send_to_viewer(reply);
    }
    notify_ui();
}

/// Revisa el portapapeles de esta PC mientras dure la sesión y manda lo nuevo al visor.
fn clipboard_loop(stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(400));
        if !clipboard_enabled() {
            continue;
        }
        let polled = match lock(&HOST_CLIP).as_mut() {
            Some(sync) => sync.poll(),
            None => continue,
        };
        match polled {
            Polled::Send(text) => {
                journal::info(&format!(
                    "portapapeles: esta PC → visor, {} bytes",
                    text.len()
                ));
                send_to_viewer(Message::Clipboard { text });
            }
            Polled::TooBig(size) => journal::info(&format!(
                "portapapeles: no envío {size} bytes (más de 1 MB)"
            )),
            Polled::Nothing => {}
        }
    }
}

/// Portapapeles y archivos que llegan del visor (ya dentro de una sesión aceptada).
fn on_session_message(message: Message, via: &str) {
    match message {
        Message::Clipboard { text } => {
            if !clipboard_enabled() {
                journal::info("portapapeles: el visor mandó texto con el portapapeles apagado; ignorado");
                return;
            }
            let written = lock(&HOST_CLIP).as_mut().is_some_and(|sync| sync.remote(&text));
            journal::info(&format!(
                "portapapeles: visor → esta PC, {} bytes{}",
                text.len(),
                if written { "" } else { " (no se pudo escribir)" }
            ));
        }
        Message::FileOffer { id, size, name } => {
            if let Some(reply) = crate::transfer::on_offer(id, &name, size, via) {
                send_to_viewer(reply);
            }
            notify_ui();
        }
        Message::FileChunk { id, offset, data } => {
            if let Some(reply) = crate::transfer::on_chunk(id, offset, &data) {
                send_to_viewer(reply);
                notify_ui();
            }
        }
        Message::FileDone { id, sha256 } => {
            if let Some(reply) = crate::transfer::on_done(id, &sha256) {
                send_to_viewer(reply);
            }
            notify_ui();
        }
        Message::FileCancel { id } => {
            crate::transfer::on_cancel(id);
            notify_ui();
        }
        _ => {}
    }
}

fn say_bye(writer: &mut SecureWriter, reason: u8) {
    let _ = write_msg(writer, &Message::Bye { reason });
    writer.shutdown();
}

/// Atiende una conexión: contraseña (o secreto de reanudación), permiso y sesión.
/// - `slot` es el lugar del saludo; se suelta al confirmar (o no) el secreto.
/// - El turno de "una sesión a la vez" se toma SOLO con la contraseña ya confirmada.
/// - `generation`: si dejas de compartir en cualquier momento, la sesión no sigue (auditoría #4).
fn serve(
    stream: TcpStream,
    password: &str,
    slot: HandshakeSlot,
    via: &str,
    origin: &str,
    generation: u64,
) -> io::Result<()> {
    // Primero se lee qué pide el visor (sesión nueva o reanudar), sin probar nada todavía.
    let incoming = match crate::session::accept(stream) {
        Ok(incoming) => incoming,
        Err(error) => {
            if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                record_failure(origin);
            }
            return Err(error);
        }
    };
    if incoming.kind() == Kind::Resume {
        return resume(incoming, slot, origin, generation);
    }
    // Equipo de confianza: su propio secreto, sin tocar la contraseña de un solo uso.
    if let Kind::Trusted(device) = incoming.kind() {
        return serve_trusted(incoming, device, slot, via, origin, generation);
    }
    // Escuchando solo para equipos de confianza ("aunque no esté compartiendo"): aquí no
    // entra nadie con contraseña, y el candado de la contraseña ni se mira.
    if trusted_only(password, generation) {
        journal::info(&format!(
            "saludo con contraseña rechazado ({via}): esta PC no está compartiendo, solo \
             atiende a sus equipos de confianza"
        ));
        return Err(io::Error::other(
            "rechazado: esta PC no está compartiendo (solo equipos de confianza)",
        ));
    }
    if !gate_begin(generation) {
        return Err(io::Error::other(
            "rechazado: contraseña invalidada por un intento fallido, u otro saludo en curso",
        ));
    }
    let mut attempt = GateAttempt {
        generation,
        outcome: None,
    };
    let opened = incoming.open_named(password.trim().as_bytes());
    drop(slot);
    attempt.outcome = match &opened {
        Ok(_) => Some(Burned::Used),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Some(Burned::Failed),
        Err(_) => None,
    };
    drop(attempt);
    let (halves, claimed) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            // Contraseña mala, o un saludo que se arrastró hasta agotar el plazo total.
            if matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::TimedOut | ErrorKind::WouldBlock
            ) {
                record_failure(origin);
            }
            return Err(error);
        }
    };
    record_success(origin);
    journal::info(&format!(
        "contraseña correcta, canal cifrado ({via}); el visor dice llamarse «{}» (no verificado)",
        shown_name(&claimed)
    ));
    let peer = Peer {
        who: claimed,
        verified: false,
        unattended: false,
        device: None,
    };
    admit(halves, via, generation, peer, ASK_CONSENT.load(Ordering::Acquire))
}

fn shown_name(name: &str) -> &str {
    if name.is_empty() {
        "sin nombre"
    } else {
        name
    }
}

/// Saludo ya confirmado (contraseña o equipo de confianza): turno de "una sesión a la vez",
/// permiso en pantalla si `asking`, y la sesión.
fn admit(halves: Halves, via: &str, generation: u64, peer: Peer, asking: bool) -> io::Result<()> {
    let (reader_stream, mut writer_stream) = halves;
    if !alive(generation) {
        say_bye(&mut writer_stream, REASON_ENDED);
        return Ok(());
    }
    let Some(_busy) = BusyGuard::take() else {
        say_bye(&mut writer_stream, REASON_BUSY);
        return Ok(());
    };

    END_SESSION.store(false, Ordering::Release);
    let who = shown_name(&peer.who).to_string();
    if asking {
        journal::info(&format!(
            "pidiendo permiso en pantalla para «{who}» ({})",
            if peer.verified { "VERIFICADO: equipo de confianza" } else { "nombre no verificado" }
        ));
    } else if peer.unattended {
        journal::info(&format!(
            "ACCESO DESATENDIDO: el equipo de confianza «{who}» entra SIN pedir permiso"
        ));
    } else {
        journal::info("MODO CONSOLA: esta sesión entra SIN pedir permiso");
    }
    let shown = ShownSession::show(via, asking, &peer);
    // Mientras se pregunta, lo que mande el visor se lee y NO se aplica (auditoría F-03).
    let consent_done = Arc::new(AtomicBool::new(false));
    let watch_done = Arc::clone(&consent_done);
    let early_watch = thread::spawn(move || watch_before_consent(reader_stream, &watch_done));
    let accepted = if asking {
        wait_for_consent(generation)
    } else {
        alive(generation)
    };
    consent_done.store(true, Ordering::Release);
    let (returned, early) = match early_watch.join() {
        Ok(pair) => pair,
        Err(_) => {
            journal::error("falló la vigilancia previa al permiso; rechazo la sesión");
            say_bye(&mut writer_stream, REASON_REJECTED);
            return Ok(());
        }
    };
    match early {
        Early::Input => {
            journal::error(
                "el visor mandó teclado, ratón, portapapeles, archivos o chat ANTES de ser \
                 aceptado: sesión rechazada",
            );
            say_bye(&mut writer_stream, REASON_REJECTED);
            return Ok(());
        }
        Early::Gone => {
            journal::info("el visor se fue antes de ser aceptado");
            say_bye(&mut writer_stream, REASON_REJECTED);
            return Ok(());
        }
        Early::Nothing => {}
    }
    if !accepted {
        journal::info("la conexión no fue aceptada en esta PC");
        say_bye(&mut writer_stream, REASON_REJECTED);
        return Ok(());
    }
    shown.mark_active();
    journal::info(&if asking {
        format!("sesión de «{who}» aceptada en pantalla por la persona frente a esta PC")
    } else if peer.unattended {
        format!("sesión de «{who}» iniciada SIN permiso (acceso desatendido de un equipo de confianza)")
    } else {
        "sesión iniciada SIN permiso (modo consola)".to_string()
    });
    // "Recordar esta PC" solo en una sesión normal (contraseña) aceptada en pantalla.
    open_pairing(asking && !peer.verified);
    let started = Instant::now();
    run_session((returned, writer_stream), via, generation);
    close_pairing();
    drop(shown);
    journal::info(&format!(
        "la sesión de «{who}» duró {} s ({via})",
        started.elapsed().as_secs()
    ));
    Ok(())
}

// ───────────── equipos de confianza: entrar sin contraseña ─────────────

/// Un equipo de confianza llega con su id. Se compara su secreto dentro de SPAKE2; un id
/// desconocido o quitado recibe exactamente el mismo fallo que un secreto incorrecto (no se
/// puede averiguar qué ids existen). Nunca toca `PasswordGate`.
fn serve_trusted(
    incoming: crate::session::Incoming,
    device: crate::trust::DeviceId,
    slot: HandshakeSlot,
    via: &str,
    origin: &str,
    generation: u64,
) -> io::Result<()> {
    let mut ticket = match crate::trust::begin_attempt(&device) {
        crate::trust::Attempt::Go(ticket) => ticket,
        crate::trust::Attempt::Unknown => {
            // Se termina el saludo con un secreto al azar: falla igual que uno incorrecto.
            let mut decoy = [0u8; 32];
            let _ = getrandom::getrandom(&mut decoy);
            let result = incoming.open_named(&decoy);
            drop(slot);
            crate::trust::record_unknown(&device);
            if matches!(&result, Err(e) if e.kind() == ErrorKind::PermissionDenied) {
                record_failure(origin);
            }
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "equipo que no es de confianza (o ya fue quitado)",
            ));
        }
        crate::trust::Attempt::Limited(why) => {
            journal::error(&format!("saludo de equipo de confianza rechazado ({via}): {why}"));
            return Err(io::Error::other(why));
        }
    };
    let opened = incoming.open_named(&ticket.secret);
    drop(slot);
    ticket.outcome = match &opened {
        Ok(_) => Some(true),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Some(false),
        Err(_) => None,
    };
    let name = ticket.name.clone();
    drop(ticket);
    let (mut halves, claimed) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            if matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::TimedOut | ErrorKind::WouldBlock
            ) {
                record_failure(origin);
            }
            return Err(error);
        }
    };
    record_success(origin);
    // ¿Lo quitaron mientras saludaba? Entonces no entra.
    let Some(entry) = crate::trust::touch(&device) else {
        journal::info(&format!("«{name}» ya no es de confianza (lo quitaron durante el saludo)"));
        say_bye(&mut halves.1, REASON_REJECTED);
        return Ok(());
    };
    journal::info(&format!(
        "equipo de confianza «{}» VERIFICADO ({via}); dice llamarse «{}»",
        entry.name,
        shown_name(&claimed)
    ));
    let window = ASK_CONSENT.load(Ordering::Acquire);
    if !window && !entry.unattended {
        // Modo consola: no hay nadie que pueda dar el permiso que este equipo necesita.
        journal::info(&format!(
            "«{}» necesita permiso en pantalla y aquí no hay ventana (modo consola): rechazado",
            entry.name
        ));
        say_bye(&mut halves.1, REASON_REJECTED);
        return Ok(());
    }
    let asking = window && !entry.unattended;
    let peer = Peer {
        who: entry.name,
        verified: true,
        unattended: entry.unattended,
        device: Some(device),
    };
    admit(halves, via, generation, peer, asking)
}

/// "Quitar" en la lista de equipos de confianza: se borra su secreto y, si está dentro (o
/// esperando permiso, o en pausa), su sesión se corta al instante.
pub fn revoke_trusted(device: &crate::trust::DeviceId) -> io::Result<()> {
    crate::trust::remove(device)?;
    if active_session().is_some_and(|s| s.device.as_ref() == Some(device)) {
        journal::info("el equipo quitado estaba conectado: sesión cortada");
        end_session();
    }
    notify_ui();
    Ok(())
}

// ───────────── emparejar: "Recordar esta PC" ─────────────
//
// El visor lo pide (`Message::PairRequest`) dentro de una sesión ya aceptada. Se pregunta en
// pantalla; solo con el clic de la persona frente a esta PC se genera el secreto y se guarda.
// Sin respuesta en `PAIR_TIMEOUT`, o en modo consola (sin nadie que responda), es un "no".

/// Pedido pendiente de "Recordar esta PC", para mostrarlo en pantalla.
#[derive(Clone, Debug)]
pub struct PairAsk {
    /// Nombre que dice el visor (no verificado: es una sesión con contraseña).
    pub who: String,
    pub since: Instant,
    session: u64,
}

struct Pairing {
    /// Número de la sesión en curso (cambia en cada sesión).
    session: u64,
    allowed: bool,
    asks: u32,
    pending: Option<PairAsk>,
}

static PAIRING: Mutex<Pairing> = Mutex::new(Pairing {
    session: 0,
    allowed: false,
    asks: 0,
    pending: None,
});
/// Tiempo para responder a "¿Dejar que ... vuelva a entrar sin contraseña?".
pub const PAIR_TIMEOUT: Duration = Duration::from_secs(60);
/// Como mucho 3 pedidos por sesión: un visor no puede llenar la pantalla de preguntas.
const MAX_PAIR_ASKS: u32 = 3;

fn open_pairing(allowed: bool) {
    let mut pairing = lock(&PAIRING);
    pairing.session += 1;
    pairing.allowed = allowed;
    pairing.asks = 0;
    pairing.pending = None;
}

fn close_pairing() {
    let mut pairing = lock(&PAIRING);
    pairing.allowed = false;
    pairing.pending = None;
    drop(pairing);
    notify_ui();
}

/// El visor pidió "Recordar esta PC" (llega solo por el lector de una sesión aceptada).
fn on_pair_request() {
    let who = active_session().map(|s| s.who).unwrap_or_default();
    let mut pairing = lock(&PAIRING);
    if pairing.pending.is_some() {
        return;
    }
    if !pairing.allowed || pairing.asks >= MAX_PAIR_ASKS {
        drop(pairing);
        journal::info(&format!(
            "«{}» pidió que esta PC lo recuerde, pero en esta sesión no se puede (sin permiso en \
             pantalla, ya es de confianza o demasiados pedidos): no",
            shown_name(&who)
        ));
        send_to_viewer(Message::PairDeny);
        return;
    }
    pairing.asks += 1;
    let session = pairing.session;
    pairing.pending = Some(PairAsk {
        who: who.clone(),
        since: Instant::now(),
        session,
    });
    drop(pairing);
    journal::info(&format!(
        "«{}» pide que esta PC lo recuerde como equipo de confianza: se pregunta en pantalla",
        shown_name(&who)
    ));
    notify_ui();
}

/// Pedido de "Recordar esta PC" esperando respuesta. Pasado `PAIR_TIMEOUT`, se responde "no".
pub fn pending_pair() -> Option<PairAsk> {
    let mut pairing = lock(&PAIRING);
    let ask = pairing.pending.clone()?;
    if ask.since.elapsed() < PAIR_TIMEOUT {
        return Some(ask);
    }
    pairing.pending = None;
    drop(pairing);
    journal::info("nadie respondió a «Recordar esta PC»: no se recuerda");
    send_to_viewer(Message::PairDeny);
    notify_ui();
    None
}

/// Respuesta de la persona frente a esta PC. Con `accept`, se crea el equipo de confianza
/// (con acceso desatendido solo si `unattended`) y se le da su secreto al visor por el canal
/// cifrado. Devuelve el nombre recordado.
pub fn answer_pair(accept: bool, unattended: bool) -> Result<Option<String>, String> {
    let ask = {
        let mut pairing = lock(&PAIRING);
        match pairing.pending.take() {
            Some(ask) if ask.session == pairing.session && pairing.allowed => ask,
            _ => return Ok(None),
        }
    };
    if active_session().is_none_or(|s| s.asking) {
        return Ok(None);
    }
    notify_ui();
    if !accept {
        journal::info(&format!("no se recuerda a «{}»: la persona frente a esta PC dijo que no", shown_name(&ask.who)));
        send_to_viewer(Message::PairDeny);
        return Ok(None);
    }
    let name = if ask.who.is_empty() { "Equipo sin nombre".to_string() } else { ask.who.clone() };
    let (device, secret) = match crate::trust::add(&name, unattended) {
        Ok(pair) => pair,
        Err(error) => {
            journal::error(&format!("no pude guardar el equipo de confianza: {error}"));
            send_to_viewer(Message::PairDeny);
            return Err(format!("No se pudo guardar: {error}"));
        }
    };
    // Desde ahora "Quitar" también corta esta sesión.
    if let Some(session) = lock(&ACTIVE).session.as_mut() {
        session.device = Some(device);
    }
    send_to_viewer(Message::PairGrant {
        device,
        secret,
        unattended,
        host_name: crate::trust::my_name(),
    });
    notify_ui();
    Ok(Some(name))
}

// ───────────── reanudación tras un corte de red ─────────────
//
// Dentro de la sesión ya cifrada y aceptada, el anfitrión le da al visor un secreto aleatorio
// de 32 bytes (`Message::Resume`), uno nuevo por cada conexión. Si la conexión se corta, la
// sesión queda EN PAUSA hasta `RESUME_WINDOW`: sin conexión no hay lector, así que no se
// aplica ninguna entrada. El visor vuelve por el mismo camino y hace un saludo SPAKE2 de
// reanudación (distinguible del normal) con ese secreto como contraseña.
// - El secreto solo une una conexión nueva a ESTA sesión ya aceptada: nunca abre una sesión
//   nueva, nunca toca `PasswordGate` ni se salta el permiso de una sesión nueva.
// - Un solo intento a la vez; si falla (secreto incorrecto), queda invalidado y, si la sesión
//   estaba en pausa, termina. Si acierta, se gasta y la conexión nueva recibe otro.
// - Caduca a los 30 s de pausa; "Terminar sesión", "Dejar de compartir" o el fin de la sesión
//   lo borran.

type Halves = (SecureReader, SecureWriter);

struct Resumable {
    generation: u64,
    token: [u8; 32],
    joins: mpsc::SyncSender<Halves>,
    /// `Some` desde que se cortó la conexión.
    paused_since: Option<Instant>,
    in_flight: bool,
}

static RESUMABLE: Mutex<Option<Resumable>> = Mutex::new(None);
/// 30 s; las pruebas lo acortan.
static RESUME_WINDOW_MS: AtomicU64 = AtomicU64::new(30_000);

fn resume_window() -> Duration {
    Duration::from_millis(RESUME_WINDOW_MS.load(Ordering::Relaxed))
}

fn resumable_now(entry: &Resumable, generation: u64) -> bool {
    entry.generation == generation
        && alive(generation)
        && !entry.in_flight
        && entry.paused_since.is_none_or(|since| since.elapsed() < resume_window())
}

/// ¿Hay una sesión de esta tanda que se pueda reanudar? (Para no rechazar de entrada al
/// visor que vuelve aunque la PC esté "ocupada" y la contraseña ya usada.)
fn resume_open(generation: u64) -> bool {
    lock(&RESUMABLE)
        .as_ref()
        .is_some_and(|entry| resumable_now(entry, generation))
}

/// Secreto nuevo para la conexión que empieza. Devuelve por dónde llegará la conexión que
/// reanude.
fn issue_resume(generation: u64) -> Option<([u8; 32], mpsc::Receiver<Halves>)> {
    let mut token = [0u8; 32];
    if getrandom::getrandom(&mut token).is_err() {
        journal::error("sin azar del sistema: esta sesión no se podrá reanudar si se corta");
        *lock(&RESUMABLE) = None;
        return None;
    }
    let (joins, rx) = mpsc::sync_channel(1);
    *lock(&RESUMABLE) = Some(Resumable {
        generation,
        token,
        joins,
        paused_since: None,
        in_flight: false,
    });
    Some((token, rx))
}

fn set_paused(paused: bool) {
    if let Some(entry) = lock(&RESUMABLE).as_mut() {
        entry.paused_since = paused.then(Instant::now);
    }
    if let Some(session) = lock(&ACTIVE).session.as_mut() {
        session.reconnecting = paused;
    }
    notify_ui();
}

/// Borra el secreto de reanudar (fin de la sesión).
fn clear_resume(generation: u64) {
    let mut entry = lock(&RESUMABLE);
    if entry.as_ref().is_some_and(|e| e.generation == generation) {
        *entry = None;
    }
}

/// Un visor quiere reanudar. Un intento a la vez; el secreto se compara dentro de SPAKE2.
fn resume(
    incoming: crate::session::Incoming,
    slot: HandshakeSlot,
    origin: &str,
    generation: u64,
) -> io::Result<()> {
    let token = {
        let mut guard = lock(&RESUMABLE);
        match guard.as_mut() {
            Some(entry) if resumable_now(entry, generation) => {
                entry.in_flight = true;
                entry.token
            }
            _ => {
                drop(guard);
                journal::info("intento de reanudar sin una sesión en pausa: rechazado");
                return Err(io::Error::other("no hay ninguna sesión para reanudar"));
            }
        }
    };
    let opened = incoming.open(&token);
    drop(slot);
    let mut guard = lock(&RESUMABLE);
    let ours = guard.as_ref().is_some_and(|e| e.generation == generation && e.token == token);
    match opened {
        Ok(halves) if ours => {
            let entry = guard.take().expect("comprobado arriba");
            drop(guard);
            record_success(origin);
            journal::info("secreto de reanudación correcto: la sesión sigue por la conexión nueva");
            // Si la sesión terminó justo ahora, el envío falla y la conexión se cierra.
            let _ = entry.joins.send(halves);
            Ok(())
        }
        Ok((_, mut writer)) => {
            drop(guard);
            say_bye(&mut writer, REASON_ENDED);
            Ok(())
        }
        Err(error) => {
            if ours {
                if error.kind() == ErrorKind::PermissionDenied {
                    // Un solo intento: el secreto queda invalidado. Si la sesión estaba en
                    // pausa, termina (ver `pause`).
                    *guard = None;
                    drop(guard);
                    record_failure(origin);
                    journal::error(
                        "secreto de reanudación INCORRECTO: queda invalidado y la sesión no se \
                         podrá reanudar",
                    );
                } else if let Some(entry) = guard.as_mut() {
                    entry.in_flight = false;
                }
            }
            Err(error)
        }
    }
}

// ───────────── la sesión: una o más conexiones seguidas ─────────────

/// Cómo terminó una conexión.
enum ConnEnd {
    /// "Terminar sesión", "Dejar de compartir" o falló la captura.
    HostEnded,
    /// Terminó la conexión: el lector dice si fue un Bye del visor o un corte.
    Finished,
    /// El visor reanudó por otra conexión antes de que esta se diera por perdida.
    Replaced(Halves),
}

/// Lo que comparten las conexiones de una misma sesión.
struct SessionCore {
    stop: AtomicBool,
    slot: Arc<Slot<DesktopFrame>>,
    size: PictureSize,
    requested: AtomicU8,
    monitors: Mutex<Vec<MonitorInfo>>,
    /// Una conexión nueva necesita una foto completa aunque la pantalla esté quieta.
    refresh: AtomicBool,
}

/// Una conexión con el visor: su lector, su escritor y su propio "parar".
struct Connection {
    stop: Arc<AtomicBool>,
    /// Bye que manda el escritor al cerrar; `NO_BYE` si la conexión se perdió o se reemplazó.
    reason: Arc<AtomicU8>,
    reader: thread::JoinHandle<ReaderEnd>,
    writer: thread::JoinHandle<()>,
}

const NO_BYE: u8 = u8::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReaderEnd {
    Bye,
    Lost,
    Stopped,
}

impl Connection {
    fn start(halves: Halves, core: &Arc<SessionCore>, preamble: Vec<Message>, via: &str) -> Self {
        let (mut reader_stream, writer_stream) = halves;
        let stop = Arc::new(AtomicBool::new(false));
        let reason = Arc::new(AtomicU8::new(NO_BYE));
        core.refresh.store(true, Ordering::Release);

        let core_r = Arc::clone(core);
        let stop_r = Arc::clone(&stop);
        let via = via.to_string();
        let reader = thread::spawn(move || {
            // Pase lo que pase en el lector (incluso un pánico), al final se sueltan las teclas
            // y botones: nunca queda una tecla apretada (auditoría #7).
            let mut held = Held {
                keys: HashSet::new(),
                buttons: 0,
                key_presses: 0,
                clicks: 0,
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                host_reader(&mut reader_stream, &mut held, &stop_r, &core_r, &via)
            }));
            let end = outcome.unwrap_or_else(|_| {
                journal::error("el lector de la sesión falló; cierro la conexión");
                ReaderEnd::Lost
            });
            // Para poder reconstruir después qué hizo el visor (auditoría F-11).
            journal::info(&format!(
                "entrada remota recibida: {} teclas, {} clics",
                held.key_presses, held.clicks
            ));
            release_held(&held, &core_r.size);
            stop_r.store(true, Ordering::Release);
            core_r.slot.poke();
            end
        });

        let core_w = Arc::clone(core);
        let stop_w = Arc::clone(&stop);
        let reason_w = Arc::clone(&reason);
        let writer = thread::spawn(move || {
            writer_loop(writer_stream, &stop_w, &core_w, &reason_w, preamble)
        });
        Self {
            stop,
            reason,
            reader,
            writer,
        }
    }

    fn finished(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Cierra la conexión (con un Bye si `reason` lo pide) y espera a sus hilos.
    fn close(self, reason: u8, core: &SessionCore) -> ReaderEnd {
        self.reason.store(reason, Ordering::Release);
        self.stop.store(true, Ordering::Release);
        core.slot.poke();
        let _ = self.writer.join();
        self.reader.join().unwrap_or(ReaderEnd::Lost)
    }
}

/// La sesión aceptada: video, entrada, portapapeles, archivos y chat, por una conexión o
/// por varias seguidas si la red se corta y el visor vuelve a tiempo.
fn run_session(first: Halves, via: &str, generation: u64) {
    let core = Arc::new(SessionCore {
        stop: AtomicBool::new(false),
        slot: Arc::new(Slot::new()),
        size: PictureSize::default(),
        requested: AtomicU8::new(0),
        monitors: Mutex::new(Vec::new()),
        refresh: AtomicBool::new(false),
    });
    // Cada sesión empieza con la cola vacía, el portapapeles como diga `CLIPBOARD_DEFAULT` y el
    // chat en blanco. Encendido, lo que ya estaba copiado NO se envía (ClipSync empieza ahora).
    lock(&OUTBOX).clear();
    *lock(&WAKE_WRITER) = Some(Arc::clone(&core.slot));
    let clip_default = CLIPBOARD_DEFAULT.load(Ordering::Acquire);
    CLIPBOARD_ON.store(clip_default, Ordering::Release);
    *lock(&HOST_CLIP) = clip_default.then(ClipSync::start);
    if clip_default {
        journal::info("portapapeles compartido activado (así empieza cada sesión)");
    }
    lock(&CHAT).clear();
    CHAT_UNREAD.store(0, Ordering::Release);

    let core_p = Arc::clone(&core);
    let producer = thread::spawn(move || {
        produce(&core_p);
        // Sin captura no hay sesión.
        core_p.stop.store(true, Ordering::Release);
    });
    let core_c = Arc::clone(&core);
    let clip = thread::spawn(move || clipboard_loop(&core_c.stop));

    let mut next = Some(first);
    let mut resumed = 0u32;
    while let Some(halves) = next.take() {
        let resume = issue_resume(generation);
        let mut preamble = Vec::new();
        if let Some((token, _)) = &resume {
            preamble.push(Message::Resume { token: *token });
        }
        preamble.push(Message::ClipboardState {
            enabled: clipboard_enabled(),
        });
        let monitors = lock(&core.monitors).clone();
        if !monitors.is_empty() {
            preamble.push(Message::Monitors(monitors));
        }
        preamble.push(Message::ScreenState {
            protected: PROTECTED.load(Ordering::Relaxed),
        });
        preamble.push(current_cursor());
        let connection = Connection::start(halves, &core, preamble, via);
        let mut joins = resume.map(|(_, rx)| rx);
        let end = loop {
            if END_SESSION.swap(false, Ordering::AcqRel) || !alive(generation) {
                journal::info("sesión terminada desde esta PC");
                break ConnEnd::HostEnded;
            }
            if core.stop.load(Ordering::Acquire) {
                break ConnEnd::HostEnded;
            }
            if let Some(rx) = &joins {
                match rx.try_recv() {
                    Ok(halves) => break ConnEnd::Replaced(halves),
                    // Un intento fallido invalidó el secreto: esta conexión sigue, pero ya
                    // no se podrá reanudar si se corta.
                    Err(mpsc::TryRecvError::Disconnected) => joins = None,
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            if connection.finished() {
                break ConnEnd::Finished;
            }
            thread::sleep(Duration::from_millis(100));
        };
        match end {
            ConnEnd::HostEnded => {
                connection.close(REASON_ENDED, &core);
            }
            ConnEnd::Replaced(halves) => {
                connection.close(NO_BYE, &core);
                resumed += 1;
                journal::info("el visor reanudó la sesión por una conexión nueva");
                next = Some(halves);
            }
            ConnEnd::Finished => match connection.close(NO_BYE, &core) {
                // El visor se despidió: fin, y el secreto de reanudar se borra abajo.
                ReaderEnd::Bye => {}
                _ => {
                    if let Some(halves) = pause(joins, generation) {
                        resumed += 1;
                        next = Some(halves);
                    }
                }
            },
        }
    }

    clear_resume(generation);
    core.stop.store(true, Ordering::Release);
    core.slot.poke();
    let _ = producer.join();
    let _ = clip.join();
    // Nada de la sesión sobrevive a la sesión.
    crate::transfer::abort_all("terminó la sesión");
    CLIPBOARD_ON.store(false, Ordering::Release);
    *lock(&HOST_CLIP) = None;
    *lock(&WAKE_WRITER) = None;
    lock(&OUTBOX).clear();
    if resumed > 0 {
        journal::info(&format!("la sesión se reanudó {resumed} vez/veces tras cortes de red"));
    }
}

/// Se cortó la conexión: la sesión espera al visor hasta `RESUME_WINDOW` sin aplicar nada.
fn pause(joins: Option<mpsc::Receiver<Halves>>, generation: u64) -> Option<Halves> {
    crate::transfer::abort_all("se cortó la conexión");
    let Some(joins) = joins else {
        journal::info("se perdió la conexión con el visor y no se puede reanudar: sesión terminada");
        return None;
    };
    let window = resume_window();
    set_paused(true);
    journal::info(&format!(
        "se perdió la conexión con el visor: sesión EN PAUSA (sin control remoto) hasta {} s \
         por si se reconecta",
        window.as_secs()
    ));
    let started = Instant::now();
    let result = loop {
        if END_SESSION.swap(false, Ordering::AcqRel) || !alive(generation) {
            journal::info("sesión terminada desde esta PC durante la pausa");
            break None;
        }
        match joins.recv_timeout(Duration::from_millis(150)) {
            Ok(halves) => {
                journal::info(&format!(
                    "el visor se reconectó tras {:.0} s: sesión reanudada",
                    started.elapsed().as_secs_f32()
                ));
                break Some(halves);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                journal::info("falló el intento de reanudar: sesión terminada");
                break None;
            }
            Err(mpsc::RecvTimeoutError::Timeout) if started.elapsed() >= window => {
                journal::info("el visor no volvió a tiempo: sesión terminada");
                break None;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    if result.is_none() {
        clear_resume(generation);
    }
    set_paused(false);
    result
}


/// Monitor que se está enviando: su esquina en el escritorio virtual y su tamaño.
struct PictureSize {
    x: AtomicI32,
    y: AtomicI32,
    width: AtomicU32,
    height: AtomicU32,
    /// Se cambió de monitor (o se reabrió la captura): el próximo envío va completo.
    want_key: AtomicBool,
}

impl Default for PictureSize {
    fn default() -> Self {
        Self {
            x: AtomicI32::new(0),
            y: AtomicI32::new(0),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            want_key: AtomicBool::new(false),
        }
    }
}

impl PictureSize {
    fn screen(&self) -> Screen {
        Screen {
            x: self.x.load(Ordering::Relaxed),
            y: self.y.load(Ordering::Relaxed),
            width: self.width.load(Ordering::Relaxed),
            height: self.height.load(Ordering::Relaxed),
        }
    }

    fn set_origin(&self, x: i32, y: i32) {
        self.x.store(x, Ordering::Relaxed);
        self.y.store(y, Ordering::Relaxed);
    }
}

struct Held {
    keys: HashSet<u16>,
    buttons: u8,
    /// Solo para el registro: cuántas teclas y clics mandó el visor en la sesión.
    key_presses: u32,
    clicks: u32,
}

fn host_reader(
    stream: &mut SecureReader,
    held: &mut Held,
    stop: &AtomicBool,
    core: &SessionCore,
    via: &str,
) -> ReaderEnd {
    let (size, requested) = (&core.size, &core.requested);
    let mut logged = false;
    let mut logged_key = false;
    let mut last_select: Option<Instant> = None;
    let mut last_lock: Option<Instant> = None;
    let mut chat_times: VecDeque<Instant> = VecDeque::new();
    // Lecturas cortas: en Windows cerrar el socket desde otro hilo no despierta una lectura
    // bloqueada. Sin esto, tras "Terminar sesión" un visor que siguiera mandando teclas
    // seguiría controlando la PC. Cada mensaje es un registro cifrado completo, así que una
    // lectura agotada entre mensajes se reintenta sin perder nada.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let mut last_heard = Instant::now();
    loop {
        if stop.load(Ordering::Acquire) || core.stop.load(Ordering::Acquire) {
            break ReaderEnd::Stopped;
        }
        let message = crate::proto::read_msg(stream);
        if stop.load(Ordering::Acquire) || core.stop.load(Ordering::Acquire) {
            // La conexión terminó mientras leíamos: nada de lo que llegue se aplica.
            break ReaderEnd::Stopped;
        }
        if message.is_ok() {
            last_heard = Instant::now();
        }
        match message {
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if last_heard.elapsed() > SESSION_IDLE {
                    journal::info("el visor dejó de mandar latidos");
                    break ReaderEnd::Lost;
                }
            }
            Ok(Message::Bye { .. }) => {
                journal::info("el visor cerró la sesión");
                break ReaderEnd::Bye;
            }
            Ok(Message::Chat { text }) => {
                // Como mucho 5 mensajes cada 5 s: el chat no puede inundar la pantalla.
                chat_times.retain(|t| t.elapsed() < Duration::from_secs(5));
                if chat_times.len() >= 5 {
                    continue;
                }
                chat_times.push_back(Instant::now());
                if let Some(text) = crate::proto::clean_chat(&text) {
                    journal::info(&format!(
                        "chat: mensaje del visor ({} caracteres)",
                        text.chars().count()
                    ));
                    push_chat(false, text);
                }
            }
            Ok(Message::Lock) => {
                let too_soon = last_lock.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                if !too_soon {
                    last_lock = Some(Instant::now());
                    journal::info("el visor pidió BLOQUEAR esta PC (como Win+L)");
                    lock_workstation();
                }
            }
            Ok(Message::SelectMonitor { index }) => {
                // Como mucho 3 cambios por segundo, y solo si de verdad cambia: una ráfaga
                // no puede llenar el registro ni reabrir la captura sin parar.
                let too_soon = last_select.is_some_and(|t| t.elapsed() < Duration::from_millis(300));
                if !too_soon && requested.load(Ordering::Relaxed) != index {
                    last_select = Some(Instant::now());
                    requested.store(index, Ordering::Relaxed);
                    journal::info(&format!("cambio al monitor {}", index as u16 + 1));
                }
            }
            Ok(Message::Input(input)) => {
                if !logged {
                    journal::info("recibiendo ratón y teclado");
                    logged = true;
                }
                if !logged_key && matches!(input, Input::Key { .. }) {
                    journal::info("llegó la primera tecla del visor");
                    logged_key = true;
                }
                remember_held(held, &input);
                apply_input(&input, &size.screen());
            }
            Ok(
                message @ (Message::Clipboard { .. }
                | Message::FileOffer { .. }
                | Message::FileChunk { .. }
                | Message::FileDone { .. }
                | Message::FileCancel { .. }),
            ) => on_session_message(message, via),
            // "Recordar esta PC": solo se pregunta en pantalla; nada se guarda sin un clic.
            Ok(Message::PairRequest) => on_pair_request(),
            Ok(_) => {}
            Err(error) => {
                journal::info(&format!("conexión cerrada: {error}"));
                break ReaderEnd::Lost;
            }
        }
    }
    // Soltar teclas y cerrar la conexión lo hace quien lanzó este lector, también tras un pánico.
}

/// Bloquea la PC como Win+L. Solo la llama el lector de una sesión ya aceptada.
fn lock_workstation() {
    if let Err(error) = unsafe { windows::Win32::System::Shutdown::LockWorkStation() } {
        journal::error(&format!("no pude bloquear la PC: {error}"));
    }
}

// ───────────── chat ─────────────

#[derive(Clone, Debug)]
pub struct ChatLine {
    /// `true` si lo escribió la persona frente a esta PC.
    pub mine: bool,
    pub text: String,
}

static CHAT: Mutex<Vec<ChatLine>> = Mutex::new(Vec::new());
static CHAT_UNREAD: AtomicU32 = AtomicU32::new(0);
const CHAT_KEEP: usize = 100;

fn push_chat(mine: bool, text: String) {
    let mut chat = lock(&CHAT);
    if chat.len() >= CHAT_KEEP {
        chat.remove(0);
    }
    chat.push(ChatLine { mine, text });
    drop(chat);
    if !mine {
        CHAT_UNREAD.fetch_add(1, Ordering::AcqRel);
    }
    notify_ui();
}

pub fn chat_lines() -> Vec<ChatLine> {
    lock(&CHAT).clone()
}

/// Mensajes del visor que la persona aún no vio; leerlos los marca como vistos.
pub fn chat_unread(mark_read: bool) -> u32 {
    if mark_read {
        CHAT_UNREAD.swap(0, Ordering::AcqRel)
    } else {
        CHAT_UNREAD.load(Ordering::Acquire)
    }
}

/// La persona frente a esta PC responde. Solo con una sesión aceptada en curso.
pub fn send_chat(text: &str) -> bool {
    if active_session().is_none_or(|s| s.asking) {
        return false;
    }
    let Some(text) = crate::proto::clean_chat(text) else {
        return false;
    };
    journal::info(&format!(
        "chat: mensaje al visor ({} caracteres)",
        text.chars().count()
    ));
    send_to_viewer(Message::Chat { text: text.clone() });
    push_chat(true, text);
    true
}

fn remember_held(held: &mut Held, input: &Input) {
    match *input {
        Input::Key { scan, down: true } => {
            // Una tecla mantenida repite "down": se cuenta solo la primera pulsación.
            if held.keys.insert(scan) {
                held.key_presses = held.key_presses.saturating_add(1);
            }
        }
        Input::Key { scan, down: false } => {
            held.keys.remove(&scan);
        }
        Input::MouseButton { button, down: true } if button <= 7 => {
            held.buttons |= 1 << button;
            held.clicks = held.clicks.saturating_add(1);
        }
        Input::MouseButton {
            button,
            down: false,
        } if button <= 7 => {
            held.buttons &= !(1 << button);
        }
        _ => {}
    }
}

fn release_held(held: &Held, size: &PictureSize) {
    let screen = size.screen();
    for scan in &held.keys {
        apply_input(
            &Input::Key {
                scan: *scan,
                down: false,
            },
            &screen,
        );
    }
    for button in [BUTTON_LEFT, BUTTON_RIGHT, BUTTON_MIDDLE] {
        if held.buttons & (1 << button) != 0 {
            apply_input(
                &Input::MouseButton {
                    button,
                    down: false,
                },
                &screen,
            );
        }
    }
}

fn writer_loop(
    mut stream: SecureWriter,
    stop: &AtomicBool,
    core: &SessionCore,
    end_reason: &AtomicU8,
    preamble: Vec<Message>,
) {
    let slot = &core.slot;
    let size = &core.size;
    // Encoder nuevo por conexión: lo primero que recibe un visor (también al reanudar) es un
    // frame completo.
    let mut encoder = crate::delta::Encoder::new();
    let mut sent = 0u64;
    let mut sent_at_log = 0u64;
    let mut bytes = 0u64;
    let mut last_log = Instant::now();
    let mut last_write = Instant::now();
    for message in preamble {
        if let Err(error) = write_msg(&mut stream, &message) {
            journal::info(&format!("no pude empezar a enviar: {error}"));
            stop.store(true, Ordering::Release);
            return;
        }
    }
    loop {
        let frame = match slot.take_for(stop, Duration::from_secs(1)) {
            Taken::Value(frame) => Some(frame),
            Taken::Timeout => None,
            Taken::Stop => break,
        };
        // Con la pantalla cambiando siempre hay un frame listo: la parada se mira aquí también.
        if stop.load(Ordering::Acquire) {
            break;
        }
        loop {
            let Some(message) = lock(&OUTBOX).pop_front() else {
                break;
            };
            if let Err(error) = write_msg(&mut stream, &message) {
                journal::error(&format!("no pude enviar un aviso: {error}"));
                stop.store(true, Ordering::Relaxed);
                return;
            }
            last_write = Instant::now();
        }
        let Some(frame) = frame else {
            // Pantalla quieta: un latido para que el visor sepa que seguimos aquí.
            if last_write.elapsed() >= HEARTBEAT {
                if let Err(error) = write_msg(&mut stream, &Message::Ping { millis: 0 }) {
                    journal::info(&format!("el visor ya no responde: {error}"));
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
                last_write = Instant::now();
            }
            continue;
        };
        let width = frame.width;
        let height = frame.height;
        // El delta va contra lo último ENVIADO (lo recuerda `encoder`), no contra la captura
        // anterior: el Slot pudo descartar capturas intermedias.
        let force_key = size.want_key.swap(false, Ordering::AcqRel);
        let Some(update) = encoder.encode(frame, force_key) else {
            continue;
        };
        match crate::proto::write_msg_counted(&mut stream, &Message::Frame(update)) {
            Ok(len) => bytes += len as u64,
            Err(error) => {
                journal::error(&format!("no pude enviar la imagen: {error}"));
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
        last_write = Instant::now();
        sent += 1;
        if last_log.elapsed() >= Duration::from_secs(10) {
            let secs = last_log.elapsed().as_secs_f64();
            journal::info(&format!(
                "video {width}x{height}: {:.1} frames/s, {:.0} KB/s, {sent} frames en total",
                (sent - sent_at_log) as f64 / secs,
                bytes as f64 / 1024.0 / secs,
            ));
            sent_at_log = sent;
            bytes = 0;
            last_log = Instant::now();
        }
    }
    let reason = end_reason.load(Ordering::Acquire);
    if reason != NO_BYE {
        let _ = write_msg(&mut stream, &Message::Bye { reason });
    }
    stream.shutdown();
}

/// Último cursor enviado (forma o imagen): una conexión nueva (al reanudar) lo recibe de entrada.
static LAST_CURSOR: Mutex<Option<Message>> = Mutex::new(None);

/// Mensaje para el cursor que se ve ahora. Uno propio (juegos, programas de diseño) viaja como
/// imagen; si no se puede leer, como flecha.
fn cursor_message(now: crate::capture::CursorNow) -> Message {
    use crate::capture::CursorNow;
    match now {
        CursorNow::Shape(shape) => Message::Cursor { shape },
        CursorNow::Custom(handle) => match crate::capture::cursor_image(handle) {
            Some(image) => Message::CursorImage(image),
            None => Message::Cursor { shape: CursorShape::Arrow },
        },
    }
}

/// Avisa al visor cuando cambia el cursor (flecha, manita, redimensionar... o el dibujo propio
/// de un programa). Solo lee: no mueve el cursor ni cambia nada en esta PC. Un byte por cambio
/// de forma; la imagen de un cursor propio, solo cuando es distinta de la última enviada.
fn watch_cursor(core: &SessionCore) {
    let mut last = None;
    let mut last_protected: Option<bool> = None;
    let mut tick = 0u32;
    // Lo de una sesión anterior no vale: el primer vistazo se envía siempre.
    *lock(&LAST_CURSOR) = None;
    while !core.stop.load(Ordering::Relaxed) {
        let now = crate::capture::cursor_now();
        if last != Some(now) {
            last = Some(now);
            let message = cursor_message(now);
            let mut sent = lock(&LAST_CURSOR);
            // Hay programas que crean un cursor nuevo con el mismo dibujo una y otra vez.
            if sent.as_ref() != Some(&message) {
                *sent = Some(message.clone());
                drop(sent);
                send_to_viewer(message);
            }
        }
        // Cada ~0,5 s: ¿Windows pasó a una pantalla protegida (bloqueo, UAC, protector)?
        if tick % 12 == 0 {
            let protected = crate::capture::protected_screen();
            if last_protected != Some(protected) {
                if protected {
                    journal::info(
                        "pantalla protegida de Windows (bloqueo, permiso de administrador o protector de pantalla): no se puede ver ni controlar hasta que alguien la desbloquee aquí",
                    );
                } else if last_protected == Some(true) {
                    journal::info("terminó la pantalla protegida: vuelve la imagen");
                    // Al volver, una foto completa (la captura pudo quedar desfasada).
                    core.refresh.store(true, Ordering::Release);
                }
                last_protected = Some(protected);
                PROTECTED.store(protected, Ordering::Relaxed);
                send_to_viewer(Message::ScreenState { protected });
            }
        }
        tick = tick.wrapping_add(1);
        thread::sleep(Duration::from_millis(40));
    }
}

/// Si la pantalla está protegida ahora mismo: una conexión nueva (al reanudar) lo sabe de entrada.
static PROTECTED: AtomicBool = AtomicBool::new(false);

fn current_cursor() -> Message {
    lock(&LAST_CURSOR)
        .clone()
        .unwrap_or_else(|| cursor_message(crate::capture::cursor_now()))
}

fn produce(core: &SessionCore) {
    thread::scope(|scope| {
        scope.spawn(|| watch_cursor(core));
        produce_frames(core);
    });
}

fn produce_frames(core: &SessionCore) {
    let (stop, slot, size, requested) = (&core.stop, &*core.slot, &core.size, &core.requested);
    let monitors = list_monitors();
    if !monitors.is_empty() {
        journal::info(&format!("{} monitor(es) en este equipo", monitors.len()));
        *lock(&core.monitors) = monitors.clone();
        send_to_viewer(Message::Monitors(monitors.clone()));
    }
    // La primera imagen ya sale al empezar; una conexión nueva (al reanudar) la pide aparte.
    core.refresh.store(false, Ordering::Release);
    match Capturer::open_monitor(0) {
        Ok(mut capturer) => {
            let mut current = 0u8;
            publish_snapshot(&capturer, slot, size);
            let mut reopened = 0;
            while !stop.load(Ordering::Relaxed) {
                if core.refresh.swap(false, Ordering::AcqRel) {
                    // Con la pantalla quieta DXGI no entrega nada: se toma una foto.
                    publish_snapshot(&capturer, slot, size);
                }
                let wanted = requested.load(Ordering::Relaxed);
                if wanted != current {
                    match Capturer::open_monitor(wanted) {
                        Ok(next) => {
                            capturer = next;
                            current = wanted;
                            reopened = 0;
                            publish_snapshot(&capturer, slot, size);
                            continue;
                        }
                        Err(error) => {
                            // Índice inválido o monitor desconectado: se vuelve al actual
                            // en lugar de reintentar en cada vuelta.
                            journal::error(&error.to_string());
                            requested.store(current, Ordering::Relaxed);
                        }
                    }
                }
                let started = Instant::now();
                match capturer.next(33) {
                    Ok(Some(frame)) => {
                        publish(slot, size, frame);
                        thread::sleep(Duration::from_millis(33).saturating_sub(started.elapsed()));
                    }
                    Ok(None) => {}
                    Err(error)
                        if (error.access_lost && reopened < 3)
                            || crate::capture::protected_screen() =>
                    {
                        if crate::capture::protected_screen() {
                            // Bloqueo, UAC o protector de pantalla: Windows no deja capturar.
                            // Se espera a que vuelva el escritorio normal, sin cortar la sesión.
                            while !stop.load(Ordering::Relaxed) && crate::capture::protected_screen() {
                                thread::sleep(Duration::from_millis(300));
                            }
                            reopened = 0;
                        } else {
                            reopened += 1;
                            journal::info("el modo de pantalla cambió; reabro la captura");
                        }
                        match Capturer::open_monitor(current) {
                            Ok(next) => {
                                capturer = next;
                                publish_snapshot(&capturer, slot, size);
                            }
                            // Si justo volvió a protegerse, la vuelta siguiente espera otra vez.
                            Err(_) if crate::capture::protected_screen() => {}
                            Err(error) => {
                                journal::error(&error.to_string());
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        journal::error(&error.to_string());
                        break;
                    }
                }
            }
        }
        Err(error) => {
            journal::error(&format!("{error}. Sigo con captura básica"));
            gdi_loop(core, &monitors);
        }
    }
}

fn publish_snapshot(capturer: &Capturer, slot: &Slot<DesktopFrame>, size: &PictureSize) {
    size.set_origin(capturer.origin_x, capturer.origin_y);
    size.want_key.store(true, Ordering::Release);
    publish_first(
        capture_screen(
            capturer.origin_x,
            capturer.origin_y,
            capturer.width,
            capturer.height,
        ),
        "DXGI",
        slot,
        size,
    );
}

fn publish(slot: &Slot<DesktopFrame>, size: &PictureSize, frame: DesktopFrame) {
    size.width.store(frame.width, Ordering::Relaxed);
    size.height.store(frame.height, Ordering::Relaxed);
    slot.set(frame);
}

fn publish_first(
    frame: Result<DesktopFrame, crate::capture::CaptureError>,
    kind: &str,
    slot: &Slot<DesktopFrame>,
    size: &PictureSize,
) {
    match frame {
        Ok(frame) => {
            journal::info(&format!(
                "primera imagen {}x{} ({kind})",
                frame.width, frame.height
            ));
            publish(slot, size, frame);
        }
        Err(error) => journal::error(&format!("no pude tomar la primera imagen: {error}")),
    }
}

fn gdi_loop(core: &SessionCore, monitors: &[MonitorInfo]) {
    let (stop, slot, size, requested) = (&core.stop, &*core.slot, &core.size, &core.requested);
    if monitors.is_empty() {
        journal::error("no hay un monitor");
        return;
    }
    let mut previous: Option<DesktopFrame> = None;
    let mut current = u8::MAX;
    while !stop.load(Ordering::Relaxed) {
        if core.refresh.swap(false, Ordering::AcqRel) {
            previous = None; // la próxima captura se publica aunque no haya cambiado
        }
        let wanted = requested
            .load(Ordering::Relaxed)
            .min(monitors.len() as u8 - 1);
        let monitor = &monitors[wanted as usize];
        if wanted != current {
            current = wanted;
            previous = None;
            size.set_origin(monitor.x, monitor.y);
            size.want_key.store(true, Ordering::Release);
        }
        let started = Instant::now();
        match capture_screen(monitor.x, monitor.y, monitor.width, monitor.height) {
            Ok(frame) => {
                let changed = previous.as_ref().is_none_or(|prior| {
                    prior.width != frame.width
                        || prior.height != frame.height
                        || prior.pixels != frame.pixels
                });
                if changed {
                    if previous.is_none() {
                        journal::info(&format!(
                            "primera imagen {}x{} (básica)",
                            frame.width, frame.height
                        ));
                    }
                    previous = Some(DesktopFrame {
                        width: frame.width,
                        height: frame.height,
                        pixels: frame.pixels.clone(),
                    });
                    publish(slot, size, frame);
                }
            }
            Err(error) => {
                journal::error(&error.to_string());
                break;
            }
        }
        thread::sleep(Duration::from_millis(66).saturating_sub(started.elapsed()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{read_msg, REASON_OK};
    use crate::secure::Role;
    use std::net::SocketAddr;

    // ───────────── reanudación ─────────────

    /// Anfitrión por la red local que sigue escuchando (para que el visor pueda volver).
    fn serve_lan() -> SocketAddr {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, false, "clave123"));
        thread::sleep(Duration::from_millis(300));
        addr
    }

    /// Lee hasta tener el secreto de reanudar y un frame completo.
    fn token_and_frame(reader: &mut SecureReader) -> [u8; 32] {
        let mut token = None;
        loop {
            match read_msg(reader).unwrap() {
                Message::Resume { token: t } => token = Some(t),
                Message::Frame(update) => {
                    assert!(update.key, "lo primero de cada conexión es un frame completo");
                    return token.expect("el secreto llega antes que la imagen");
                }
                _ => {}
            }
        }
    }

    fn resume_at(addr: SocketAddr, token: &[u8; 32]) -> io::Result<(SecureReader, SecureWriter)> {
        let stream = TcpStream::connect(addr)?;
        crate::session::open_resume(stream, token)
    }

    fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < limit, "{what}: no pasó en {limit:?}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            ASK_CONSENT.store(false, Ordering::Release);
            RESUME_WINDOW_MS.store(30_000, Ordering::Release);
            stop_sharing();
        }
    }

    /// Se corta la red: la sesión queda en pausa (sin entrada) y el visor vuelve con su
    /// secreto SIN contraseña ni permiso nuevo. El secreto es de un solo uso: vale una vez,
    /// la conexión nueva recibe otro.
    #[test]
    fn a_dropped_viewer_resumes_once_without_password_or_consent() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _cleanup = Cleanup;
        ASK_CONSENT.store(true, Ordering::Release);
        let addr = serve_lan();
        let (mut reader, writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        wait_until("pedir permiso", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.asking)
        });
        decide(true);
        let token = token_and_frame(&mut reader);

        // Corte de red: se cierran las dos mitades sin despedirse.
        drop(reader);
        drop(writer);
        wait_until("pausa", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.reconnecting)
        });
        assert!(BUSY.load(Ordering::Acquire), "la sesión en pausa sigue ocupando la PC");

        // La contraseña (ya usada) no sirve para colarse durante la pausa.
        let stolen = crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123");
        assert!(stolen.is_err(), "una sesión nueva entró durante la pausa");

        // El visor vuelve con su secreto: sin preguntar de nuevo.
        let (mut reader, mut writer) = resume_at(addr, &token).expect("no pudo reanudar");
        let token2 = token_and_frame(&mut reader);
        assert_ne!(token, token2, "cada conexión recibe un secreto nuevo");
        assert!(active_session().is_some_and(|s| !s.asking && !s.reconnecting));

        // El secreto ya usado no vale otra vez (y quien lo intente invalida el actual).
        assert!(resume_at(addr, &token).is_err(), "el secreto se pudo usar dos veces");
        // La sesión sigue viva por su conexión.
        let drain = thread::spawn(move || {
            let mut frames = 0;
            while let Ok(message) = read_msg(&mut reader) {
                match message {
                    Message::Bye { reason } => return (frames, Some(reason)),
                    Message::Frame(_) | Message::Ping { .. } => frames += 1,
                    _ => {}
                }
            }
            (frames, None)
        });
        thread::sleep(Duration::from_millis(300));
        assert!(BUSY.load(Ordering::Acquire), "un intento con un secreto viejo cortó la sesión");
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let _ = drain.join();
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        // Terminada la sesión, ni el último secreto sirve.
        assert!(resume_at(addr, &token2).is_err(), "se reanudó una sesión terminada");
        assert!(active_session().is_none());
    }

    /// El secreto caduca: pasados los segundos de pausa, la sesión termina y no se reanuda.
    #[test]
    fn an_expired_resume_secret_ends_the_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _cleanup = Cleanup;
        RESUME_WINDOW_MS.store(1_500, Ordering::Release);
        let addr = serve_lan();
        let (mut reader, writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        let token = token_and_frame(&mut reader);
        drop(reader);
        drop(writer);
        wait_until("pausa", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.reconnecting)
        });
        wait_until("fin por caducidad", Duration::from_secs(6), || !BUSY.load(Ordering::Acquire));
        assert!(resume_at(addr, &token).is_err(), "un secreto caducado reanudó la sesión");
    }

    /// "Terminar sesión" y "Dejar de compartir" invalidan el secreto, también en plena pausa.
    #[test]
    fn ending_or_stopping_invalidates_the_resume_secret() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _cleanup = Cleanup;
        for stop_while_paused in [false, true] {
            let addr = serve_lan();
            let (mut reader, writer) =
                crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123")
                    .unwrap();
            let token = token_and_frame(&mut reader);
            if stop_while_paused {
                drop(reader);
                drop(writer);
                wait_until("pausa", Duration::from_secs(5), || {
                    active_session().is_some_and(|s| s.reconnecting)
                });
                end_session();
            } else {
                end_session();
                assert_eq!(wait_bye(&mut reader), Some(REASON_ENDED));
            }
            wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
            assert!(
                resume_at(addr, &token).is_err(),
                "se reanudó tras terminar la sesión (pausa: {stop_while_paused})"
            );
        }
        // Dejar de compartir en plena pausa.
        let addr = serve_lan();
        let (mut reader, writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        let token = token_and_frame(&mut reader);
        drop(reader);
        drop(writer);
        wait_until("pausa", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.reconnecting)
        });
        stop_sharing();
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        assert!(resume_at(addr, &token).is_err());
    }

    /// Ataque: con un secreto de reanudar (válido o no) intentar abrir una sesión NUEVA y así
    /// saltarse la contraseña de un solo uso o el permiso en pantalla. Sin una sesión en pausa
    /// no hay nada que reanudar; y un secreto equivocado durante la pausa la termina.
    #[test]
    fn a_resume_secret_never_opens_a_new_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _cleanup = Cleanup;
        ASK_CONSENT.store(true, Ordering::Release);
        let addr = serve_lan();
        // Sin ninguna sesión: un saludo de reanudar no da nada ni muestra nada.
        assert!(resume_at(addr, &[0u8; 32]).is_err());
        assert!(active_session().is_none(), "un saludo de reanudar pidió permiso o abrió sesión");
        assert!(!burned_for(current_generation()), "un saludo de reanudar quemó la contraseña");

        // Sesión aceptada, se corta, y alguien prueba un secreto inventado.
        let (mut reader, writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        wait_until("pedir permiso", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.asking)
        });
        decide(true);
        let token = token_and_frame(&mut reader);
        drop(reader);
        drop(writer);
        wait_until("pausa", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.reconnecting)
        });
        let guess = resume_at(addr, &[9u8; 32]);
        assert_eq!(guess.err().map(|e| e.kind()), Some(ErrorKind::PermissionDenied));
        // Un solo intento: la sesión en pausa termina y el secreto bueno ya no sirve.
        wait_until("terminar la sesión", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        assert!(resume_at(addr, &token).is_err(), "tras un intento fallido se pudo reanudar");
    }

    /// Las pruebas comparten `BUSY` (una sesión por proceso), así que van de una en una.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// La prueba anterior puede haber terminado con su sesión cerrándose todavía (se despidió
    /// y salió). Antes de abrir otra, se espera a que esta PC quede libre; y los saludos
    /// estancados a propósito de otras pruebas no deben dejar en espera a 127.0.0.1.
    fn wait_idle() {
        let started = Instant::now();
        while BUSY.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(60) {
            thread::sleep(Duration::from_millis(20));
        }
        record_success("red local 127.0.0.1");
    }

    #[test]
    fn one_session_delivers_a_frame_then_bye() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        let server = thread::spawn(move || run(&serve_addr, true, "clave123").unwrap());

        let started = Instant::now();
        let stream = loop {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(stream) => break stream,
                Err(error) if started.elapsed() < Duration::from_secs(3) => {
                    thread::sleep(Duration::from_millis(20));
                    let _ = error;
                }
                Err(error) => panic!("no pude conectar con el anfitrión: {error}"),
            }
        };
        let (mut reader, mut writer) =
            crate::session::open(stream, Role::View, "clave123").unwrap();

        let mut saw_frame = false;
        let mut canvas = crate::delta::Canvas::new();
        loop {
            match read_msg(&mut reader) {
                Ok(Message::Frame(update)) => {
                    if !saw_frame {
                        assert!(update.key, "lo primero que llega debe ser un frame completo");
                        canvas.apply(&update).expect("el frame completo no se pudo armar");
                        saw_frame = true;
                        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
                    }
                }
                Ok(Message::Bye { .. }) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(saw_frame, "el anfitrión no envió ninguna imagen");
        server.join().unwrap();
    }

    /// Un visor que desaparece sin despedirse (corte de luz, red caída) no deja la PC
    /// "ocupada": sin latidos, el anfitrión cierra la sesión y vuelve a aceptar.
    #[test]
    fn silent_viewer_is_dropped_and_host_frees_up() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        RESUME_WINDOW_MS.store(2_000, Ordering::Release);
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, false, "clave123"));
        thread::sleep(Duration::from_millis(300));

        let stream = TcpStream::connect(addr).unwrap();
        let (mut reader, _writer) = crate::session::open(stream, Role::View, "clave123").unwrap();
        // No mandamos latidos. El anfitrión sí, así que nuestra lectura no se agota.
        let started = Instant::now();
        loop {
            match read_msg(&mut reader) {
                Ok(Message::Bye { .. }) | Err(_) => break,
                Ok(_) => {}
            }
            assert!(started.elapsed() < Duration::from_secs(40), "no cerró la sesión");
        }
        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(15), "cerró demasiado pronto: {waited:?}");
        // Un visor mudo también puede volver (red caída): la sesión queda en pausa el plazo
        // de reanudar y después se libera sola.
        let paused = Instant::now();
        while BUSY.load(Ordering::Relaxed) {
            assert!(
                paused.elapsed() < Duration::from_millis(RESUME_WINDOW_MS.load(Ordering::Relaxed) + 3_000),
                "la PC quedó ocupada"
            );
            thread::sleep(Duration::from_millis(50));
        }
        RESUME_WINDOW_MS.store(30_000, Ordering::Release);
    }

    /// Abre un anfitrión LAN de prueba y conecta un visor con la contraseña correcta.
    fn lan_session() -> (SecureReader, SecureWriter) {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, true, "clave123"));
        thread::sleep(Duration::from_millis(300));
        let stream = TcpStream::connect(addr).unwrap();
        crate::session::open(stream, Role::View, "clave123").unwrap()
    }

    fn wait_bye(reader: &mut SecureReader) -> Option<u8> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            match read_msg(reader) {
                Ok(Message::Bye { reason }) => return Some(reason),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Con la ventana abierta, la persona frente a la PC puede decir que no: el visor no recibe
    /// ni una imagen, solo el rechazo.
    #[test]
    fn consent_can_reject_a_correct_password() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        ASK_CONSENT.store(true, Ordering::Release);
        let (mut reader, _writer) = lan_session();
        // Espera a que la sesión aparezca "pidiendo permiso" y la rechaza.
        let started = Instant::now();
        while !active_session().is_some_and(|s| s.asking) {
            assert!(started.elapsed() < Duration::from_secs(5), "no pidió permiso");
            thread::sleep(Duration::from_millis(20));
        }
        decide(false);
        let first = read_msg(&mut reader).unwrap();
        ASK_CONSENT.store(false, Ordering::Release);
        assert!(
            matches!(first, Message::Bye { reason: REASON_REJECTED }),
            "llegó {first:?} en vez del rechazo"
        );
        thread::sleep(Duration::from_millis(200));
        assert!(active_session().is_none());
        assert!(!BUSY.load(Ordering::Relaxed));
    }

    /// "Terminar sesión" corta al visor y le dice por qué.
    #[test]
    fn end_session_kicks_the_viewer() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (mut reader, _writer) = lan_session();
        // Espera la primera imagen: la sesión está en marcha.
        loop {
            if let Message::Frame(_) = read_msg(&mut reader).unwrap() {
                break;
            }
        }
        end_session();
        assert_eq!(wait_bye(&mut reader), Some(REASON_ENDED));
        // El visor sigue con el socket abierto a propósito: el anfitrión no debe esperarlo.
        let started = Instant::now();
        while BUSY.load(Ordering::Relaxed) {
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "la PC quedó ocupada tras expulsar al visor"
            );
            thread::sleep(Duration::from_millis(20));
        }
        eprintln!("PC libre {:?} después de expulsar", started.elapsed());
    }

    /// Auditoría #3a: un saludo que gotea bytes ya no deja fuera al dueño. Antes el turno se
    /// tomaba antes de la contraseña y el plazo era por lectura.
    #[test]
    fn a_dripping_handshake_does_not_lock_out_the_owner() {
        use std::io::Write;
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, false, "clave123"));
        thread::sleep(Duration::from_millis(300));

        // Intruso: 1 byte cada 2 s, para siempre.
        let mut dripper = TcpStream::connect(addr).unwrap();
        let drip = thread::spawn(move || {
            for _ in 0..30 {
                if dripper.write_all(&[0x20]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            }
        });
        thread::sleep(Duration::from_millis(500));

        // El dueño, con la contraseña buena, entra a lo sumo tras el plazo total del saludo.
        let started = Instant::now();
        let stream = TcpStream::connect(addr).unwrap();
        let session = crate::session::open(stream, Role::View, "clave123");
        assert!(session.is_ok(), "el dueño no pudo entrar: {:?}", session.err());
        assert!(
            started.elapsed() < crate::secure::HANDSHAKE_TIMEOUT + Duration::from_secs(5),
            "tardó {:?}",
            started.elapsed()
        );
        let (_reader, mut writer) = session.unwrap();
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        stop_sharing();
        drop(drip);
    }

    /// Auditoría #3b: la espera por fallos es por origen y escalonada; un acierto la borra.
    #[test]
    fn failures_block_only_their_origin_and_reset_on_success() {
        let a = "prueba-origen-a";
        let b = "prueba-origen-b";
        for _ in 0..MAX_FAILS {
            record_failure(a);
        }
        assert!(locked_out(a));
        assert!(!locked_out(b), "un origen bloqueó a otro");
        record_success(a);
        assert!(!locked_out(a));
    }

    /// Auditoría #4: "Dejar de compartir" durante un saludo en curso: no hay sesión.
    #[test]
    fn stop_sharing_during_a_handshake_gives_no_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, false, "clave123"));
        thread::sleep(Duration::from_millis(300));
        let stream = TcpStream::connect(addr).unwrap();
        thread::sleep(Duration::from_millis(300));
        stop_sharing();
        // Termina el saludo con la contraseña correcta de esa tanda.
        let Ok((mut reader, _writer)) = crate::session::open(stream, Role::View, "clave123")
        else {
            return; // cortado antes: también vale
        };
        loop {
            match read_msg(&mut reader) {
                Ok(Message::Frame(_)) => panic!("llegó imagen después de dejar de compartir"),
                Ok(Message::Bye { reason }) => {
                    assert_eq!(reason, REASON_ENDED);
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    /// Auditoría #7: `SelectMonitor{255}` no tumba el lector ni deja la sesión sin control.
    #[test]
    fn select_monitor_255_is_harmless() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (mut reader, mut writer) = lan_session();
        loop {
            if let Message::Frame(_) = read_msg(&mut reader).unwrap() {
                break;
            }
        }
        // Como un visor real, se siguen leyendo las imágenes (si no, el anfitrión espera
        // a poder escribir y eso no es lo que se prueba aquí).
        let drain = thread::spawn(move || while read_msg(&mut reader).is_ok() {});
        write_msg(&mut writer, &Message::SelectMonitor { index: 255 }).unwrap();
        // El lector sigue vivo: un Bye nuestro cierra la sesión limpiamente.
        thread::sleep(Duration::from_millis(500));
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let started = Instant::now();
        // 10 s: una sesión con el lector muerto no se libera nunca; con la PC cargada (otras
        // pruebas, compilando) puede tardar más de los 3 s que había aquí antes.
        while BUSY.load(Ordering::Relaxed) {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "el lector murió: la sesión no atendió el Bye"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let _ = drain.join();
    }

    // ───────────── auditoría de seguridad (noviembre 2026) ─────────────

    /// Estas pruebas usan generaciones sintéticas enormes. Al terminar, el candado vuelve a
    /// cero: si no, rechazaría por "tanda vieja" las tandas reales de las demás pruebas.
    struct GateReset;

    impl Drop for GateReset {
        fn drop(&mut self) {
            *lock(&GATE) = PasswordGate {
                generation: 0,
                burned: None,
                in_flight: false,
            };
        }
    }

    fn gate_with(generation: u64, outcome: Option<Burned>) {
        gate_end(generation, outcome);
    }

    /// Ataque: probar dos contraseñas a la vez (relay + LAN en paralelo) o seguir probando tras un fallo.
    #[test]
    fn gate_gives_one_attempt_at_a_time_and_burns_on_failure() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _reset = GateReset;
        let g = 9_000_001;
        assert!(gate_begin(g));
        assert!(!gate_begin(g), "un segundo saludo en paralelo no debe entrar");
        gate_with(g, Some(Burned::Failed));
        assert_eq!(burned_reason(g), Some(Burned::Failed), "un fallo debe quemar la contraseña");
        assert!(!gate_begin(g), "con la contraseña quemada no hay más intentos");
        // Una tanda nueva (contraseña nueva) vuelve a dar un intento.
        let g2 = g + 1;
        assert!(gate_begin(g2));
        gate_with(g2, None);
        assert!(!burned_for(g2), "un saludo cortado no quema");
        assert!(gate_begin(g2));
        gate_with(g2, Some(Burned::Used));
        assert_eq!(burned_reason(g2), Some(Burned::Used), "un acierto también la gasta");
        assert!(!gate_begin(g2), "una contraseña usada no da otro saludo");
    }

    /// Ataque: un saludo de una tanda vieja (hilo rezagado del relay tras "Generar contraseña
    /// nueva") reinicia el candado y hace que el fallo de la tanda actual no queme nada.
    #[test]
    fn a_stale_generation_cannot_reset_the_gate() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _reset = GateReset;
        let current = 9_100_002;
        let stale = current - 1;
        assert!(gate_begin(current)); // intento del atacante, en curso
        let stale_ok = gate_begin(stale); // hilo rezagado de la tanda anterior
        gate_with(current, Some(Burned::Failed)); // el atacante falla la contraseña
        if stale_ok {
            gate_with(stale, None);
        }
        assert!(!stale_ok, "una tanda vieja no debe poder abrir un saludo");
        assert!(burned_for(current), "el fallo de la tanda actual se perdió");
    }

    /// Ataque: alguien desde una IP pública (wifi abierta, puerto abierto en el módem) intenta
    /// la conexión directa; solo se atiende a redes privadas, Tailscale y esta PC.
    #[test]
    fn direct_connections_only_from_private_networks_or_tailscale() {
        // "Solo por Tailscale": la red local (también una wifi pública con IPs privadas) queda
        // fuera; Tailscale y esta PC siguen entrando.
        let only = |s: &str| peer_allowed(s.parse().unwrap(), true);
        for allowed in ["127.0.0.1", "100.64.12.34", "100.64.0.1", "::1"] {
            assert!(only(allowed), "{allowed} debería poder conectar en modo solo Tailscale");
        }
        for denied in ["192.168.1.20", "10.0.0.5", "172.16.0.1", "::ffff:192.168.1.20", "8.8.8.8"] {
            assert!(!only(denied), "{denied} NO debería poder conectar en modo solo Tailscale");
        }
        let ok = |s: &str| peer_allowed(s.parse().unwrap(), false);
        for allowed in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.20",
            "100.64.0.1",
            "100.64.12.34",
            "100.127.255.254",
            "::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(ok(allowed), "{allowed} debería poder conectar");
        }
        for denied in [
            "8.8.8.8",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.254.10.10",
            "203.0.113.7",
            "::ffff:8.8.8.8",
            "2001:4860:4860::8888",
        ] {
            assert!(!ok(denied), "{denied} NO debería poder conectar");
        }
    }

    /// Ataque: un pánico dentro del saludo dejaba el candado en "saludo en curso" para siempre.
    #[test]
    fn a_panicking_handshake_releases_the_gate() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _reset = GateReset;
        let g = 9_200_003;
        assert!(gate_begin(g));
        let result = std::panic::catch_unwind(|| {
            let _attempt = GateAttempt {
                generation: g,
                outcome: None,
            };
            panic!("pánico simulado dentro de session::open");
        });
        assert!(result.is_err());
        assert!(gate_begin(g), "el candado quedó atascado tras el pánico");
        gate_with(g, None);
    }

    /// Ataque: con la clave del relay y el ID, unos pocos saludos estancados (no queman la
    /// contraseña) dejan en espera a TODOS los visores que llegan por el relay, hasta 15 min.
    #[test]
    fn relay_failures_do_not_lock_out_every_relay_viewer() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Clean;
        impl Drop for Clean {
            fn drop(&mut self) {
                record_success(VIA_RELAY);
            }
        }
        let _clean = Clean;
        // `serve` cuenta como fallo un TimedOut (saludo estancado), que NO quema la contraseña.
        for _ in 0..MAX_FAILS {
            record_failure(VIA_RELAY);
        }
        assert!(
            !locked_out(VIA_RELAY),
            "el visor legítimo por relay queda bloqueado por los intentos de otro"
        );
    }

    /// Ataque: el visor encola teclas ANTES de que la persona acepte (Win+R, escribir, Intro)
    /// para que se ejecuten en ráfaga al pulsar "Permitir". Ahora la pregunta se retira y la
    /// sesión se rechaza. Se usa una rueda de 0 pasos: aunque se aplicara, no hace nada.
    #[test]
    fn input_sent_before_consent_rejects_the_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                ASK_CONSENT.store(false, Ordering::Release);
            }
        }
        let _restore = Restore;
        ASK_CONSENT.store(true, Ordering::Release);
        let (mut reader, mut writer) = lan_session();
        let started = Instant::now();
        while !active_session().is_some_and(|s| s.asking) {
            assert!(started.elapsed() < Duration::from_secs(5), "no pidió permiso");
            thread::sleep(Duration::from_millis(20));
        }
        // Mientras la pregunta está en pantalla, el visor ya manda "teclado/ratón".
        write_msg(&mut writer, &Message::Input(Input::Wheel { delta: 0 })).unwrap();
        // Nadie pulsa nada: la pregunta debe retirarse sola y llegar el rechazo.
        assert_eq!(wait_bye(&mut reader), Some(REASON_REJECTED));
        let started = Instant::now();
        while active_session().is_some() || BUSY.load(Ordering::Acquire) {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "la pregunta siguió en pantalla tras la entrada adelantada"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Ataque: el visor intenta meter texto en el portapapeles u ofrecer un archivo mientras
    /// la persona aún no aceptó. Se trata como el teclado adelantado: sesión rechazada.
    #[test]
    fn clipboard_or_files_before_consent_reject_the_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                ASK_CONSENT.store(false, Ordering::Release);
            }
        }
        let _restore = Restore;
        for early in [
            Message::Clipboard { text: "rm -rf".into() },
            Message::FileOffer { id: 1, size: 3, name: "x.bat".into() },
        ] {
            ASK_CONSENT.store(true, Ordering::Release);
            let (mut reader, mut writer) = lan_session();
            let started = Instant::now();
            while !active_session().is_some_and(|s| s.asking) {
                assert!(started.elapsed() < Duration::from_secs(5), "no pidió permiso");
                thread::sleep(Duration::from_millis(20));
            }
            // El interruptor del portapapeles no hace nada mientras se pregunta.
            set_clipboard(true);
            assert!(!clipboard_enabled());
            write_msg(&mut writer, &early).unwrap();
            assert_eq!(wait_bye(&mut reader), Some(REASON_REJECTED), "con {early:?}");
            assert!(crate::transfer::pending_offer().is_none());
            let started = Instant::now();
            while active_session().is_some() || BUSY.load(Ordering::Acquire) {
                assert!(started.elapsed() < Duration::from_secs(5));
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// Un archivo de punta a punta: oferta, la persona acepta, trozos entre las imágenes,
    /// verificación y Mark of the Web. El portapapeles empieza apagado y lo que mande el visor
    /// con él apagado se ignora (no se toca el portapapeles real de esta PC).
    #[test]
    fn a_file_is_offered_accepted_and_saved_during_the_session() {
        use sha2::{Digest, Sha256};
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _files = crate::transfer::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = crate::transfer::tests::TempDir::new("sesion");
        let (mut reader, mut writer) = lan_session();
        // Lo primero: el estado del portapapeles (apagado) y luego imágenes.
        let mut clip_state = None;
        loop {
            match read_msg(&mut reader).unwrap() {
                Message::ClipboardState { enabled } => clip_state = Some(enabled),
                Message::Frame(_) => break,
                _ => {}
            }
        }
        assert_eq!(clip_state, Some(false), "el portapapeles debe empezar apagado y avisarse");
        write_msg(&mut writer, &Message::Clipboard { text: "no debe llegar".into() }).unwrap();

        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        write_msg(&mut writer, &Message::FileOffer { id: 42, size: data.len() as u64, name: "..\\planilla.xlsx".into() }).unwrap();
        let started = Instant::now();
        while crate::transfer::pending_offer().is_none() {
            assert!(started.elapsed() < Duration::from_secs(5), "la oferta no llegó");
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!clipboard_enabled());
        answer_file(42, true);
        loop {
            match read_msg(&mut reader).unwrap() {
                Message::FileAnswer { id: 42, accept } => {
                    assert!(accept);
                    break;
                }
                _ => continue,
            }
        }
        // Los trozos van mientras siguen llegando imágenes: se lee en paralelo.
        let drain = thread::spawn(move || {
            let mut cancelled = false;
            while let Ok(message) = read_msg(&mut reader) {
                if matches!(message, Message::FileCancel { .. }) {
                    cancelled = true;
                }
            }
            cancelled
        });
        for (n, part) in data.chunks(crate::transfer::CHUNK).enumerate() {
            write_msg(
                &mut writer,
                &Message::FileChunk { id: 42, offset: (n * crate::transfer::CHUNK) as u64, data: part.to_vec() },
            )
            .unwrap();
        }
        let sha256: [u8; 32] = Sha256::digest(&data).into();
        write_msg(&mut writer, &Message::FileDone { id: 42, sha256 }).unwrap();
        let saved = dir.0.join("planilla.xlsx");
        let started = Instant::now();
        while crate::transfer::receiving().is_some() || !saved.exists() {
            assert!(started.elapsed() < Duration::from_secs(5), "el archivo no se guardó");
            thread::sleep(Duration::from_millis(20));
        }
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        assert!(!drain.join().unwrap(), "el anfitrión canceló el archivo");
        assert_eq!(std::fs::read(&saved).unwrap(), data);
        let mut motw = saved.as_os_str().to_owned();
        motw.push(":Zone.Identifier");
        assert!(std::fs::read_to_string(std::path::PathBuf::from(motw)).unwrap().contains("ZoneId=3"));
        let started = Instant::now();
        while BUSY.load(Ordering::Acquire) {
            assert!(started.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Si el visor se va mientras se pregunta, la pregunta desaparece en vez de quedarse 15 s.
    #[test]
    fn viewer_leaving_during_the_question_withdraws_it() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                ASK_CONSENT.store(false, Ordering::Release);
            }
        }
        let _restore = Restore;
        ASK_CONSENT.store(true, Ordering::Release);
        let (_reader, mut writer) = lan_session();
        let started = Instant::now();
        while !active_session().is_some_and(|s| s.asking) {
            assert!(started.elapsed() < Duration::from_secs(5), "no pidió permiso");
            thread::sleep(Duration::from_millis(20));
        }
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let started = Instant::now();
        while active_session().is_some() {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "la pregunta siguió en pantalla tras irse el visor"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Lo que pasa en la PC compartida cuando escribes en el visor: la tecla viaja cifrada por
    /// la red, el anfitrión la recibe y Windows la acepta (SendInput). Se usa F24, que ningún
    /// programa usa: no escribe nada en la PC de quien corre la prueba.
    #[test]
    fn a_key_from_the_viewer_is_typed_on_the_host() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (mut reader, mut writer) = lan_session();
        // La sesión empezó de verdad cuando llega la primera imagen (antes, una tecla se
        // tomaría como "entrada antes del permiso").
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < Duration::from_secs(10), "no llegó la primera imagen");
            if let Message::Frame(_) = read_msg(&mut reader).unwrap() {
                break;
            }
        }
        let drain = thread::spawn(move || while read_msg(&mut reader).is_ok() {});
        let before = crate::input::keys_injected();
        const SCAN_F24: u16 = 0x76;
        write_msg(&mut writer, &Message::Input(Input::Key { scan: SCAN_F24, down: true })).unwrap();
        write_msg(&mut writer, &Message::Input(Input::Key { scan: SCAN_F24, down: false })).unwrap();
        let started = Instant::now();
        while crate::input::keys_injected() < before + 2 && started.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(20));
        }
        let typed = crate::input::keys_injected() - before;
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let started = Instant::now();
        while BUSY.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(20));
        }
        drop(writer);
        let _ = drain.join();
        assert_eq!(typed, 2, "el anfitrión no escribió las teclas que mandó el visor");
    }

    /// Ataque: la "contraseña de un solo uso" sigue valiendo tras una sesión exitosa: quien la
    /// usó (o la vio en pantalla) puede volver a entrar más tarde mientras se siga compartiendo.
    #[test]
    fn a_used_password_cannot_open_a_second_session() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let serve_addr = addr.to_string();
        wait_idle();
        begin_sharing(); // tanda nueva: la contraseña es de un solo uso
        thread::spawn(move || run(&serve_addr, false, "clave123"));
        thread::sleep(Duration::from_millis(300));

        // Primera sesión, legítima: entra, ve una imagen y se despide.
        let stream = TcpStream::connect(addr).unwrap();
        let (mut reader, mut writer) =
            crate::session::open(stream, Role::View, "clave123").unwrap();
        loop {
            if let Message::Frame(_) = read_msg(&mut reader).unwrap() {
                break;
            }
        }
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let _ = wait_bye(&mut reader);
        let started = Instant::now();
        while BUSY.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(300));

        // Más tarde, con la misma contraseña.
        let stream = TcpStream::connect(addr).unwrap();
        let second = crate::session::open(stream, Role::View, "clave123");
        let reused = second.is_ok();
        if let Ok((_r, mut w)) = second {
            let _ = write_msg(&mut w, &Message::Bye { reason: REASON_OK });
        }
        stop_sharing();
        assert!(!reused, "la contraseña ya usada abrió una segunda sesión");
    }

    #[test]
    fn viewer_reaches_host_by_id_through_the_relay() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = RelayConfig {
            addr: listener.local_addr().unwrap().to_string(),
            key: [3u8; 32],
        };
        thread::spawn(move || relay::serve_on(listener, [3u8; 32]));
        let id = 555_123_987;
        let host_relay = relay_addr.clone();
        wait_idle();
        let generation = begin_sharing(); // tanda nueva: contraseña sin usar
        thread::spawn(move || {
            run_relay(&host_relay, id, "secreto99", Arc::new(|_: &str| {}), generation)
        });

        // Espera a que el anfitrión quede registrado.
        let started = Instant::now();
        let stream = loop {
            match relay::connect(&relay_addr, id) {
                Ok(stream) => break stream,
                Err(_) if started.elapsed() < Duration::from_secs(5) => {
                    thread::sleep(Duration::from_millis(50))
                }
                Err(error) => panic!("no llegué al anfitrión por el relay: {error}"),
            }
        };
        // Contraseña equivocada: se rechaza.
        let error = crate::session::open(stream, Role::View, "otra-clave")
            .err()
            .expect("debió rechazar la contraseña");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        // El visor se entera del rechazo un instante antes de que el anfitrión lo anote.
        let started = Instant::now();
        while !burned_for(generation) && started.elapsed() < Duration::from_secs(3) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(burned_for(generation), "un fallo debió quemar la contraseña");

        // Con la contraseña quemada, ni la buena entra: el relay ni siquiera abre el saludo.
        thread::sleep(Duration::from_millis(300));
        if let Ok(stream) = relay::connect(&relay_addr, id) {
            assert!(
                crate::session::open(stream, Role::View, "secreto99").is_err(),
                "entró con una contraseña ya quemada"
            );
        }

        // La persona frente a la PC genera otra contraseña (tanda nueva): ahora sí entra.
        let generation = begin_sharing();
        assert!(!burned_for(generation));
        let host_relay = relay_addr.clone();
        thread::spawn(move || {
            run_relay(&host_relay, id, "nueva-77", Arc::new(|_: &str| {}), generation)
        });
        let started = Instant::now();
        let (mut reader, mut writer) = loop {
            let attempt = relay::connect(&relay_addr, id)
                .and_then(|stream| crate::session::open(stream, Role::View, "nueva-77"));
            match attempt {
                Ok(halves) => break halves,
                Err(_) if started.elapsed() < Duration::from_secs(8) => {
                    thread::sleep(Duration::from_millis(100))
                }
                Err(error) => panic!("no entré con la contraseña nueva: {error}"),
            }
        };
        loop {
            match read_msg(&mut reader).unwrap() {
                Message::Frame(frame) => {
                    assert!(frame.width > 0 && frame.height > 0);
                    break;
                }
                _ => continue,
            }
        }
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
    }

    // ───────────── equipos de confianza ("Llegar a la PC") ─────────────

    /// Deja todo como estaba: sin preguntar, sin escuchas, lista de confianza vacía.
    struct TrustCleanup;
    impl Drop for TrustCleanup {
        fn drop(&mut self) {
            ASK_CONSENT.store(false, Ordering::Release);
            close_pairing();
            stop_trusted_listening();
            stop_sharing();
            crate::trust::tests::fresh();
        }
    }

    fn trusted_at(addr: SocketAddr, device: &crate::trust::DeviceId, secret: &[u8; 32]) -> io::Result<Halves> {
        crate::session::open_trusted(TcpStream::connect(addr)?, device, secret)
    }

    /// Lee hasta que `pick` devuelva algo (o 20 s).
    fn read_until<T>(reader: &mut SecureReader, mut pick: impl FnMut(Message) -> Option<T>) -> Option<T> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(20) {
            match read_msg(reader) {
                Ok(message) => {
                    if let Some(found) = pick(message) {
                        return Some(found);
                    }
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn first_frame(reader: &mut SecureReader) {
        read_until(reader, |m| matches!(m, Message::Frame(_)).then_some(()))
            .expect("no llegó ninguna imagen");
    }

    fn wait_asking() -> ActiveSession {
        wait_until("pedir permiso", Duration::from_secs(5), || {
            active_session().is_some_and(|s| s.asking)
        });
        active_session().unwrap()
    }

    /// Emparejar exige una sesión normal YA aceptada y el clic de la persona frente a esta PC.
    /// Después, el equipo entra sin contraseña (la de un solo uso ya está gastada) pero se
    /// le sigue pidiendo permiso, verificado. "Quitar" corta su sesión y ya no entra más.
    #[test]
    fn pairing_needs_an_accepted_session_and_a_click_then_enters_verified() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _trust = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::trust::tests::fresh();
        let _cleanup = TrustCleanup;
        ASK_CONSENT.store(true, Ordering::Release);
        let addr = serve_lan();
        let (mut reader, mut writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        let asked = wait_asking();
        assert!(!asked.verified, "una sesión con contraseña no está verificada");
        assert_eq!(asked.who, crate::trust::my_name(), "el aviso debe decir quién llama");
        decide(true);
        first_frame(&mut reader);

        write_msg(&mut writer, &Message::PairRequest).unwrap();
        wait_until("preguntar si se recuerda", Duration::from_secs(5), || pending_pair().is_some());
        thread::sleep(Duration::from_millis(200));
        assert!(crate::trust::list().is_empty(), "se emparejó sin el clic del anfitrión");
        let name = answer_pair(true, false).unwrap().expect("debió recordarlo");
        let (device, secret, unattended) = read_until(&mut reader, |m| match m {
            Message::PairGrant { device, secret, unattended, .. } => Some((device, secret, unattended)),
            _ => None,
        })
        .expect("no llegó el secreto");
        assert!(!unattended, "el acceso desatendido viene apagado por defecto");
        let listed = crate::trust::list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, device);
        assert_eq!(listed[0].name, name);
        assert_eq!(active_session().unwrap().device, Some(device));
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let drain = thread::spawn(move || while read_msg(&mut reader).is_ok() {});
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        let _ = drain.join();

        // Sin contraseña (la de un solo uso ya se gastó), pero se pide permiso: verificado.
        let (mut reader, _writer) = trusted_at(addr, &device, &secret).expect("el equipo de confianza no entró");
        let asked = wait_asking();
        assert!(asked.verified && !asked.unattended);
        assert_eq!(asked.who, name);
        decide(true);
        first_frame(&mut reader);

        // "Quitar": corta la sesión al instante y ya no vuelve a entrar.
        revoke_trusted(&device).unwrap();
        assert_eq!(wait_bye(&mut reader), Some(REASON_ENDED));
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        // Sin equipos de confianza y con la contraseña gastada ni se abre el saludo; con otros
        // equipos sí se abre, y el quitado recibe el mismo "no" que un secreto incorrecto.
        assert!(trusted_at(addr, &device, &secret).is_err(), "un equipo quitado volvió a entrar");
        let (_other, _) = crate::trust::add("Otro", true).unwrap();
        let again = trusted_at(addr, &device, &secret);
        assert_eq!(again.err().map(|e| e.kind()), Some(ErrorKind::PermissionDenied));
        assert!(active_session().is_none(), "un equipo quitado llegó a pedir permiso");
    }

    /// "Recordar esta PC" antes de aceptar rechaza la sesión; sin el clic (o en modo consola,
    /// sin nadie que responda) no se guarda nada.
    #[test]
    fn pairing_is_refused_before_consent_without_a_click_or_without_a_window() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _trust = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::trust::tests::fresh();
        let _cleanup = TrustCleanup;

        // Antes de que la persona acepte: como el teclado adelantado, sesión rechazada.
        ASK_CONSENT.store(true, Ordering::Release);
        let (mut reader, mut writer) = lan_session();
        wait_asking();
        write_msg(&mut writer, &Message::PairRequest).unwrap();
        assert_eq!(wait_bye(&mut reader), Some(REASON_REJECTED));
        assert!(pending_pair().is_none());
        wait_until("liberar la PC", Duration::from_secs(5), || {
            active_session().is_none() && !BUSY.load(Ordering::Acquire)
        });

        // Aceptada, pero la persona dice que no.
        let (mut reader, mut writer) = lan_session();
        wait_asking();
        decide(true);
        first_frame(&mut reader);
        write_msg(&mut writer, &Message::PairRequest).unwrap();
        wait_until("preguntar si se recuerda", Duration::from_secs(5), || pending_pair().is_some());
        assert_eq!(answer_pair(false, true).unwrap(), None);
        assert!(read_until(&mut reader, |m| matches!(m, Message::PairDeny).then_some(())).is_some());
        assert!(crate::trust::list().is_empty());
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let drain = thread::spawn(move || while read_msg(&mut reader).is_ok() {});
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        let _ = drain.join();

        // Modo consola (sin ventana): nadie puede hacer clic, así que es "no" al momento.
        ASK_CONSENT.store(false, Ordering::Release);
        let (mut reader, mut writer) = lan_session();
        first_frame(&mut reader);
        write_msg(&mut writer, &Message::PairRequest).unwrap();
        assert!(read_until(&mut reader, |m| matches!(m, Message::PairDeny).then_some(())).is_some());
        assert!(pending_pair().is_none());
        assert!(answer_pair(true, true).unwrap().is_none(), "se emparejó sin pregunta");
        assert!(crate::trust::list().is_empty());
        write_msg(&mut writer, &Message::Bye { reason: REASON_OK }).unwrap();
        let drain = thread::spawn(move || while read_msg(&mut reader).is_ok() {});
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
        let _ = drain.join();
    }

    /// Con acceso desatendido entra sin que nadie acepte, pero la sesión se ve (nombre,
    /// verificado, desatendido) y se puede terminar. Sin él, se sigue pidiendo permiso.
    #[test]
    fn an_unattended_device_enters_without_consent_but_is_shown() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _trust = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::trust::tests::fresh();
        let _cleanup = TrustCleanup;
        let (device, secret) = crate::trust::add("Laptop de Marta", true).unwrap();
        ASK_CONSENT.store(true, Ordering::Release);
        let addr = serve_lan();
        let (mut reader, _writer) = trusted_at(addr, &device, &secret).unwrap();
        first_frame(&mut reader);
        let shown = active_session().expect("la sesión desatendida debe verse en pantalla");
        assert!(!shown.asking && shown.verified && shown.unattended);
        assert_eq!(shown.who, "Laptop de Marta");
        assert_eq!(shown.device, Some(device));
        assert!(crate::trust::lookup(&device).unwrap().last > 0, "no se anotó el acceso");
        end_session();
        assert_eq!(wait_bye(&mut reader), Some(REASON_ENDED));
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));

        // Sin acceso desatendido, el mismo equipo vuelve a necesitar permiso.
        crate::trust::set_unattended(&device, false).unwrap();
        let (mut reader, _writer) = trusted_at(addr, &device, &secret).unwrap();
        assert!(wait_asking().verified);
        decide(false);
        assert_eq!(wait_bye(&mut reader), Some(REASON_REJECTED));
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));

        // Sin ventana (modo consola) nadie puede dar ese permiso: no entra.
        ASK_CONSENT.store(false, Ordering::Release);
        let (mut reader, _writer) = trusted_at(addr, &device, &secret).unwrap();
        assert_eq!(wait_bye(&mut reader), Some(REASON_REJECTED));
        assert!(active_session().is_none());
    }

    /// Un id desconocido, o el secreto de un equipo usado con el id de otro, no entra; y esos
    /// intentos no gastan la contraseña de un solo uso.
    #[test]
    fn unknown_ids_and_other_devices_secrets_do_not_enter() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _trust = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::trust::tests::fresh();
        let _cleanup = TrustCleanup;
        ASK_CONSENT.store(true, Ordering::Release);
        let (_a, secret_a) = crate::trust::add("A", true).unwrap();
        let (b, _) = crate::trust::add("B", true).unwrap();
        let addr = serve_lan();
        let other = trusted_at(addr, &b, &secret_a);
        assert_eq!(other.err().map(|e| e.kind()), Some(ErrorKind::PermissionDenied));
        let unknown = trusted_at(addr, &[0x55; crate::secure::DEVICE_LEN], &secret_a);
        assert_eq!(unknown.err().map(|e| e.kind()), Some(ErrorKind::PermissionDenied));
        assert!(active_session().is_none());
        assert!(!burned_for(current_generation()), "un saludo de confianza gastó la contraseña");
        // La contraseña sigue sirviendo para quien la tiene.
        record_success("red local 127.0.0.1");
        let (_reader, mut writer) =
            crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        wait_asking();
        decide(false);
        let _ = write_msg(&mut writer, &Message::Bye { reason: REASON_OK });
    }

    /// "Aunque no esté compartiendo": esa escucha no acepta ninguna contraseña (ni vacía) y no
    /// toca el candado de la contraseña; un equipo de confianza sí entra.
    #[test]
    fn listening_without_sharing_accepts_no_password() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _trust = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        crate::trust::tests::fresh();
        let _cleanup = TrustCleanup;
        let (device, secret) = crate::trust::add("Casa", true).unwrap();
        wait_idle();
        let generation = begin_trusted_listening();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || accept_loop(listener, false, TRUSTED_ONLY, generation));
        thread::sleep(Duration::from_millis(300));
        for password in ["", "clave123"] {
            let tried = crate::session::open(TcpStream::connect(addr).unwrap(), Role::View, password);
            assert!(tried.is_err(), "entró con la contraseña {password:?} sin estar compartiendo");
        }
        assert_eq!(lock(&GATE).generation & TRUST_BIT, 0, "la escucha de confianza tocó el candado");
        assert!(active_session().is_none());
        let (mut reader, mut writer) = trusted_at(addr, &device, &secret).expect("el equipo de confianza no entró");
        first_frame(&mut reader);
        assert!(active_session().is_some_and(|s| s.verified && s.unattended));
        // Dejar de escuchar corta también su sesión.
        stop_trusted_listening();
        assert_eq!(wait_bye(&mut reader), Some(REASON_ENDED));
        let _ = write_msg(&mut writer, &Message::Bye { reason: REASON_OK });
        wait_until("liberar la PC", Duration::from_secs(5), || !BUSY.load(Ordering::Acquire));
    }
}
