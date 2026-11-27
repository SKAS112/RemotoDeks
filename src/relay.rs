//! Servidor intermedio (relay) y su cliente.
//!
//! El anfitrión y el visor solo abren conexiones de salida hacia el relay, así que ningún
//! router tiene que dejar entrar nada (salvo el del relay):
//!
//! ```text
//! cliente ──MAGIC──────────▶ relay
//! relay   ──reto (16 B)────▶ cliente
//! cliente ──nonce + HMAC───▶ relay      (prueba que conoce la clave del servidor)
//! relay   ──HMAC───────────▶ cliente    (prueba que es el relay de verdad)
//!     ── desde aquí, canal de control cifrado y autenticado con una clave de sesión ──
//! anfitrión ──REGISTER id+dueño──▶ relay      (conexión de control, queda abierta)
//! visor     ──CONNECT id─────────▶ relay ──INCOMING token──▶ anfitrión
//! anfitrión ──ACCEPT token───────▶ relay  (conexión nueva)
//! relay     ──READY──────────────▶ visor y anfitrión; desde aquí solo reenvía bytes
//! ```
//!
//! - Sin la clave del servidor no se llega a ningún mensaje: el relay corta la conexión en
//!   silencio y, tras varios fallos, bloquea esa IP un rato (cada vez más largo).
//! - La clave de sesión sale del reto y del nonce de ESTA conexión: quien esté en el camino y
//!   reenvíe el saludo de otro cliente no puede mandar ni leer nada después (auditoría #1).
//! - Cada ID queda ligado a la PC que lo registró primero (prueba de dueño): nadie más puede
//!   quedarse con él aunque tenga la clave del servidor (auditoría #2).
//! - Lo que pasa después del READY va cifrado de extremo a extremo con la contraseña de la
//!   sesión (ver `secure.rs`): el relay no ve la pantalla ni la contraseña.

use std::collections::HashMap;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::journal;

pub const DEFAULT_PORT: u16 = 47920;
const MAGIC: &[u8; 5] = b"RDKR\x03";
const PENDING_TTL: Duration = Duration::from_secs(20);
const CONTROL_IDLE: Duration = Duration::from_secs(90);
pub const KEEPALIVE: Duration = Duration::from_secs(25);
/// Sin tráfico durante este tiempo, el túnel se da por muerto. Las sesiones mandan un
/// latido cada pocos segundos, así que solo se corta una conexión que ya no existe.
const PIPE_IDLE: Duration = Duration::from_secs(60);
/// Plazo TOTAL para el saludo con la clave, no por lectura: un goteo de bytes no lo estira.
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
/// Plazo total para el primer mensaje después de autenticar.
const FIRST_MSG_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING: usize = 64;
const MAX_PENDING_PER_ID: usize = 4;
const MAX_PENDING_PER_IP: usize = 4;
const MAX_CONNECTIONS: usize = 256;
/// Conexiones que todavía no probaron la clave. El resto de plazas queda para tus PCs.
const MAX_PREAUTH: usize = 128;
const MAX_PER_IP: usize = 24;
const MAX_FAILS: u32 = 5;
const FAIL_WINDOW: Duration = Duration::from_secs(600);
/// Primer bloqueo de 2 minutos; cada bloqueo nuevo de la misma IP dura el doble, hasta 30.
const BAN_FIRST: Duration = Duration::from_secs(120);
const BAN_MAX: Duration = Duration::from_secs(1800);
/// Una IP que entró bien hace poco no se bloquea: puede ser la oficina o el CGNAT de tus PCs.
const TRUSTED_FOR: Duration = Duration::from_secs(600);

const K_REGISTER: u8 = 1;
const K_REGISTERED: u8 = 2;
const K_CONNECT: u8 = 3;
const K_INCOMING: u8 = 4;
const K_ACCEPT: u8 = 5;
const K_READY: u8 = 6;
const K_ERROR: u8 = 7;
const K_PING: u8 = 8;
const K_PONG: u8 = 9;
const K_DECLINE: u8 = 10;

pub const E_OFFLINE: u8 = 1;
pub const E_TAKEN: u8 = 2;
pub const E_BUSY: u8 = 3;
pub const E_TIMEOUT: u8 = 4;
pub const E_BAD: u8 = 5;
pub const E_FULL: u8 = 6;

const TAG: usize = 16;
const MAX_BODY: usize = 64;

pub type Token = [u8; 16];
pub type Key = [u8; 32];
/// Prueba de que un registro viene de la PC dueña del ID (sale de su clave local).
pub type Owner = [u8; 32];

/// Dónde está el servidor intermedio y con qué clave se entra.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConfig {
    pub addr: String,
    pub key: Key,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    Register { id: u32, owner: Owner },
    Registered,
    Connect { id: u32 },
    Incoming { token: Token },
    Accept { token: Token },
    Ready,
    Error { code: u8 },
    Ping,
    Pong,
    Decline { token: Token },
}

/// Mensaje → bytes en claro (lo que luego se cifra).
pub fn encode(msg: &Msg) -> Vec<u8> {
    let mut body = Vec::with_capacity(40);
    match msg {
        Msg::Register { id, owner } => {
            body.push(K_REGISTER);
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(owner);
        }
        Msg::Registered => body.push(K_REGISTERED),
        Msg::Connect { id } => {
            body.push(K_CONNECT);
            body.extend_from_slice(&id.to_le_bytes());
        }
        Msg::Incoming { token } => {
            body.push(K_INCOMING);
            body.extend_from_slice(token);
        }
        Msg::Accept { token } => {
            body.push(K_ACCEPT);
            body.extend_from_slice(token);
        }
        Msg::Ready => body.push(K_READY),
        Msg::Error { code } => {
            body.push(K_ERROR);
            body.push(*code);
        }
        Msg::Ping => body.push(K_PING),
        Msg::Pong => body.push(K_PONG),
        Msg::Decline { token } => {
            body.push(K_DECLINE);
            body.extend_from_slice(token);
        }
    }
    body
}

/// Bytes en claro → mensaje. Nunca entra en pánico con datos raros.
pub fn decode(body: &[u8]) -> io::Result<Msg> {
    if body.is_empty() || body.len() > MAX_BODY {
        return Err(bad("mensaje del relay con tamaño inválido"));
    }
    let rest = &body[1..];
    let id = || -> io::Result<u32> {
        rest.get(..4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .ok_or_else(|| bad("mensaje del relay incompleto"))
    };
    let token = || -> io::Result<Token> {
        rest.get(..16)
            .map(|b| b.try_into().unwrap())
            .ok_or_else(|| bad("mensaje del relay incompleto"))
    };
    Ok(match body[0] {
        K_REGISTER => Msg::Register {
            id: id()?,
            owner: rest
                .get(4..36)
                .map(|b| b.try_into().unwrap())
                .ok_or_else(|| bad("mensaje del relay incompleto"))?,
        },
        K_REGISTERED => Msg::Registered,
        K_CONNECT => Msg::Connect { id: id()? },
        K_INCOMING => Msg::Incoming { token: token()? },
        K_ACCEPT => Msg::Accept { token: token()? },
        K_READY => Msg::Ready,
        K_ERROR => Msg::Error {
            code: *rest.first().ok_or_else(|| bad("mensaje del relay incompleto"))?,
        },
        K_PING => Msg::Ping,
        K_PONG => Msg::Pong,
        K_DECLINE => Msg::Decline { token: token()? },
        _ => return Err(bad("mensaje del relay desconocido")),
    })
}

fn bad(text: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, text.to_string())
}

pub fn error_text(code: u8) -> &'static str {
    match code {
        E_OFFLINE => "ese ID no está conectado (¿la otra PC está compartiendo?)",
        E_TAKEN => "ese ID ya pertenece a otra PC en este servidor intermedio",
        E_BUSY => "la otra PC ya tiene una sesión abierta",
        E_TIMEOUT => "la otra PC no respondió a tiempo",
        E_FULL => "el servidor intermedio está saturado",
        _ => "el servidor intermedio rechazó la petición",
    }
}

fn relay_error(code: u8) -> io::Error {
    let kind = match code {
        E_OFFLINE => ErrorKind::NotFound,
        E_TIMEOUT => ErrorKind::TimedOut,
        E_TAKEN => ErrorKind::AlreadyExists,
        _ => ErrorKind::ConnectionRefused,
    };
    io::Error::new(kind, error_text(code))
}

// ───────────────────────────── lecturas con plazo ─────────────────────────────

/// Lee lo que falte de `buf[*got..]`. Con `deadline`, el plazo es para TODO, no por lectura.
/// Un tiempo agotado deja `got` como iba, así que se puede reintentar sin perder bytes.
fn fill(
    stream: &mut TcpStream,
    buf: &mut [u8],
    got: &mut usize,
    deadline: Option<Instant>,
) -> io::Result<()> {
    while *got < buf.len() {
        if let Some(deadline) = deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(ErrorKind::TimedOut, "plazo agotado"));
            }
            stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        }
        match stream.read(&mut buf[*got..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "el otro lado cerró la conexión",
                ))
            }
            Ok(n) => *got += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_exact_by(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut got = 0;
    fill(stream, buf, &mut got, Some(deadline))
}

// ───────────────────────────── canal de control cifrado ─────────────────────────────

fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&bytes)
}

pub struct ChanWriter {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub struct ChanReader {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
    head: [u8; 2],
    head_got: usize,
    body: Vec<u8>,
    body_got: usize,
    in_body: bool,
    deadline: Option<Instant>,
}

/// Canal de control ya autenticado. Tras READY se suelta y queda el TCP crudo para el túnel.
pub struct Chan {
    pub reader: ChanReader,
    pub writer: ChanWriter,
}

impl ChanWriter {
    pub fn send(&mut self, msg: &Msg) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt(&nonce(self.counter), encode(msg).as_slice())
            .map_err(|_| io::Error::new(ErrorKind::Other, "no pude cifrar"))?;
        self.counter += 1;
        let mut record = Vec::with_capacity(2 + sealed.len());
        record.extend_from_slice(&(sealed.len() as u16).to_le_bytes());
        record.extend_from_slice(&sealed);
        self.stream.write_all(&record)
    }

    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

impl ChanReader {
    /// Lee un mensaje. Con tiempo de espera corto en el socket, un `TimedOut` se puede
    /// reintentar: lo leído a medias se conserva.
    pub fn recv(&mut self) -> io::Result<Msg> {
        if !self.in_body {
            fill(&mut self.stream, &mut self.head, &mut self.head_got, self.deadline)?;
            self.head_got = 0;
            let len = u16::from_le_bytes(self.head) as usize;
            if !(TAG + 1..=TAG + MAX_BODY).contains(&len) {
                return Err(bad("registro del relay con tamaño inválido"));
            }
            self.body = vec![0u8; len];
            self.body_got = 0;
            self.in_body = true;
        }
        fill(&mut self.stream, &mut self.body, &mut self.body_got, self.deadline)?;
        self.in_body = false;
        let sealed = std::mem::take(&mut self.body);
        let plain = self
            .cipher
            .decrypt(&nonce(self.counter), sealed.as_slice())
            .map_err(|_| bad("mensaje del relay alterado o de otra conexión"))?;
        self.counter += 1;
        decode(&plain)
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }
}

impl Chan {
    /// Queda el TCP crudo (para el túnel). Solo se usa justo después de READY: el lector
    /// nunca lee de más, así que no se pierde ningún byte del otro lado.
    fn into_stream(self) -> TcpStream {
        self.writer.stream
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC acepta cualquier largo");
    for part in parts {
        mac.update(part);
    }
    mac
}

/// Clave por sentido derivada de la clave del servidor y del reto/nonce de ESTA conexión.
fn session_ciphers(key: &Key, challenge: &[u8; 16], nonce: &[u8; 16]) -> (ChaCha20Poly1305, ChaCha20Poly1305) {
    let base = mac(key, &[b"rdk-relay-session", challenge, nonce]).finalize().into_bytes();
    let c2s = mac(&base, &[b"cliente->relay"]).finalize().into_bytes();
    let s2c = mac(&base, &[b"relay->cliente"]).finalize().into_bytes();
    (
        ChaCha20Poly1305::new(AeadKey::from_slice(&c2s)),
        ChaCha20Poly1305::new(AeadKey::from_slice(&s2c)),
    )
}

fn make_chan(stream: TcpStream, send: ChaCha20Poly1305, recv: ChaCha20Poly1305) -> io::Result<Chan> {
    Ok(Chan {
        reader: ChanReader {
            stream: stream.try_clone()?,
            cipher: recv,
            counter: 0,
            head: [0; 2],
            head_got: 0,
            body: Vec::new(),
            body_got: 0,
            in_body: false,
            deadline: None,
        },
        writer: ChanWriter {
            stream,
            cipher: send,
            counter: 0,
        },
    })
}

// ───────────────────────────── clave del servidor ─────────────────────────────

pub fn parse_key(text: &str) -> Option<Key> {
    let hex: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    // Se valida byte a byte: cortar un `&str` por la mitad de un carácter de varios bytes
    // (€, ñ, emojis) haría entrar en pánico al programa por un relay.txt mal copiado.
    if hex.len() != 64 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let nibble = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = (nibble(hex[i * 2])? << 4) | nibble(hex[i * 2 + 1])?;
    }
    Some(key)
}

pub fn key_hex(key: &Key) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn random16() -> io::Result<[u8; 16]> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| io::Error::new(ErrorKind::Other, format!("sin azar del sistema: {e}")))?;
    Ok(bytes)
}

fn denied() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "cliente sin la clave del servidor")
}

/// Lado del relay. Cualquier fallo es `PermissionDenied`: quien no trae la clave no recibe
/// ninguna pista, solo una conexión cerrada. Todo el saludo tiene un único plazo.
fn auth_server(mut stream: TcpStream, key: &Key, deadline: Instant) -> io::Result<Chan> {
    let mut magic = [0u8; 5];
    read_exact_by(&mut stream, &mut magic, deadline).map_err(|_| denied())?;
    if &magic != MAGIC {
        return Err(denied());
    }
    let challenge = random16()?;
    stream.write_all(&challenge)?;
    let mut answer = [0u8; 48];
    read_exact_by(&mut stream, &mut answer, deadline).map_err(|_| denied())?;
    let client_nonce: [u8; 16] = answer[..16].try_into().unwrap();
    mac(key, &[b"rdk-relay-client", &challenge, &client_nonce])
        .verify_slice(&answer[16..])
        .map_err(|_| denied())?;
    let reply = mac(key, &[b"rdk-relay-server", &client_nonce, &challenge]).finalize();
    stream.write_all(&reply.into_bytes())?;
    let (c2s, s2c) = session_ciphers(key, &challenge, &client_nonce);
    make_chan(stream, s2c, c2s)
}

fn auth_client(mut stream: TcpStream, key: &Key) -> io::Result<Chan> {
    let wrong_key = || {
        io::Error::new(
            ErrorKind::PermissionDenied,
            "el servidor intermedio no aceptó la clave (revisa la línea clave= de relay.txt)",
        )
    };
    stream.write_all(MAGIC)?;
    let mut challenge = [0u8; 16];
    stream.read_exact(&mut challenge).map_err(|_| wrong_key())?;
    let nonce = random16()?;
    let proof = mac(key, &[b"rdk-relay-client", &challenge, &nonce]).finalize();
    let mut answer = Vec::with_capacity(48);
    answer.extend_from_slice(&nonce);
    answer.extend_from_slice(&proof.into_bytes());
    stream.write_all(&answer)?;
    let mut reply = [0u8; 32];
    stream.read_exact(&mut reply).map_err(|_| wrong_key())?;
    mac(key, &[b"rdk-relay-server", &nonce, &challenge])
        .verify_slice(&reply)
        .map_err(|_| {
            io::Error::new(
                ErrorKind::PermissionDenied,
                "el servidor intermedio no probó tener la clave: ¿es el servidor correcto?",
            )
        })?;
    let (c2s, s2c) = session_ciphers(key, &challenge, &nonce);
    make_chan(stream, c2s, s2c)
}

// ───────────────────────────── cliente ─────────────────────────────

fn dial(relay: &RelayConfig) -> io::Result<Chan> {
    let addrs: Vec<_> = relay
        .addr
        .to_socket_addrs()
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("no encuentro el servidor intermedio {}: {error}", relay.addr),
            )
        })?
        .collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                stream.set_read_timeout(Some(Duration::from_secs(15)))?;
                stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                return auth_client(stream, &relay.key);
            }
            Err(error) => last = Some(error),
        }
    }
    let error = last.unwrap_or_else(|| io::Error::new(ErrorKind::NotFound, "sin direcciones"));
    Err(io::Error::new(
        error.kind(),
        format!(
            "no pude llegar al servidor intermedio {}: {error}",
            relay.addr
        ),
    ))
}

/// Anfitrión: abre la conexión de control y se registra con su ID y su prueba de dueño.
pub fn register(relay: &RelayConfig, id: u32, owner: Owner) -> io::Result<Chan> {
    let mut chan = dial(relay)?;
    chan.writer.send(&Msg::Register { id, owner })?;
    match chan.reader.recv()? {
        Msg::Registered => Ok(chan),
        Msg::Error { code } => Err(relay_error(code)),
        _ => Err(bad("respuesta inesperada del relay")),
    }
}

/// Anfitrión: conexión de datos para una sesión que pidió un visor.
pub fn accept(relay: &RelayConfig, token: Token) -> io::Result<TcpStream> {
    let mut chan = dial(relay)?;
    chan.writer.send(&Msg::Accept { token })?;
    wait_ready(chan)
}

/// Visor: pide al relay que lo una con el ID indicado.
pub fn connect(relay: &RelayConfig, id: u32) -> io::Result<TcpStream> {
    let mut chan = dial(relay)?;
    chan.reader
        .set_read_timeout(Some(PENDING_TTL + Duration::from_secs(5)))?;
    chan.writer.send(&Msg::Connect { id })?;
    wait_ready(chan)
}

fn wait_ready(mut chan: Chan) -> io::Result<TcpStream> {
    match chan.reader.recv()? {
        Msg::Ready => Ok(chan.into_stream()),
        Msg::Error { code } => Err(relay_error(code)),
        _ => Err(bad("respuesta inesperada del relay")),
    }
}

// ───────────────────────────── límites por IP ─────────────────────────────

#[derive(Default)]
struct Strikes {
    count: u32,
    first: Option<Instant>,
    banned_until: Option<Instant>,
    bans: u32,
}

#[derive(Default)]
struct Gate {
    total: AtomicUsize,
    preauth: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    strikes: Mutex<HashMap<IpAddr, Strikes>>,
    trusted: Mutex<HashMap<IpAddr, Instant>>,
}

/// Mientras exista, cuenta como una conexión abierta de esa IP. Viaja con el socket:
/// también dentro de un visor en espera y de un túnel (auditoría #6).
struct Ticket {
    gate: Arc<Gate>,
    ip: IpAddr,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.total.fetch_sub(1, Ordering::AcqRel);
        let mut per_ip = lock(&self.gate.per_ip);
        if let Some(count) = per_ip.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                per_ip.remove(&self.ip);
            }
        }
    }
}

/// Cuenta como conexión que aún no probó la clave.
struct PreAuth(Arc<Gate>);

impl Drop for PreAuth {
    fn drop(&mut self) {
        self.0.preauth.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Gate {
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<(Ticket, PreAuth)> {
        if self.banned(ip) {
            return None;
        }
        if self.preauth.fetch_add(1, Ordering::AcqRel) >= MAX_PREAUTH {
            self.preauth.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let preauth = PreAuth(Arc::clone(self));
        let mut per_ip = lock(&self.per_ip);
        let mine = per_ip.entry(ip).or_insert(0);
        if *mine >= MAX_PER_IP || self.total.load(Ordering::Acquire) >= MAX_CONNECTIONS {
            if *mine == 0 {
                per_ip.remove(&ip);
            }
            return None;
        }
        *mine += 1;
        self.total.fetch_add(1, Ordering::AcqRel);
        Some((
            Ticket {
                gate: Arc::clone(self),
                ip,
            },
            preauth,
        ))
    }

    fn banned(&self, ip: IpAddr) -> bool {
        let mut strikes = lock(&self.strikes);
        match strikes.get_mut(&ip) {
            Some(s) => match s.banned_until {
                Some(until) if Instant::now() < until => true,
                Some(_) => {
                    // Terminó el bloqueo; se recuerda cuántos hubo para el siguiente.
                    s.banned_until = None;
                    s.count = 0;
                    s.first = None;
                    false
                }
                None => false,
            },
            None => false,
        }
    }

    fn success(&self, ip: IpAddr) {
        let mut trusted = lock(&self.trusted);
        if trusted.len() > 10_000 {
            trusted.retain(|_, t| t.elapsed() < TRUSTED_FOR);
        }
        trusted.insert(ip, Instant::now());
    }

    fn strike(&self, ip: IpAddr) {
        let recently_good = lock(&self.trusted)
            .get(&ip)
            .is_some_and(|t| t.elapsed() < TRUSTED_FOR);
        let mut strikes = lock(&self.strikes);
        // Que la tabla no crezca sin fin con IPs de un solo intento.
        if strikes.len() > 10_000 {
            strikes.retain(|_, s| s.banned_until.is_some_and(|t| Instant::now() < t) || s.bans > 0);
        }
        let entry = strikes.entry(ip).or_default();
        let now = Instant::now();
        if entry.first.is_none_or(|t| now - t > FAIL_WINDOW) {
            entry.first = Some(now);
            entry.count = 0;
        }
        entry.count += 1;
        if entry.count >= MAX_FAILS && entry.banned_until.is_none() && !recently_good {
            let time = (BAN_FIRST * 2u32.saturating_pow(entry.bans)).min(BAN_MAX);
            entry.bans = entry.bans.saturating_add(1);
            entry.banned_until = Some(now + time);
            journal::info(&format!(
                "relay: bloqueo {ip} por {} min ({MAX_FAILS} intentos sin la clave)",
                time.as_secs() / 60
            ));
        }
    }
}

// ───────────────────────────── servidor ─────────────────────────────

struct HostEntry {
    generation: u64,
    control: Arc<Mutex<ChanWriter>>,
}

struct Pending {
    viewer: ChanWriter,
    _ticket: Ticket,
    ip: IpAddr,
    host_id: u32,
    since: Instant,
}

struct Relay {
    key: Key,
    hosts: Mutex<HashMap<u32, HostEntry>>,
    pending: Mutex<HashMap<Token, Pending>>,
    /// ID → prueba de dueño. Se guarda en disco para que sobreviva a un reinicio del relay.
    owners: Mutex<HashMap<u32, Owner>>,
    owners_file: Option<PathBuf>,
    generation: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn load_owners(path: &PathBuf) -> HashMap<u32, Owner> {
    let mut owners = HashMap::new();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(id), Some(owner)) = (parts.next(), parts.next()) {
                if let (Ok(id), Some(owner)) = (id.parse::<u32>(), parse_key(owner)) {
                    owners.insert(id, owner);
                }
            }
        }
    }
    owners
}

pub fn serve(addr: &str, key: Key) -> io::Result<()> {
    let listener = TcpListener::bind(addr).map_err(|error| {
        io::Error::new(error.kind(), format!("no pude escuchar en {addr}: {error}"))
    })?;
    let owners_file = crate::paths::app_dir().ok().map(|dir| dir.join("relay-ids.txt"));
    serve_with(listener, key, owners_file)
}

#[cfg(test)]
pub fn serve_on(listener: TcpListener, key: Key) -> io::Result<()> {
    serve_with(listener, key, None)
}

fn serve_with(listener: TcpListener, key: Key, owners_file: Option<PathBuf>) -> io::Result<()> {
    journal::info(&format!(
        "servidor intermedio escuchando en {}",
        listener.local_addr()?
    ));
    let relay = Arc::new(Relay {
        key,
        hosts: Mutex::new(HashMap::new()),
        pending: Mutex::new(HashMap::new()),
        owners: Mutex::new(owners_file.as_ref().map(load_owners).unwrap_or_default()),
        owners_file,
        generation: AtomicU64::new(0),
    });
    let gate = Arc::new(Gate::default());
    let janitor = Arc::clone(&relay);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        expire_pending(&janitor);
    });
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(_) => {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        // Sin plaza se cierra al instante, sin hilo y sin escribir nada al registro.
        let Some((ticket, preauth)) = gate.admit(peer.ip()) else {
            continue;
        };
        let relay = Arc::clone(&relay);
        let gate = Arc::clone(&gate);
        let spawned = thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || match handle(&relay, stream, ticket, preauth, &gate) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::PermissionDenied => gate.strike(peer.ip()),
                Err(error) => journal::info(&format!("relay: {peer}: {error}")),
            });
        if spawned.is_err() {
            thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

fn expire_pending(relay: &Relay) {
    let expired: Vec<Pending> = {
        let mut pending = lock(&relay.pending);
        let old: Vec<Token> = pending
            .iter()
            .filter(|(_, p)| p.since.elapsed() > PENDING_TTL)
            .map(|(token, _)| *token)
            .collect();
        old.iter().filter_map(|token| pending.remove(token)).collect()
    };
    for mut p in expired {
        journal::info(&format!("relay: el ID {} no aceptó a tiempo", p.host_id));
        let _ = p.viewer.send(&Msg::Error { code: E_TIMEOUT });
    }
}

fn handle(
    relay: &Arc<Relay>,
    stream: TcpStream,
    ticket: Ticket,
    preauth: PreAuth,
    gate: &Gate,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let ip = ticket.ip;
    let mut chan = auth_server(stream, &relay.key, Instant::now() + AUTH_TIMEOUT)?;
    drop(preauth);
    gate.success(ip);
    chan.reader
        .set_deadline(Some(Instant::now() + FIRST_MSG_TIMEOUT));
    let first = chan.reader.recv()?;
    chan.reader.set_deadline(None);
    match first {
        Msg::Register { id, owner } => {
            // Prueba de dueño: el primero que registra un ID se queda con él.
            {
                let mut owners = lock(&relay.owners);
                match owners.get(&id) {
                    Some(known) if known != &owner => {
                        drop(owners);
                        journal::info(&format!(
                            "relay: rechazo un registro del ID {id} desde {ip}: no es su dueño"
                        ));
                        let _ = chan.writer.send(&Msg::Error { code: E_TAKEN });
                        return Ok(());
                    }
                    Some(_) => {}
                    None => {
                        owners.insert(id, owner);
                        if let Some(path) = &relay.owners_file {
                            let line = format!("{id} {}\n", key_hex(&owner));
                            let mut options = fs::OpenOptions::new();
                            options.create(true).append(true);
                            // Solo su dueño puede leerlo: son las pruebas de dueño de cada ID.
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::OpenOptionsExt;
                                options.mode(0o600);
                            }
                            let _ = options
                                .open(path)
                                .and_then(|mut f| f.write_all(line.as_bytes()));
                        }
                    }
                }
            }
            control(relay, chan, id)
        }
        Msg::Connect { id } => {
            let control = lock(&relay.hosts)
                .get(&id)
                .map(|entry| Arc::clone(&entry.control));
            let Some(control) = control else {
                let _ = chan.writer.send(&Msg::Error { code: E_OFFLINE });
                return Ok(());
            };
            let token = random16()?;
            {
                let mut pending = lock(&relay.pending);
                let for_this_host = pending.values().filter(|p| p.host_id == id).count();
                let from_this_ip = pending.values().filter(|p| p.ip == ip).count();
                if pending.len() >= MAX_PENDING
                    || for_this_host >= MAX_PENDING_PER_ID
                    || from_this_ip >= MAX_PENDING_PER_IP
                {
                    drop(pending);
                    let _ = chan.writer.send(&Msg::Error { code: E_FULL });
                    return Ok(());
                }
                pending.insert(
                    token,
                    Pending {
                        viewer: chan.writer,
                        _ticket: ticket,
                        ip,
                        host_id: id,
                        since: Instant::now(),
                    },
                );
            }
            if lock(&control).send(&Msg::Incoming { token }).is_err() {
                if let Some(mut p) = lock(&relay.pending).remove(&token) {
                    let _ = p.viewer.send(&Msg::Error { code: E_OFFLINE });
                }
            }
            Ok(())
        }
        Msg::Accept { token } => {
            let Some(pending) = lock(&relay.pending).remove(&token) else {
                let _ = chan.writer.send(&Msg::Error { code: E_TIMEOUT });
                return Ok(());
            };
            let Pending {
                viewer: mut viewer_chan,
                _ticket: viewer_ticket,
                host_id,
                ..
            } = pending;
            viewer_chan.send(&Msg::Ready)?;
            chan.writer.send(&Msg::Ready)?;
            journal::info(&format!("relay: sesión unida con el ID {host_id}"));
            // Los dos tickets viven lo que dure el túnel.
            pipe(viewer_chan.stream, chan.into_stream());
            drop(viewer_ticket);
            drop(ticket);
            Ok(())
        }
        _ => {
            let _ = chan.writer.send(&Msg::Error { code: E_BAD });
            Ok(())
        }
    }
}

/// Mantiene la conexión de control de un anfitrión. Si su dueño se registra otra vez
/// (p. ej. tras un corte de red), gana el registro más nuevo.
fn control(relay: &Arc<Relay>, chan: Chan, id: u32) -> io::Result<()> {
    let Chan {
        mut reader,
        writer,
    } = chan;
    reader.set_read_timeout(Some(CONTROL_IDLE))?;
    let generation = relay.generation.fetch_add(1, Ordering::Relaxed);
    let writer = Arc::new(Mutex::new(writer));
    lock(&writer).send(&Msg::Registered)?;
    let previous = lock(&relay.hosts).insert(
        id,
        HostEntry {
            generation,
            control: Arc::clone(&writer),
        },
    );
    if let Some(previous) = previous {
        lock(&previous.control).shutdown();
    }
    journal::info(&format!("relay: ID {id} en línea"));

    let result = loop {
        match reader.recv() {
            Ok(Msg::Ping) => {
                if let Err(error) = lock(&writer).send(&Msg::Pong) {
                    break Err(error);
                }
            }
            Ok(Msg::Decline { token }) => {
                let declined = {
                    let mut pending = lock(&relay.pending);
                    // Solo puede rechazar visitas a SU ID.
                    match pending.get(&token) {
                        Some(p) if p.host_id == id => pending.remove(&token),
                        _ => None,
                    }
                };
                if let Some(mut p) = declined {
                    let _ = p.viewer.send(&Msg::Error { code: E_BUSY });
                }
            }
            Ok(_) => {}
            Err(error) => break Err(error),
        }
    };

    let mut hosts = lock(&relay.hosts);
    if hosts.get(&id).map(|e| e.generation) == Some(generation) {
        hosts.remove(&id);
        journal::info(&format!("relay: ID {id} desconectado"));
    }
    result.or(Ok(()))
}

fn pipe(a: TcpStream, b: TcpStream) {
    for side in [&a, &b] {
        let _ = side.set_read_timeout(Some(PIPE_IDLE));
        let _ = side.set_write_timeout(Some(Duration::from_secs(30)));
    }
    let (Ok(a2), Ok(b2)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let forward = thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(move || copy_then_close(a, b2));
    copy_then_close(b, a2);
    if let Ok(forward) = forward {
        let _ = forward.join();
    }
}

fn copy_then_close(mut from: TcpStream, mut to: TcpStream) {
    let _ = io::copy(&mut from, &mut to);
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn start_relay() -> RelayConfig {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let key = [7u8; 32];
        thread::spawn(move || serve_on(listener, key));
        RelayConfig { addr, key }
    }

    const OWNER: Owner = [42u8; 32];

    #[test]
    fn viewer_and_host_meet_through_the_relay() {
        let relay = start_relay();
        let mut control = register(&relay, 123_456_789, OWNER).unwrap();

        let relay_host = relay.clone();
        let host = thread::spawn(move || {
            let token = match control.reader.recv().unwrap() {
                Msg::Incoming { token } => token,
                other => panic!("esperaba INCOMING, llegó {other:?}"),
            };
            let mut data = accept(&relay_host, token).unwrap();
            let mut buf = [0u8; 4];
            data.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            data.write_all(b"pong").unwrap();
        });

        let mut viewer = connect(&relay, 123_456_789).unwrap();
        viewer.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        viewer.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
        host.join().unwrap();
    }

    #[test]
    fn unknown_id_is_reported() {
        let relay = start_relay();
        let error = connect(&relay, 999_999_999).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    /// Auditoría #2: con la clave del servidor pero sin ser el dueño, no se roba un ID.
    #[test]
    fn an_id_cannot_be_stolen_by_another_pc() {
        let relay = start_relay();
        let _owner_control = register(&relay, 222_333_444, OWNER).unwrap();
        let thief = register(&relay, 222_333_444, [9u8; 32]);
        assert_eq!(thief.err().unwrap().kind(), ErrorKind::AlreadyExists);
        // El dueño de verdad sí puede volver a registrarse (p. ej. tras un corte).
        assert!(register(&relay, 222_333_444, OWNER).is_ok());
    }

    /// Auditoría #1: quien reenvía el saludo de otro cliente no puede usar la conexión.
    #[test]
    fn replaying_a_handshake_does_not_give_a_usable_channel() {
        let relay = start_relay();
        // "Atacante en el camino": hace de tubo entre un cliente legítimo y el relay durante
        // el saludo, y después intenta mandar su propio REGISTER en claro y con clave falsa.
        let middle = TcpListener::bind("127.0.0.1:0").unwrap();
        let middle_addr = middle.local_addr().unwrap().to_string();
        let relay_addr = relay.addr.clone();
        let attacker = thread::spawn(move || {
            let (mut client, _) = middle.accept().unwrap();
            let mut server = TcpStream::connect(&relay_addr).unwrap();
            let mut buf = [0u8; 5 + 48];
            client.read_exact(&mut buf[..5]).unwrap();
            server.write_all(&buf[..5]).unwrap();
            let mut challenge = [0u8; 16];
            server.read_exact(&mut challenge).unwrap();
            client.write_all(&challenge).unwrap();
            client.read_exact(&mut buf[5..]).unwrap();
            server.write_all(&buf[5..]).unwrap();
            let mut reply = [0u8; 32];
            server.read_exact(&mut reply).unwrap();
            drop(client);
            // Con el saludo ya aceptado, intenta registrarse con un mensaje propio.
            let mut fake = Vec::new();
            fake.extend_from_slice(&(37u16 + 16).to_le_bytes());
            fake.extend_from_slice(&[0u8; 37 + 16]);
            server.write_all(&fake).unwrap();
            server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut answer = [0u8; 8];
            matches!(server.read(&mut answer), Ok(0) | Err(_))
        });
        let victim = RelayConfig {
            addr: middle_addr,
            key: relay.key,
        };
        let _ = register(&victim, 555_666_777, OWNER);
        assert!(
            attacker.join().unwrap(),
            "el relay contestó a un mensaje inyectado tras un saludo reenviado"
        );
        assert_eq!(
            connect(&relay, 555_666_777).unwrap_err().kind(),
            ErrorKind::NotFound,
            "el atacante logró registrar el ID"
        );
    }

    #[test]
    fn wrong_server_key_gets_nothing_and_is_banned() {
        let relay = start_relay();
        let intruder = RelayConfig {
            addr: relay.addr.clone(),
            key: [9u8; 32],
        };
        for _ in 0..MAX_FAILS {
            let error = connect(&intruder, 123_456_789).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }
        // Bloqueada: ni siquiera con la clave buena entra esa IP.
        thread::sleep(Duration::from_millis(100));
        assert!(connect(&relay, 123_456_789).is_err());
    }

    /// Auditoría #5: el saludo tiene un plazo total; un goteo de bytes no lo estira.
    #[test]
    fn dripping_bytes_before_the_key_is_cut_off() {
        let relay = start_relay();
        let mut bot = TcpStream::connect(&relay.addr).unwrap();
        let started = Instant::now();
        let mut closed = false;
        for byte in MAGIC.iter().chain([0u8; 48].iter()) {
            if bot.write_all(&[*byte]).is_err() {
                closed = true;
                break;
            }
            thread::sleep(Duration::from_millis(400));
            if started.elapsed() > Duration::from_secs(8) {
                break;
            }
        }
        bot.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 64];
        let mut got = 0;
        loop {
            match bot.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        // Recibe el reto de 16 bytes y luego, al vencer el plazo, el cierre.
        assert!(closed || got <= 16);
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "el goteo mantuvo la conexión {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_flood_from_one_ip_is_capped() {
        let relay = start_relay();
        let mut idle = Vec::new();
        for _ in 0..MAX_PER_IP {
            idle.push(TcpStream::connect(&relay.addr).unwrap());
        }
        thread::sleep(Duration::from_millis(200));
        let mut extra = TcpStream::connect(&relay.addr).unwrap();
        extra.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 16];
        let closed =
            matches!(extra.read(&mut buf), Ok(0)) || started.elapsed() < Duration::from_secs(1);
        assert!(closed, "la conexión de más debió cerrarse al instante");
        drop(idle);
    }

    #[test]
    fn garbage_is_dropped_without_reply() {
        let relay = start_relay();
        let mut bot = TcpStream::connect(&relay.addr).unwrap();
        bot.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        bot.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut buf = [0u8; 64];
        let n = bot.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "el relay no debe contestar nada a un bot");
    }

    /// Ataque: quien tiene la clave del relay (cualquier PC con relay.txt) recorre IDs de 9
    /// dígitos para saber cuáles están en línea y luego quemarles la contraseña.
    #[test]
    #[ignore = "FALLO: el relay contesta OFFLINE a cualquier cantidad de IDs inexistentes desde una misma IP, sin límite ni bloqueo"]
    fn probing_many_ids_gets_rate_limited() {
        let relay = start_relay();
        let mut answered = 0;
        for i in 0..60 {
            if let Err(error) = connect(&relay, 100_000_000 + i) {
                if error.kind() == ErrorKind::NotFound {
                    answered += 1;
                }
            }
        }
        assert!(
            answered < 60,
            "el relay respondió a los {answered} IDs probados desde la misma IP"
        );
    }

    #[test]
    fn keys_roundtrip() {
        let key = [0xabu8; 32];
        assert_eq!(parse_key(&key_hex(&key)), Some(key));
        assert_eq!(parse_key("corta"), None);
    }

    #[test]
    fn messages_roundtrip() {
        for m in [
            Msg::Register { id: 5, owner: OWNER },
            Msg::Connect { id: 9 },
            Msg::Incoming { token: [1; 16] },
            Msg::Error { code: E_TAKEN },
            Msg::Ready,
        ] {
            assert_eq!(decode(&encode(&m)).unwrap(), m);
        }
    }
}
