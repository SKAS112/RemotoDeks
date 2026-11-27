//! Lista de equipos de tu red Tailscale, con su estado (en línea / sin conexión).
//!
//! Solo LEE: ejecuta `tailscale.exe status --json` y no cambia nada de Tailscale. Que un equipo
//! aparezca aquí no da ningún acceso: para entrar siguen haciendo falta la contraseña o ser
//! equipo de confianza.
//!
//! Seguridad:
//! - Se ejecuta SOLO el `tailscale.exe` de Program Files, por ruta absoluta: nunca se busca en el
//!   PATH ni en la carpeta del .exe (que puede ser Descargas).
//! - Sin ventana negra, con tiempo límite de 5 s y como mucho 4 MB de salida.
//! - Los nombres de los equipos los pone cada dueño en su PC: se limpian antes de mostrarlos
//!   (largo, caracteres de control, marcas de dirección).
//! - El JSON lo lee un lector mínimo y acotado (profundidad, tamaño): no hay dependencias nuevas.

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::trust::clean_name;

/// Cada cuánto se vuelve a preguntar a Tailscale como mucho.
const REFRESH_EVERY: Duration = Duration::from_secs(8);
const RUN_LIMIT: Duration = Duration::from_secs(5);
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_DEVICES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Nombre limpio del equipo (o su IP si no tiene uno aprovechable).
    pub name: String,
    /// IPv4 de Tailscale (100.64.0.0/10).
    pub ip: String,
    pub online: bool,
}

/// Lo que la pantalla de inicio puede mostrar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    /// Todavía no se preguntó (o está preguntando por primera vez).
    Unknown,
    /// Tailscale no está instalado: la sección no se muestra.
    NotInstalled,
    /// Instalado pero apagado, sin sesión o sin responder.
    Off,
    /// Otras PCs con Windows de tu red (RemotoDeks solo corre en Windows).
    Ready(Vec<Device>),
}

struct State {
    view: View,
    last: Option<Instant>,
    running: bool,
}

static STATE: Mutex<State> = Mutex::new(State {
    view: View::Unknown,
    last: None,
    running: false,
});
/// Solo la demostración (compilación de desarrollo): no se pregunta a Tailscale.
static DEMO: AtomicBool = AtomicBool::new(false);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lo último que se supo.
pub fn view() -> View {
    lock(&STATE).view.clone()
}

/// Pide una actualización en segundo plano (como mucho una cada `REFRESH_EVERY`). La ventana la
/// llama en cada vuelta de la pantalla de inicio; no bloquea.
pub fn refresh() {
    if DEMO.load(Ordering::Relaxed) {
        return;
    }
    {
        let mut state = lock(&STATE);
        let fresh = state.last.is_some_and(|t| t.elapsed() < REFRESH_EVERY);
        if state.running || fresh {
            return;
        }
        state.running = true;
    }
    thread::spawn(|| {
        let view = query();
        let mut state = lock(&STATE);
        state.view = view;
        state.last = Some(Instant::now());
        state.running = false;
    });
}

/// Solo demostración (ventana de desarrollo).
#[cfg(debug_assertions)]
pub fn demo_fill() {
    DEMO.store(true, Ordering::Relaxed);
    lock(&STATE).view = View::Ready(vec![
        Device { name: "PC-CASA".into(), ip: "100.64.12.34".into(), online: true },
        Device { name: "OFICINA-RECEPCIÓN".into(), ip: "100.101.7.20".into(), online: true },
        Device { name: "LAPTOP-VIAJES".into(), ip: "100.88.3.9".into(), online: false },
    ]);
}

#[cfg(not(debug_assertions))]
pub fn demo_fill() {}

// ───────────────────────────── preguntar a Tailscale ─────────────────────────────

fn tailscale_exe() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for var in ["ProgramFiles", "ProgramW6432"] {
        if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            candidates.push(Path::new(&base).join("Tailscale").join("tailscale.exe"));
        }
    }
    candidates.push(PathBuf::from(r"C:\Program Files\Tailscale\tailscale.exe"));
    candidates.into_iter().find(|p| p.is_file())
}

fn query() -> View {
    let Some(exe) = tailscale_exe() else {
        return View::NotInstalled;
    };
    match run_status(&exe).and_then(|text| parse_status(&text)) {
        Some(devices) => View::Ready(devices),
        None => View::Off,
    }
}

/// `tailscale status --json`, sin ventana, con tiempo y tamaño máximos.
fn run_status(exe: &Path) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = Command::new(exe)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.by_ref().take(MAX_OUTPUT as u64).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + RUN_LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(30)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    String::from_utf8(reader.join().ok()?).ok()
}

/// Los equipos Windows de la red, en línea primero. `None` si Tailscale no está funcionando
/// (apagado, sin sesión) o la respuesta no se entiende.
pub fn parse_status(text: &str) -> Option<Vec<Device>> {
    let root = parse_json(text)?;
    if root.get("BackendState")?.as_str()? != "Running" {
        return None;
    }
    let mut devices = Vec::new();
    if let Some(Json::Obj(peers)) = root.get("Peer") {
        for (_, peer) in peers {
            let is_windows = peer
                .get("OS")
                .and_then(Json::as_str)
                .is_some_and(|os| os.eq_ignore_ascii_case("windows"));
            if !is_windows {
                continue;
            }
            let ip = peer
                .get("TailscaleIPs")
                .and_then(Json::as_arr)
                .and_then(|ips| {
                    ips.iter()
                        .filter_map(Json::as_str)
                        .find_map(|ip| ip.parse::<Ipv4Addr>().ok().filter(is_tailscale_ip))
                });
            let Some(ip) = ip else {
                continue;
            };
            let ip = ip.to_string();
            let name = peer
                .get("HostName")
                .and_then(Json::as_str)
                .and_then(clean_name)
                .unwrap_or_else(|| ip.clone());
            let online = peer.get("Online").and_then(Json::as_bool).unwrap_or(false);
            devices.push(Device { name, ip, online });
            if devices.len() >= MAX_DEVICES {
                break;
            }
        }
    }
    devices.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Some(devices)
}

/// 100.64.0.0/10: el rango de Tailscale.
fn is_tailscale_ip(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

// ───────────────────────────── conectar sin saber el puerto ─────────────────────────────

/// Abre la conexión a una PC por su IP sin escribir el puerto: el anfitrión usa el primer puerto
/// libre entre `LAN_PORT_FIRST` y `LAN_PORT_LAST`, así que se prueban en orden.
pub fn connect_scan(ip: Ipv4Addr) -> io::Result<TcpStream> {
    connect_ports(
        ip,
        crate::host::LAN_PORT_FIRST..=crate::host::LAN_PORT_LAST,
        Duration::from_millis(1200),
    )
}

/// Una dirección guardada (IP:puerto) de una PC con RemotoDeks. La otra PC usa el primer puerto
/// libre entre `LAN_PORT_FIRST` y `LAN_PORT_LAST`, que puede cambiar de una vez a otra (si el
/// 47900 estaba ocupado al abrirla, usa el 47901...). Se prueba primero el puerto guardado y, si
/// no contesta, los demás: así «Conectar» en un equipo de confianza no falla por eso.
pub fn connect_preferring(ip: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    connect_ports_from(
        ip,
        port,
        crate::host::LAN_PORT_FIRST..=crate::host::LAN_PORT_LAST,
        Duration::from_millis(1200),
    )
}

fn connect_ports_from(
    ip: Ipv4Addr,
    preferred: u16,
    ports: std::ops::RangeInclusive<u16>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let rest: Vec<u16> = ports.filter(|p| *p != preferred).collect();
    let order = std::iter::once(preferred).chain(rest);
    connect_ports(ip, order, timeout)
}

/// Primer puerto del rango que acepta la conexión. Solo se sigue con el siguiente si ESTE no
/// respondió (cerrado o sin respuesta): si algo contesta, esa es la conexión que se usa.
fn connect_ports(
    ip: Ipv4Addr,
    ports: impl IntoIterator<Item = u16>,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        "RemotoDeks no está abierto y compartiendo en esa PC",
    );
    for port in ports {
        match TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                // "Rechazada" y "sin respuesta" son lo normal en un puerto sin nadie: se sigue.
                // Un error de red real (sin ruta, sin red) no mejora con otro puerto: se corta.
                if !matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) {
                    return Err(error);
                }
                last = error;
            }
        }
    }
    Err(io::Error::new(
        last.kind(),
        format!(
            "no encontré RemotoDeks abierto en esa PC (¿está compartiendo con las conexiones \
             directas activadas, o escuchando para equipos de confianza?): {last}"
        ),
    ))
}

// ───────────────────────────── JSON mínimo ─────────────────────────────

/// Lo justo para leer lo que contesta Tailscale. Acotado: profundidad máxima y solo texto UTF-8
/// ya validado.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

const MAX_DEPTH: usize = 24;

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

fn parse_json(text: &str) -> Option<Json> {
    if text.len() > MAX_OUTPUT {
        return None;
    }
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    let value = p.value(0)?;
    p.ws();
    (p.i == p.s.len()).then_some(value)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (*self.s.get(self.i)? == byte).then(|| self.i += 1)
    }

    fn literal(&mut self, word: &str, value: Json) -> Option<Json> {
        let end = self.i.checked_add(word.len())?;
        (self.s.get(self.i..end)? == word.as_bytes()).then(|| {
            self.i = end;
            value
        })
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        match *self.s.get(self.i)? {
            b'{' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Some(Json::Obj(items));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    let value = self.value(depth + 1)?;
                    items.push((key, value));
                    self.ws();
                    match *self.s.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(Json::Obj(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Some(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match *self.s.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(Json::Arr(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(Json::Str),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                while matches!(self.s.get(self.i), Some(b'+' | b'-' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.i += 1;
                }
                std::str::from_utf8(&self.s[start..self.i]).ok()?.parse().ok().map(Json::Num)
            }
            _ => None,
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let end = self.i.checked_add(4)?;
        let digits = std::str::from_utf8(self.s.get(self.i..end)?).ok()?;
        let value = u32::from_str_radix(digits, 16).ok()?;
        self.i = end;
        Some(value)
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = *self.s.get(self.i)?;
            self.i += 1;
            match byte {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let escape = *self.s.get(self.i)?;
                    self.i += 1;
                    let ch = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                // Par sustituto: debe seguir otro \uXXXX bajo.
                                if self.s.get(self.i..self.i + 2)? == b"\\u" {
                                    self.i += 2;
                                    let second = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&second) {
                                        0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                                    } else {
                                        0xFFFD
                                    }
                                } else {
                                    0xFFFD
                                }
                            } else {
                                first
                            };
                            char::from_u32(code).unwrap_or('\u{FFFD}')
                        }
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                // Un salto de línea sin escapar no es JSON válido dentro de un texto.
                0x00..=0x1f => return None,
                other => out.push(other),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const SAMPLE: &str = r#"{
      "Version": "1.80.0",
      "BackendState": "Running",
      "Self": {"HostName": "MI-PC", "OS": "windows", "Online": true,
               "TailscaleIPs": ["100.70.10.1", "fd7a:115c:a1e0::a"]},
      "Peer": {
        "nodekey:aaa": {"HostName": "TELEFONO", "OS": "android", "Online": false,
                        "TailscaleIPs": ["100.70.10.2"]},
        "nodekey:bbb": {"HostName": "PC-CASA", "OS": "windows", "Online": true,
                        "TailscaleIPs": ["fd7a:115c:a1e0::1", "100.64.12.34"], "Tags": null},
        "nodekey:ccc": {"HostName": "PC-OFICINA", "OS": "Windows", "Online": false,
                        "TailscaleIPs": ["100.70.10.3"]},
        "nodekey:ddd": {"HostName": "MacBook Air", "OS": "macOS", "Online": false,
                        "TailscaleIPs": ["100.70.10.4"]}
      }
    }"#;

    /// Solo PCs Windows, en línea primero, con la IPv4 de Tailscale (no la IPv6) y sin la propia.
    #[test]
    fn parses_windows_peers_online_first() {
        let devices = parse_status(SAMPLE).unwrap();
        assert_eq!(
            devices,
            vec![
                Device { name: "PC-CASA".into(), ip: "100.64.12.34".into(), online: true },
                Device { name: "PC-OFICINA".into(), ip: "100.70.10.3".into(), online: false },
            ]
        );
    }

    /// Tailscale apagado o sin sesión, o una respuesta rara: no se muestra nada falso.
    #[test]
    fn not_running_or_garbage_gives_none() {
        for text in [
            r#"{"BackendState":"Stopped","Peer":null}"#,
            r#"{"BackendState":"NeedsLogin"}"#,
            r#"{"Peer":{}}"#,
            "",
            "no es json",
            r#"{"BackendState":"Running""#,
        ] {
            assert_eq!(parse_status(text), None, "{text:?}");
        }
        // En marcha pero sin otros equipos: lista vacía, no error.
        assert_eq!(parse_status(r#"{"BackendState":"Running","Peer":null}"#), Some(vec![]));
    }

    /// Los nombres los pone cada dueño: se limpian, y una IP fuera del rango de Tailscale
    /// (o sin IPv4) hace que el equipo no se ofrezca.
    #[test]
    fn names_are_cleaned_and_foreign_ips_are_ignored() {
        let text = r#"{"BackendState":"Running","Peer":{
          "a":{"OS":"windows","Online":true,"HostName":"PC\u202egpj.exe\u0007 de Ana","TailscaleIPs":["100.70.1.1"]},
          "b":{"OS":"windows","Online":true,"HostName":"","TailscaleIPs":["100.71.1.1"]},
          "c":{"OS":"windows","Online":true,"HostName":"intruso","TailscaleIPs":["8.8.8.8"]},
          "d":{"OS":"windows","Online":true,"HostName":"solo v6","TailscaleIPs":["fd7a:115c:a1e0::9"]},
          "e":{"OS":"windows","Online":true,"HostName":"fuera de rango","TailscaleIPs":["100.128.0.1"]}
        }}"#;
        let devices = parse_status(text).unwrap();
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(devices.len(), 2, "{names:?}");
        assert!(names.contains(&"100.71.1.1"), "sin nombre usa su IP: {names:?}");
        let cleaned = devices.iter().find(|d| d.ip == "100.70.1.1").unwrap();
        assert!(!cleaned.name.contains('\u{202e}') && !cleaned.name.contains('\u{7}'));
        assert!(cleaned.name.chars().count() <= crate::proto::MAX_NAME_CHARS);
    }

    #[test]
    fn json_reader_handles_escapes_and_limits() {
        assert_eq!(parse_json(r#""a\"b\\c\/d\n""#), Some(Json::Str("a\"b\\c/d\n".into())));
        assert_eq!(parse_json(r#""\u00f1\ud83d\ude00""#), Some(Json::Str("ñ😀".into())));
        // Un par sustituto roto no hace fallar: sale el carácter de reemplazo.
        assert_eq!(parse_json(r#""\ud83dX""#), Some(Json::Str("\u{FFFD}X".into())));
        assert_eq!(parse_json(r#""\ud83d\u0041""#), Some(Json::Str("\u{FFFD}".into())));
        assert_eq!(parse_json("[1, -2.5e3, true, false, null]").map(|j| match j {
            Json::Arr(v) => v.len(),
            _ => 0,
        }), Some(5));
        // Basura al final, comas de más, texto sin cerrar, salto de línea suelto.
        for bad in ["[1,2] x", "[1,,2]", "{\"a\":}", "\"abc", "\"a\nb\"", "{\"a\" 1}", "[", "{"] {
            assert_eq!(parse_json(bad), None, "{bad:?}");
        }
        // Anidación absurda: se rechaza en vez de agotar la pila.
        let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
        assert_eq!(parse_json(&deep), None);
        // Demasiado grande.
        assert_eq!(parse_json(&" ".repeat(MAX_OUTPUT + 1)), None);
    }

    #[test]
    fn tailscale_range_is_exact() {
        for ok in ["100.64.0.0", "100.64.12.34", "100.127.255.255"] {
            assert!(is_tailscale_ip(&ok.parse().unwrap()), "{ok}");
        }
        for bad in ["100.63.255.255", "100.128.0.0", "10.0.0.1", "192.168.1.5"] {
            assert!(!is_tailscale_ip(&bad.parse().unwrap()), "{bad}");
        }
    }

    /// Sin escribir el puerto: se prueba el rango en orden y se usa el primero que contesta.
    #[test]
    fn scan_uses_the_first_open_port_and_reports_when_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        let stream = connect_ports(Ipv4Addr::LOCALHOST, open..=open, Duration::from_millis(500)).unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), open);
        drop(stream);
        drop(listener);
        // Puerto cerrado: error claro, sin colgarse.
        let started = Instant::now();
        let error = connect_ports(Ipv4Addr::LOCALHOST, open..=open, Duration::from_millis(500)).unwrap_err();
        assert!(error.to_string().contains("RemotoDeks"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// La otra PC cambió de puerto (el guardado ya no contesta): se prueba el resto del rango y
    /// se entra por el que contesta; y si el guardado sí contesta, se usa ese primero.
    #[test]
    fn a_saved_port_that_moved_is_found_in_the_range() {
        // Dos puertos libres: uno se cierra (el "guardado"), el otro escucha (el "nuevo").
        let saved_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let saved = saved_listener.local_addr().unwrap().port();
        drop(saved_listener);
        let open_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open = open_listener.local_addr().unwrap().port();
        let range = saved.min(open)..=saved.max(open);
        let timeout = Duration::from_millis(500);
        let stream = connect_ports_from(Ipv4Addr::LOCALHOST, saved, range.clone(), timeout).unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), open, "no encontró el puerto nuevo");
        drop(stream);
        // Si el guardado contesta, se usa ese aunque haya otros abiertos antes en el rango.
        let stream = connect_ports_from(Ipv4Addr::LOCALHOST, open, range, timeout).unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), open);
    }

    /// Solo lectura y sin consola: preguntar a Tailscale en esta PC no debe fallar ni colgarse.
    #[test]
    fn asking_the_real_tailscale_does_not_hang() {
        let started = Instant::now();
        let view = query();
        assert!(matches!(view, View::NotInstalled | View::Off | View::Ready(_)));
        assert!(started.elapsed() < RUN_LIMIT + Duration::from_secs(3));
    }
}
