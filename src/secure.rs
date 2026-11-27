//! Canal cifrado de extremo a extremo entre visor y anfitrión.
//!
//! 1. SPAKE2 con la contraseña: los dos lados obtienen la misma clave solo si escribieron la
//!    misma contraseña. Quien está en medio (el relay) no puede probar contraseñas sin hablar
//!    con el anfitrión, y cada intento fallido cuesta una conexión.
//! 2. HKDF-SHA256 separa una clave por sentido.
//! 3. Cada registro viaja como `[u32 largo][ChaCha20-Poly1305]` con un contador como nonce.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Instant;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::proto::MAX_PAYLOAD;

const TAG: usize = 16;
const MAX_RECORD: usize = MAX_PAYLOAD + 1024;
/// Antes de confirmar la contraseña solo se aceptan registros diminutos: nadie sin la
/// contraseña puede hacernos reservar memoria grande.
const MAX_CONFIRM_RECORD: usize = 256;
const CONFIRM: &[u8] = b"remotodeks-confirm-v1";
const REJECT_MARK: u32 = 0;
/// Plazo TOTAL para el saludo (contraseña + confirmación + Hello). Antes era por lectura y
/// alguien podía estirarlo mandando un byte cada pocos segundos (auditoría #3).
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    View,
    Host,
}

pub struct SecureReader {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
    plain: Vec<u8>,
    pos: usize,
    // Registro a medio leer. Si la lectura se agota a la mitad (tiempo de espera corto),
    // lo leído se conserva y la siguiente llamada sigue donde quedó: no se pierde ni un byte.
    head: [u8; 4],
    head_got: usize,
    body: Vec<u8>,
    body_got: usize,
    in_body: bool,
    /// Mientras dura el saludo: plazo total para todas las lecturas.
    deadline: Option<Instant>,
    /// El marcador de rechazo en claro solo tiene sentido durante el saludo.
    handshaking: bool,
}

pub struct SecureWriter {
    stream: TcpStream,
    cipher: ChaCha20Poly1305,
    counter: u64,
}

pub fn wrong_password() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "contraseña incorrecta")
}

/// Qué saludo pide el visor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Sesión nueva, con la contraseña de un solo uso.
    Normal,
    /// Reanudar una sesión ya aceptada, con el secreto que el anfitrión dio dentro de ella.
    /// Identidades y sal distintas: una clave de un tipo nunca sirve para el otro.
    Resume,
    /// Equipo de confianza: entra con el secreto de 32 bytes que este anfitrión le dio al
    /// emparejar, sin contraseña. Lleva el id del equipo (16 bytes) para que el anfitrión sepa
    /// con qué secreto comparar; el id va también dentro de las identidades de SPAKE2, así que
    /// cambiarlo por el camino (el relay) rompe el saludo aunque el secreto sea el mismo.
    Trusted([u8; DEVICE_LEN]),
}

/// Primer byte del mensaje SPAKE2 del visor cuando reanuda. Un mensaje normal mide 33 bytes;
/// el de reanudar, 34 y empieza con esta marca (los visores viejos nunca la mandan).
const RESUME_MARK: u8 = b'R';
/// Equipo de confianza: `T` + id (16) + mensaje SPAKE2 (33) = 50 bytes.
const TRUST_MARK: u8 = b'T';
pub const DEVICE_LEN: usize = 16;
const SPAKE_LEN: usize = 33;

impl Kind {
    fn ids(self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        match self {
            Kind::Normal => (
                b"remotodeks-view".to_vec(),
                b"remotodeks-host".to_vec(),
                b"remotodeks-v1".to_vec(),
            ),
            Kind::Resume => (
                b"remotodeks-resume-view".to_vec(),
                b"remotodeks-resume-host".to_vec(),
                b"remotodeks-resume-v1".to_vec(),
            ),
            Kind::Trusted(device) => {
                let with_id = |prefix: &[u8]| {
                    let mut id = prefix.to_vec();
                    id.extend_from_slice(&device);
                    id
                };
                (
                    with_id(b"remotodeks-trusted-view:"),
                    with_id(b"remotodeks-trusted-host:"),
                    b"remotodeks-trusted-v1".to_vec(),
                )
            }
        }
    }
}

/// El anfitrión ya leyó el primer mensaje del visor y sabe qué saludo es, pero todavía no
/// probó ningún secreto: así decide con qué candado comparar (contraseña o reanudación).
pub struct Pending {
    stream: TcpStream,
    deadline: Instant,
    kind: Kind,
    inbound: Vec<u8>,
}

impl Pending {
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Termina el saludo con `secret` (la contraseña, o el secreto de reanudación).
    pub fn finish(self, secret: &[u8]) -> io::Result<(SecureReader, SecureWriter)> {
        establish(
            self.stream,
            Role::Host,
            self.kind,
            secret,
            self.deadline,
            Some(self.inbound),
        )
    }
}

/// Anfitrión: lee el primer mensaje del visor (dentro del plazo total del saludo).
pub fn host_accept(mut stream: TcpStream) -> io::Result<Pending> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let blob = read_blob(&mut stream, deadline)?;
    let (kind, inbound) = if blob.len() == SPAKE_LEN + 1 && blob[0] == RESUME_MARK {
        (Kind::Resume, blob[1..].to_vec())
    } else if blob.len() == 1 + DEVICE_LEN + SPAKE_LEN && blob[0] == TRUST_MARK {
        let device = blob[1..1 + DEVICE_LEN].try_into().expect("largo comprobado");
        (Kind::Trusted(device), blob[1 + DEVICE_LEN..].to_vec())
    } else {
        (Kind::Normal, blob)
    };
    Ok(Pending {
        stream,
        deadline,
        kind,
        inbound,
    })
}

/// Visor: reanuda una sesión con el secreto que dio el anfitrión.
pub fn handshake_resume(stream: TcpStream, token: &[u8; 32]) -> io::Result<(SecureReader, SecureWriter)> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    establish(stream, Role::View, Kind::Resume, token, deadline, None)
}

/// Visor: entra como equipo de confianza con el id y el secreto que dio el anfitrión al
/// emparejar. No usa (ni gasta) la contraseña de un solo uso.
pub fn handshake_trusted(
    stream: TcpStream,
    device: &[u8; DEVICE_LEN],
    secret: &[u8; 32],
) -> io::Result<(SecureReader, SecureWriter)> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    establish(stream, Role::View, Kind::Trusted(*device), secret, deadline, None)
}

/// Acuerda la clave con el otro lado. Devuelve las dos mitades del canal.
pub fn handshake(
    stream: TcpStream,
    role: Role,
    password: &str,
) -> io::Result<(SecureReader, SecureWriter)> {
    let secret = password.trim().as_bytes();
    match role {
        Role::View => {
            let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
            establish(stream, role, Kind::Normal, secret, deadline, None)
        }
        Role::Host => {
            let pending = host_accept(stream)?;
            if pending.kind() != Kind::Normal {
                return Err(io::Error::new(ErrorKind::InvalidData, "se esperaba un saludo normal"));
            }
            pending.finish(secret)
        }
    }
}

fn establish(
    stream: TcpStream,
    role: Role,
    kind: Kind,
    secret: &[u8],
    deadline: Instant,
    inbound: Option<Vec<u8>>,
) -> io::Result<(SecureReader, SecureWriter)> {
    let mut stream = stream;
    let (view_name, host_name, salt) = kind.ids();
    let password = Password::new(secret);
    let view_id = Identity::new(&view_name);
    let host_id = Identity::new(&host_name);
    let (spake, outbound) = match role {
        Role::View => Spake2::<Ed25519Group>::start_a(&password, &view_id, &host_id),
        Role::Host => Spake2::<Ed25519Group>::start_b(&password, &view_id, &host_id),
    };
    match (role, kind) {
        (Role::View, Kind::Resume) => {
            let mut marked = vec![RESUME_MARK];
            marked.extend_from_slice(&outbound);
            write_blob(&mut stream, &marked)?;
        }
        (Role::View, Kind::Trusted(device)) => {
            let mut marked = vec![TRUST_MARK];
            marked.extend_from_slice(&device);
            marked.extend_from_slice(&outbound);
            write_blob(&mut stream, &marked)?;
        }
        _ => write_blob(&mut stream, &outbound)?,
    }
    let inbound = match inbound {
        Some(inbound) => inbound,
        None => read_blob(&mut stream, deadline)?,
    };
    let shared = spake
        .finish(&inbound)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "intercambio de claves inválido"))?;

    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &shared);
    let mut view_to_host = [0u8; 32];
    let mut host_to_view = [0u8; 32];
    hkdf.expand(b"view->host", &mut view_to_host)
        .and_then(|_| hkdf.expand(b"host->view", &mut host_to_view))
        .map_err(|_| io::Error::new(ErrorKind::Other, "no pude derivar las claves"))?;
    let (send_key, recv_key) = match role {
        Role::View => (view_to_host, host_to_view),
        Role::Host => (host_to_view, view_to_host),
    };

    let mut reader = SecureReader {
        stream: stream.try_clone()?,
        cipher: ChaCha20Poly1305::new(Key::from_slice(&recv_key)),
        counter: 0,
        plain: Vec::new(),
        pos: 0,
        head: [0; 4],
        head_got: 0,
        body: Vec::new(),
        body_got: 0,
        in_body: false,
        deadline: Some(deadline),
        handshaking: true,
    };
    let mut writer = SecureWriter {
        stream,
        cipher: ChaCha20Poly1305::new(Key::from_slice(&send_key)),
        counter: 0,
    };

    // Confirmación: si las contraseñas no coinciden, el primer registro no se puede descifrar.
    match role {
        Role::View => {
            writer.seal(CONFIRM)?;
            let reply = reader.open_record(MAX_CONFIRM_RECORD)?;
            if reply != CONFIRM {
                return Err(wrong_password());
            }
        }
        Role::Host => {
            let first = reader.open_record(MAX_CONFIRM_RECORD);
            match first {
                Ok(body) if body == CONFIRM => writer.seal(CONFIRM)?,
                Err(error) if error.kind() != ErrorKind::InvalidData => return Err(error),
                Ok(_) | Err(_) => {
                    let _ = writer.stream.write_all(&REJECT_MARK.to_le_bytes());
                    return Err(wrong_password());
                }
            }
        }
    }
    reader.handshaking = false;
    Ok((reader, writer))
}

fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&bytes)
}

impl SecureWriter {
    fn seal(&mut self, plain: &[u8]) -> io::Result<()> {
        let sealed = self
            .cipher
            .encrypt(&nonce(self.counter), plain)
            .map_err(|_| io::Error::new(ErrorKind::Other, "no pude cifrar"))?;
        self.counter += 1;
        let mut record = Vec::with_capacity(4 + sealed.len());
        record.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        record.extend_from_slice(&sealed);
        self.stream.write_all(&record)
    }

    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

impl Write for SecureWriter {
    /// Cada llamada se cifra como un registro aparte. `write_msg` escribe el mensaje entero de una vez.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.seal(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Lee lo que falte de `buf[*got..]`. Un tiempo agotado deja `got` como iba.
/// Con `deadline`, el plazo es para TODO lo que falta, no para cada lectura.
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
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "el otro lado tardó demasiado en el saludo",
                ));
            }
            stream.set_read_timeout(Some(left.max(std::time::Duration::from_millis(1))))?;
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

impl SecureReader {
    /// Tiempo máximo de cada lectura. Con uno corto, quien lee puede revisar cada tanto si
    /// debe parar; una lectura agotada (`TimedOut`/`WouldBlock`) se reintenta sin perder datos.
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    /// Fin del saludo: se quita el plazo total. Quien llama fija luego su propio tiempo.
    pub fn end_handshake(&mut self) {
        self.deadline = None;
    }

    fn open_record(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if !self.in_body {
            fill(&mut self.stream, &mut self.head, &mut self.head_got, self.deadline)?;
            self.head_got = 0;
            let len = u32::from_le_bytes(self.head);
            if len == REJECT_MARK {
                // Fuera del saludo, un "rechazo" en claro solo puede ser alguien en medio.
                return Err(if self.handshaking {
                    wrong_password()
                } else {
                    io::Error::new(ErrorKind::InvalidData, "registro cifrado inválido")
                });
            }
            let len = len as usize;
            if len < TAG || len > max {
                return Err(io::Error::new(ErrorKind::InvalidData, "registro cifrado inválido"));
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
            .map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "registro alterado o clave distinta",
                )
            })?;
        self.counter += 1;
        Ok(plain)
    }
}

impl Read for SecureReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.plain.len() {
            self.plain = self.open_record(MAX_RECORD)?;
            self.pos = 0;
        }
        let n = buf.len().min(self.plain.len() - self.pos);
        buf[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn write_blob(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    stream.write_all(&out)
}

fn read_blob(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    fill(stream, &mut len_buf, &mut 0, Some(deadline))?;
    let len = u16::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 256 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "el otro lado no habla RemotoDeks cifrado",
        ));
    }
    let mut data = vec![0u8; len];
    fill(stream, &mut data, &mut 0, Some(deadline))?;
    Ok(data)
}

/// Contraseña de un solo uso: 8 caracteres sin los que se confunden (0/O, 1/l/I).
pub fn new_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 8];
    // Sin azar del sistema no hay contraseña segura posible: mejor no compartir que usar una
    // adivinable a partir de la hora.
    getrandom::getrandom(&mut bytes)
        .expect("Windows no dio números aleatorios; no se puede generar una contraseña segura");
    bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn pair(host_pw: &'static str, view_pw: &'static str) -> (io::Result<()>, io::Result<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut r, mut w) = handshake(stream, Role::Host, host_pw)?;
            let mut buf = [0u8; 5];
            r.read_exact(&mut buf)?;
            assert_eq!(&buf, b"hola!");
            w.write_all(b"listo")?;
            Ok(())
        });
        let stream = TcpStream::connect(addr).unwrap();
        let view = (|| {
            let (mut r, mut w) = handshake(stream, Role::View, view_pw)?;
            w.write_all(b"hola!")?;
            let mut buf = [0u8; 5];
            r.read_exact(&mut buf)?;
            assert_eq!(&buf, b"listo");
            Ok(())
        })();
        (host.join().unwrap(), view)
    }

    #[test]
    fn same_password_opens_the_channel() {
        let (host, view) = pair("abc12345", "abc12345");
        host.unwrap();
        view.unwrap();
    }

    #[test]
    fn huge_record_before_the_password_is_refused_at_once() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let started = std::time::Instant::now();
            let result = handshake(stream, Role::Host, "abc12345");
            (result.is_err(), started.elapsed())
        });
        // Un intruso hace el SPAKE2 con cualquier cosa y anuncia un registro de 40 MB.
        let mut stream = TcpStream::connect(addr).unwrap();
        let (_, outbound) = Spake2::<Ed25519Group>::start_a(
            &Password::new(b"lo-que-sea"),
            &Identity::new(b"remotodeks-view"),
            &Identity::new(b"remotodeks-host"),
        );
        write_blob(&mut stream, &outbound).unwrap();
        let _ = read_blob(&mut stream, Instant::now() + HANDSHAKE_TIMEOUT).unwrap();
        stream.write_all(&(40u32 * 1024 * 1024).to_le_bytes()).unwrap();
        let (failed, took) = host.join().unwrap();
        assert!(failed);
        assert!(took < std::time::Duration::from_secs(2), "tardó {took:?}");
    }

    /// Ataque: alguien en el camino (p. ej. el relay) devuelve al anfitrión un registro que el
    /// propio anfitrión cifró (reflexión). Con una clave por sentido no se puede descifrar.
    #[test]
    fn a_reflected_record_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut r, mut w) = handshake(stream, Role::Host, "abc12345").unwrap();
            w.write_all(b"solo-para-el-visor").unwrap();
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf)
        });
        let stream = TcpStream::connect(addr).unwrap();
        let (mut vr, _vw) = handshake(stream, Role::View, "abc12345").unwrap();
        // Registro crudo del anfitrión, sin descifrar, de vuelta al anfitrión.
        let mut head = [0u8; 4];
        vr.stream.read_exact(&mut head).unwrap();
        let mut body = vec![0u8; u32::from_le_bytes(head) as usize];
        vr.stream.read_exact(&mut body).unwrap();
        vr.stream.write_all(&head).unwrap();
        vr.stream.write_all(&body).unwrap();
        let result = host.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }

    /// Ataque: repetir (replay) un registro válido del visor, p. ej. una pulsación de tecla.
    #[test]
    fn a_replayed_record_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut r, _w) = handshake(stream, Role::Host, "abc12345").unwrap();
            let mut first = [0u8; 5];
            r.read_exact(&mut first).unwrap();
            assert_eq!(&first, b"tecla");
            let mut again = [0u8; 5];
            r.read_exact(&mut again)
        });
        let stream = TcpStream::connect(addr).unwrap();
        let (_vr, mut vw) = handshake(stream, Role::View, "abc12345").unwrap();
        // El registro que mandaría `write`, sellado a mano para poder enviarlo dos veces.
        let sealed = vw.cipher.encrypt(&nonce(vw.counter), b"tecla".as_slice()).unwrap();
        let mut record = (sealed.len() as u32).to_le_bytes().to_vec();
        record.extend_from_slice(&sealed);
        vw.stream.write_all(&record).unwrap();
        vw.stream.write_all(&record).unwrap();
        let result = host.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
    }

    /// Ataque: adivinar la contraseña generada. Alfabeto completo de 32 símbolos (8 × 5 = 40
    /// bits) y sin sesgo de módulo (256 es múltiplo de 32).
    #[test]
    fn generated_password_uses_the_whole_alphabet_without_bias() {
        let alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
        let mut counts = std::collections::HashMap::new();
        let rounds = 20_000;
        for _ in 0..rounds {
            let pw = new_password();
            assert_eq!(pw.len(), 8);
            for c in pw.chars() {
                assert!(alphabet.contains(c), "carácter fuera del alfabeto: {c}");
                *counts.entry(c).or_insert(0usize) += 1;
            }
        }
        assert_eq!(counts.len(), 32, "no aparecen los 32 símbolos");
        let mean = rounds * 8 / 32;
        for (c, n) in counts {
            assert!(
                n > mean * 3 / 4 && n < mean * 5 / 4,
                "{c} sale {n} veces (media {mean}): hay sesgo"
            );
        }
    }

    /// El saludo de reanudar se distingue del normal y solo abre con el mismo secreto.
    #[test]
    fn resume_handshake_is_distinct_and_needs_the_same_secret() {
        for (host_secret, works) in [([5u8; 32], true), ([6u8; 32], false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let host = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let pending = host_accept(stream).unwrap();
                assert_eq!(pending.kind(), Kind::Resume);
                pending.finish(&host_secret).map(|_| ())
            });
            let stream = TcpStream::connect(addr).unwrap();
            let view = handshake_resume(stream, &[5u8; 32]).map(|_| ());
            let host = host.join().unwrap();
            assert_eq!(host.is_ok(), works);
            assert_eq!(view.is_ok(), works);
            if !works {
                assert_eq!(host.unwrap_err().kind(), ErrorKind::PermissionDenied);
            }
        }
        // Un saludo normal nunca se toma por uno de reanudar.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            host_accept(stream).unwrap().kind()
        });
        let stream = TcpStream::connect(addr).unwrap();
        let _ = std::thread::spawn(move || handshake(stream, Role::View, "abc12345"));
        assert_eq!(host.join().unwrap(), Kind::Normal);
    }

    // ─── equipos de confianza ───

    /// El saludo de un equipo de confianza se distingue de los otros dos, trae su id y solo
    /// abre con el mismo secreto.
    #[test]
    fn trusted_handshake_carries_the_id_and_needs_the_same_secret() {
        let device = [7u8; DEVICE_LEN];
        for (host_secret, works) in [([3u8; 32], true), ([4u8; 32], false)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let host = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let pending = host_accept(stream).unwrap();
                assert_eq!(pending.kind(), Kind::Trusted([7u8; DEVICE_LEN]));
                pending.finish(&host_secret).map(|_| ())
            });
            let view = handshake_trusted(TcpStream::connect(addr).unwrap(), &device, &[3u8; 32]).map(|_| ());
            let host = host.join().unwrap();
            assert_eq!(host.is_ok(), works);
            assert_eq!(view.is_ok(), works);
            if !works {
                assert_eq!(host.unwrap_err().kind(), ErrorKind::PermissionDenied);
            }
        }
    }

    /// Ataque: alguien en el camino (el relay) cambia el id del equipo en el primer mensaje.
    /// Aunque el anfitrión probara con el MISMO secreto, el id va dentro de las identidades de
    /// SPAKE2 y el saludo falla: un secreto queda atado a su id.
    #[test]
    fn a_trusted_id_changed_in_transit_breaks_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host_addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let pending = host_accept(stream).unwrap();
            assert_eq!(pending.kind(), Kind::Trusted([9u8; DEVICE_LEN]), "el id llegó cambiado");
            pending.finish(&[3u8; 32]).map(|_| ())
        });
        // "Relay" que reescribe el id y después pasa todo tal cual.
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        thread::spawn(move || {
            let (mut from_view, _) = proxy.accept().unwrap();
            let mut to_host = TcpStream::connect(host_addr).unwrap();
            let mut first = read_blob(&mut from_view, Instant::now() + HANDSHAKE_TIMEOUT).unwrap();
            first[1..1 + DEVICE_LEN].copy_from_slice(&[9u8; DEVICE_LEN]);
            write_blob(&mut to_host, &first).unwrap();
            let (mut a, mut b) = (from_view.try_clone().unwrap(), to_host.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut b, &mut a);
            });
            let _ = std::io::copy(&mut from_view, &mut to_host);
        });
        let view = handshake_trusted(TcpStream::connect(proxy_addr).unwrap(), &[7u8; DEVICE_LEN], &[3u8; 32]);
        assert!(view.is_err(), "un id cambiado por el camino abrió el canal");
        assert_eq!(host.join().unwrap().unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn wrong_password_is_rejected_on_both_sides() {
        let (host, view) = pair("abc12345", "otra-cosa");
        assert_eq!(host.unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(view.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
}
