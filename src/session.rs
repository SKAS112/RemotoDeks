use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::proto::{
    read_msg, write_msg, Message, PROTOCOL_VERSION, REASON_PROTOCOL, ROLE_HOST, ROLE_VIEW,
};
use crate::secure::{self, Role, SecureReader, SecureWriter};

/// Cada lado manda un latido (Ping) cada `HEARTBEAT` si no tiene otra cosa que enviar.
pub const HEARTBEAT: Duration = Duration::from_secs(5);
/// Si no llega nada en este tiempo, el otro lado ya no está: se cierra la sesión.
pub const SESSION_IDLE: Duration = Duration::from_secs(20);

fn prepare(stream: &TcpStream) -> io::Result<TcpStream> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.try_clone()
}

/// El Hello también entra en el plazo total del saludo. Devuelve también el nombre que dijo
/// el visor (solo lo recibe el anfitrión; el visor recibe un texto vacío).
fn hello(
    raw: TcpStream,
    role: Role,
    (mut reader, mut writer): (SecureReader, SecureWriter),
) -> io::Result<(SecureReader, SecureWriter, String)> {
    let name = match role {
        Role::Host => handshake_host(&mut reader, &mut writer)?,
        Role::View => {
            handshake_view(&mut reader, &mut writer)?;
            String::new()
        }
    };
    reader.end_handshake();
    raw.set_read_timeout(Some(SESSION_IDLE))?;
    Ok((reader, writer, name))
}

/// Cifra la conexión con la contraseña y hace el saludo dentro del canal cifrado.
pub fn open(
    stream: TcpStream,
    role: Role,
    password: &str,
) -> io::Result<(SecureReader, SecureWriter)> {
    let raw = prepare(&stream)?;
    let halves = secure::handshake(stream, role, password)?;
    hello(raw, role, halves).map(|(r, w, _)| (r, w))
}

/// Visor: entra como equipo de confianza (sin contraseña) con el id y el secreto que dio el
/// anfitrión al emparejar.
pub fn open_trusted(
    stream: TcpStream,
    device: &[u8; secure::DEVICE_LEN],
    secret: &[u8; 32],
) -> io::Result<(SecureReader, SecureWriter)> {
    let raw = prepare(&stream)?;
    let halves = secure::handshake_trusted(stream, device, secret)?;
    hello(raw, Role::View, halves).map(|(r, w, _)| (r, w))
}

/// Visor: reanuda la sesión cortada con el secreto de un solo uso que dio el anfitrión.
pub fn open_resume(stream: TcpStream, token: &[u8; 32]) -> io::Result<(SecureReader, SecureWriter)> {
    let raw = prepare(&stream)?;
    let halves = secure::handshake_resume(stream, token)?;
    hello(raw, Role::View, halves).map(|(r, w, _)| (r, w))
}

/// Anfitrión: conexión entrante que ya dijo qué quiere (sesión nueva o reanudar), sin haber
/// probado todavía ningún secreto.
pub struct Incoming {
    raw: TcpStream,
    pending: secure::Pending,
}

impl Incoming {
    pub fn kind(&self) -> secure::Kind {
        self.pending.kind()
    }

    /// Termina el saludo con la contraseña (sesión nueva) o el secreto de reanudación.
    pub fn open(self, secret: &[u8]) -> io::Result<(SecureReader, SecureWriter)> {
        self.open_named(secret).map(|(halves, _)| halves)
    }

    /// Como `open`, y devuelve el nombre que dice tener el visor, ya saneado (puede ser "").
    /// No está verificado: lo verifica solo el saludo de un equipo de confianza.
    pub fn open_named(self, secret: &[u8]) -> io::Result<((SecureReader, SecureWriter), String)> {
        let halves = self.pending.finish(secret)?;
        hello(self.raw, Role::Host, halves).map(|(r, w, name)| ((r, w), name))
    }
}

pub fn accept(stream: TcpStream) -> io::Result<Incoming> {
    let raw = prepare(&stream)?;
    let pending = secure::host_accept(stream)?;
    Ok(Incoming { raw, pending })
}

/// Lo que ve la persona cuando las dos PCs tienen versiones distintas del programa.
pub const OTHER_VERSION: &str =
    "La otra PC tiene otra versión de RemotoDeks: usa el mismo .exe en las dos";

/// Devuelve el nombre que dijo el visor (`Message::Who`), saneado.
pub fn handshake_host(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<String> {
    match read_msg(reader) {
        Ok(Message::Hello { version, role }) if version == PROTOCOL_VERSION && role == ROLE_VIEW => {
            write_msg(
                writer,
                &Message::Hello {
                    version: PROTOCOL_VERSION,
                    role: ROLE_HOST,
                },
            )?;
            // Desde la versión 6, justo después del Hello el visor dice cómo se llama.
            match read_msg(reader) {
                Ok(Message::Who { name }) => Ok(crate::trust::clean_name(&name).unwrap_or_default()),
                Ok(_) => Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "saludo incompleto: el visor no dijo su nombre",
                )),
                Err(error) => Err(error),
            }
        }
        other => {
            let _ = write_msg(
                writer,
                &Message::Bye {
                    reason: REASON_PROTOCOL,
                },
            );
            let detail = match other {
                Ok(Message::Hello { version, .. }) => {
                    format!("el visor usa la versión {version} del protocolo y esta PC la {PROTOCOL_VERSION}")
                }
                _ => "saludo con versión o rol inesperados".to_string(),
            };
            crate::journal::error(&format!("{OTHER_VERSION} ({detail})"));
            Err(io::Error::new(ErrorKind::InvalidData, OTHER_VERSION))
        }
    }
}

pub fn handshake_view(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<()> {
    write_msg(
        writer,
        &Message::Hello {
            version: PROTOCOL_VERSION,
            role: ROLE_VIEW,
        },
    )?;
    // Quién llama: lo verá la persona frente al anfitrión al pedirle permiso.
    write_msg(
        writer,
        &Message::Who {
            name: crate::trust::my_name(),
        },
    )?;
    // Un anfitrión de otra versión puede contestar un Hello distinto, un Bye o incluso algo
    // que esta versión ya no sabe leer: en todos los casos el mensaje es el mismo.
    match read_msg(reader) {
        Ok(Message::Hello { version, role }) if version == PROTOCOL_VERSION && role == ROLE_HOST => {
            Ok(())
        }
        Ok(Message::Hello { .. }) | Ok(Message::Bye { .. }) => {
            Err(io::Error::new(ErrorKind::ConnectionRefused, OTHER_VERSION))
        }
        Err(error) if error.kind() == ErrorKind::InvalidData => {
            Err(io::Error::new(ErrorKind::ConnectionRefused, OTHER_VERSION))
        }
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::new(
            ErrorKind::InvalidData,
            "respuesta de saludo inválida",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::REASON_OK;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn localhost_handshake_and_bye() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let (mut r, mut w) = open(stream, Role::Host, "clave123").unwrap();
            write_msg(&mut w, &Message::Bye { reason: REASON_OK }).unwrap();
            let reply = read_msg(&mut r).unwrap();
            assert!(matches!(reply, Message::Bye { reason: REASON_OK }));
        });

        let stream = TcpStream::connect(addr).unwrap();
        let (mut r, mut w) = open(stream, Role::View, "clave123").unwrap();
        let bye = read_msg(&mut r).unwrap();
        assert!(matches!(bye, Message::Bye { reason: REASON_OK }));
        write_msg(&mut w, &Message::Bye { reason: REASON_OK }).unwrap();
        server.join().unwrap();
    }

    /// El anfitrión recibe, dentro del canal cifrado, el nombre (saneado) del visor; un visor
    /// que no lo manda no completa el saludo.
    #[test]
    fn the_host_learns_the_viewer_name() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let incoming = accept(stream).unwrap();
            let (_halves, name) = incoming.open_named(b"clave123").unwrap();
            name
        });
        let _view = open(TcpStream::connect(addr).unwrap(), Role::View, "clave123").unwrap();
        assert_eq!(server.join().unwrap(), crate::trust::my_name());

        use std::io::Cursor;
        let mut incoming = Vec::new();
        write_msg(&mut incoming, &Message::Hello { version: PROTOCOL_VERSION, role: ROLE_VIEW }).unwrap();
        write_msg(&mut incoming, &Message::Who { name: " PC\u{202E}-CASA\n".into() }).unwrap();
        let name = handshake_host(&mut Cursor::new(incoming), &mut Vec::new()).unwrap();
        assert_eq!(name, "PC-CASA");
        let mut incoming = Vec::new();
        write_msg(&mut incoming, &Message::Hello { version: PROTOCOL_VERSION, role: ROLE_VIEW }).unwrap();
        write_msg(&mut incoming, &Message::Ping { millis: 0 }).unwrap();
        assert!(handshake_host(&mut Cursor::new(incoming), &mut Vec::new()).is_err());
    }

    /// Un visor de otra versión recibe un mensaje claro, no "se perdió la conexión".
    #[test]
    fn other_version_gives_a_clear_message() {
        use std::io::Cursor;
        // Visor viejo → anfitrión nuevo: el anfitrión rechaza el Hello.
        let mut hello = Vec::new();
        write_msg(&mut hello, &Message::Hello { version: PROTOCOL_VERSION - 1, role: ROLE_VIEW }).unwrap();
        let mut reply = Vec::new();
        let error = handshake_host(&mut Cursor::new(hello), &mut reply).unwrap_err();
        assert_eq!(error.to_string(), OTHER_VERSION);
        assert!(matches!(
            read_msg(&mut Cursor::new(reply)).unwrap(),
            Message::Bye { reason: REASON_PROTOCOL }
        ));
        // Visor nuevo → anfitrión viejo: contesta con su Bye, o con un Hello de otra versión.
        for answer in [
            Message::Bye { reason: REASON_PROTOCOL },
            Message::Hello { version: PROTOCOL_VERSION + 1, role: ROLE_HOST },
        ] {
            let mut incoming = Vec::new();
            write_msg(&mut incoming, &answer).unwrap();
            let error = handshake_view(&mut Cursor::new(incoming), &mut Vec::new()).unwrap_err();
            assert_eq!(error.to_string(), OTHER_VERSION);
        }
    }
}
