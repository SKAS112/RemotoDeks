use std::io::{self, ErrorKind, Read, Write};

/// 3: latidos obligatorios. 4: aviso de "ocupada" y frames de hasta 8192 de lado.
/// 5: video por bloques (solo lo que cambia, BGR sin alfa, XOR contra lo ya enviado).
/// 6: forma del cursor del anfitrión (flecha, manita, redimensionar...).
/// 7: el visor manda su nombre (`Who`) tras el Hello; equipos de confianza y emparejado.
/// 8: aviso de pantalla protegida de Windows (bloqueo, UAC, protector de pantalla).
/// 9: imagen del cursor cuando el programa usa uno propio (juegos, programas de diseño).
pub const PROTOCOL_VERSION: u8 = 9;
pub const ROLE_HOST: u8 = 1;
pub const ROLE_VIEW: u8 = 2;
pub const REASON_OK: u8 = 0;
pub const REASON_PROTOCOL: u8 = 1;
/// La persona frente al anfitrión no aceptó (o no respondió a tiempo).
pub const REASON_REJECTED: u8 = 2;
/// La persona frente al anfitrión pulsó "Terminar sesión" (o dejó de compartir).
pub const REASON_ENDED: u8 = 3;
/// La contraseña era correcta, pero esa PC ya tiene otra sesión abierta.
pub const REASON_BUSY: u8 = 4;
/// Lado máximo de un frame. Pantallas de hasta 8K; más grande no es una pantalla real y una
/// textura así haría fallar la tarjeta gráfica del visor (sospecha de la auditoría).
pub const MAX_FRAME_SIDE: u32 = 8192;

const MSG_HELLO: u8 = 1;
const MSG_FRAME: u8 = 2;
const MSG_INPUT: u8 = 3;
const MSG_PING: u8 = 4;
const MSG_BYE: u8 = 5;
const MSG_MONITORS: u8 = 6;
const MSG_SELECT: u8 = 7;
const MSG_RESUME: u8 = 8;
const MSG_CHAT: u8 = 9;
const MSG_CLIPBOARD: u8 = 10;
const MSG_LOCK: u8 = 12;
const MSG_CLIPBOARD_STATE: u8 = 11;
const MSG_FILE_OFFER: u8 = 13;
const MSG_FILE_ANSWER: u8 = 14;
const MSG_FILE_CHUNK: u8 = 15;
const MSG_FILE_DONE: u8 = 16;
const MSG_FILE_CANCEL: u8 = 17;
const MSG_CURSOR: u8 = 18;
const MSG_SCREEN_STATE: u8 = 19;
const MSG_CURSOR_IMAGE: u8 = 20;
/// Lado máximo de la imagen de un cursor propio (Windows los usa de 32 a 256 píxeles).
pub const MAX_CURSOR_SIDE: u16 = 256;

/// Cursor propio de un programa del anfitrión (no es ninguno de los de Windows): su imagen
/// en RGBA, fila a fila desde arriba, y el punto que hace clic (`hot_x`, `hot_y`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorImage {
    pub width: u16,
    pub height: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub rgba: Vec<u8>,
}

impl CursorImage {
    /// Tamaño, punto de clic y largo de los píxeles coherentes entre sí.
    pub fn is_valid(&self) -> bool {
        (1..=MAX_CURSOR_SIDE).contains(&self.width)
            && (1..=MAX_CURSOR_SIDE).contains(&self.height)
            && self.hot_x < self.width
            && self.hot_y < self.height
            && self.rgba.len() == self.width as usize * self.height as usize * 4
    }
}

/// Forma del cursor en el anfitrión. La captura de pantalla de Windows no incluye el puntero:
/// el visor dibuja el suyo propio con esta forma, como hacen otros escritorios remotos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CursorShape {
    Arrow = 0,
    Text = 1,
    Wait = 2,
    Progress = 3,
    Crosshair = 4,
    Hand = 5,
    Help = 6,
    NotAllowed = 7,
    Move = 8,
    ResizeHorizontal = 9,
    ResizeVertical = 10,
    ResizeNwSe = 11,
    ResizeNeSw = 12,
    UpArrow = 13,
    /// El programa del anfitrión ocultó el puntero (p. ej. al escribir o en un video).
    Hidden = 14,
}

impl CursorShape {
    pub fn from_u8(value: u8) -> Option<Self> {
        use CursorShape::*;
        Some(match value {
            0 => Arrow,
            1 => Text,
            2 => Wait,
            3 => Progress,
            4 => Crosshair,
            5 => Hand,
            6 => Help,
            7 => NotAllowed,
            8 => Move,
            9 => ResizeHorizontal,
            10 => ResizeVertical,
            11 => ResizeNwSe,
            12 => ResizeNeSw,
            13 => UpArrow,
            14 => Hidden,
            _ => return None,
        })
    }
}
// ─── equipos de confianza y "quién llama" (tipos desde 30 para no chocar con otros) ───
const MSG_WHO: u8 = 30;
const MSG_PAIR_REQUEST: u8 = 31;
const MSG_PAIR_GRANT: u8 = 32;
const MSG_PAIR_DENY: u8 = 33;
/// Nombre de un equipo tal como viaja: como mucho 40 caracteres (ver `trust::clean_name`).
pub const MAX_NAME_CHARS: usize = 40;
const MAX_NAME_BYTES: usize = MAX_NAME_CHARS * 4;

/// Texto del portapapeles compartido: como mucho 1 MB (UTF-8).
pub const MAX_CLIPBOARD: usize = 1024 * 1024;
/// Archivo enviado: como mucho 2 GB.
pub const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
/// Nombre de archivo tal como viaja (antes de sanearlo en el anfitrión).
pub const MAX_FILE_NAME: usize = 1024;
/// Trozo de archivo: como mucho 256 KB por mensaje (se envían de 64 KB).
pub const MAX_CHUNK: usize = 256 * 1024;
/// Mensaje de chat: texto plano de una línea, como mucho 500 caracteres.
pub const MAX_CHAT_CHARS: usize = 500;
const MAX_CHAT_BYTES: usize = MAX_CHAT_CHARS * 4;

/// Deja un mensaje de chat como texto plano de una línea: sin caracteres de control ni marcas
/// de dirección (que pueden disfrazar lo que se lee). `None` si queda vacío o es muy largo.
pub fn clean_chat(text: &str) -> Option<String> {
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}'))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() || cleaned.chars().count() > MAX_CHAT_CHARS {
        return None;
    }
    Some(cleaned.to_string())
}

const FLAG_LZ4: u8 = 1;
/// Frame completo: un solo bloque que cubre toda la imagen y reemplaza lo que hubiera.
const FLAG_KEY: u8 = 2;
/// Los datos son XOR contra la imagen que el visor ya tiene.
const FLAG_XOR: u8 = 4;
/// Como mucho un bloque de 64x64 por cada lugar de una pantalla de 8192x8192.
pub const MAX_RECTS: usize = (MAX_FRAME_SIDE as usize / 64) * (MAX_FRAME_SIDE as usize / 64);
const INPUT_MOUSE_MOVE: u8 = 1;
const INPUT_MOUSE_BUTTON: u8 = 2;
const INPUT_KEY: u8 = 3;
const INPUT_WHEEL: u8 = 4;

pub const BUTTON_LEFT: u8 = 1;
pub const BUTTON_RIGHT: u8 = 2;
pub const BUTTON_MIDDLE: u8 = 3;
/// Bit que marca una tecla extendida (flechas, Intro del teclado numérico, Ctrl derecho).
pub const SCAN_EXTENDED: u16 = 0x0100;

/// Tope del mensaje ya comprimido. Un escritorio 4K en BGRA cabe holgado.
pub const MAX_PAYLOAD: usize = 48 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    MouseMove { x: i32, y: i32 },
    MouseButton { button: u8, down: bool },
    Key { scan: u16, down: bool },
    Wheel { delta: i16 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorInfo {
    pub index: u8,
    pub primary: bool,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopFrame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Rectángulo de la imagen, en pixeles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

/// "Copia este rectángulo desde (sx, sy)": un scroll cuesta 12 bytes por tramo, no sus pixeles.
/// Se lee la imagen como estaba antes de la actualización.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveRect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub sx: u16,
    pub sy: u16,
}

/// Lo que viaja por la red: los bloques que cambiaron (ver `delta.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameUpdate {
    pub width: u32,
    pub height: u32,
    /// Frame completo: un único bloque con toda la imagen.
    pub key: bool,
    /// `data` es XOR contra lo que el visor ya tiene.
    pub xor: bool,
    pub rects: Vec<TileRect>,
    /// Copias (scroll), que se aplican antes que `rects`.
    pub moves: Vec<MoveRect>,
    /// BGR de cada bloque, fila por fila, sin comprimir (se comprime al escribir).
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello { version: u8, role: u8 },
    Frame(FrameUpdate),
    Input(Input),
    Ping { millis: u64 },
    Bye { reason: u8 },
    Monitors(Vec<MonitorInfo>),
    SelectMonitor { index: u8 },
    /// Texto copiado en un lado (solo con el portapapeles compartido encendido).
    Clipboard { text: String },
    /// Anfitrión → visor: si el portapapeles compartido está encendido.
    ClipboardState { enabled: bool },
    /// Visor → anfitrión: quiere enviar un archivo.
    FileOffer { id: u32, size: u64, name: String },
    /// Anfitrión → visor: la persona aceptó o rechazó.
    FileAnswer { id: u32, accept: bool },
    FileChunk { id: u32, offset: u64, data: Vec<u8> },
    /// Fin del archivo, con su SHA-256 para comprobar que llegó entero e igual.
    FileDone { id: u32, sha256: [u8; 32] },
    /// Cualquiera de los dos lados corta la transferencia.
    FileCancel { id: u32 },
    /// Anfitrión → visor, dentro del canal cifrado: secreto de un solo uso para reanudar ESTA
    /// sesión si se corta la conexión (ver `host::issue_resume`).
    Resume { token: [u8; 32] },
    /// Mensaje rápido entre las dos personas.
    Chat { text: String },
    /// Visor → anfitrión: bloquear la PC (como Win+L).
    Lock,
    /// Anfitrión → visor: el cursor cambió de forma.
    Cursor { shape: CursorShape },
    /// Anfitrión → visor: el cursor es uno propio del programa; el visor dibuja esta imagen
    /// hasta que llegue otro `Cursor` o `CursorImage`.
    CursorImage(CursorImage),
    /// Anfitrión → visor: Windows está en una pantalla protegida (bloqueo, permiso de
    /// administrador, protector de pantalla seguro): no se puede ver ni controlar.
    ScreenState { protected: bool },
    // ─── equipos de confianza y "quién llama" ───
    /// Visor → anfitrión, justo después del Hello y dentro del canal cifrado: cómo se llama
    /// quien llama. Lo dice el visor: solo cuenta como verificado si entró como equipo de
    /// confianza.
    Who { name: String },
    /// Visor → anfitrión: "Recordar esta PC". Solo dentro de una sesión ya aceptada; la
    /// persona frente al anfitrión decide.
    PairRequest,
    /// Anfitrión → visor: aceptado. `secret` es el secreto de este equipo para el saludo de
    /// confianza (`secure::Kind::Trusted`); viaja solo dentro del canal cifrado.
    PairGrant { device: [u8; 16], secret: [u8; 32], unattended: bool, host_name: String },
    /// Anfitrión → visor: no se recuerda (rechazado, sin respuesta o no permitido).
    PairDeny,
}

impl Message {
    /// Mensajes que solo tienen sentido dentro de una sesión ya aceptada. Si un visor los manda
    /// mientras todavía se pregunta en pantalla, la sesión se rechaza (como con el teclado).
    pub fn needs_consent(&self) -> bool {
        matches!(
            self,
            Message::Input(_)
                | Message::Clipboard { .. }
                | Message::FileOffer { .. }
                | Message::FileChunk { .. }
                | Message::FileDone { .. }
                | Message::Chat { .. }
                | Message::Lock
                | Message::PairRequest
        )
    }
}

pub fn write_msg(writer: &mut impl Write, msg: &Message) -> io::Result<()> {
    write_msg_counted(writer, msg).map(|_| ())
}

/// Como `write_msg`, y devuelve cuántos bytes salieron (para medir el video).
pub fn write_msg_counted(writer: &mut impl Write, msg: &Message) -> io::Result<usize> {
    let body = encode_body(msg)?;
    if body.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "el mensaje supera el tamaño máximo",
        ));
    }
    // Un solo write: el canal cifrado sella cada write como un registro.
    let mut packet = Vec::with_capacity(4 + body.len());
    packet.extend_from_slice(&(body.len() as u32).to_le_bytes());
    packet.extend_from_slice(&body);
    writer.write_all(&packet)?;
    Ok(packet.len())
}

pub fn read_msg(reader: &mut impl Read) -> io::Result<Message> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "tamaño de mensaje inválido",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    decode_body(&body)
}

fn encode_body(msg: &Message) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    match msg {
        Message::Hello { version, role } => {
            body.push(MSG_HELLO);
            body.push(*version);
            body.push(*role);
        }
        Message::Frame(update) => {
            check_update(update)?;
            let compressed = lz4_flex::block::compress(&update.data);
            body.push(MSG_FRAME);
            body.extend_from_slice(&update.width.to_le_bytes());
            body.extend_from_slice(&update.height.to_le_bytes());
            let mut flags = FLAG_LZ4;
            if update.key {
                flags |= FLAG_KEY;
            }
            if update.xor {
                flags |= FLAG_XOR;
            }
            body.push(flags);
            body.extend_from_slice(&(update.rects.len() as u32).to_le_bytes());
            for r in &update.rects {
                for v in [r.x, r.y, r.w, r.h] {
                    body.extend_from_slice(&v.to_le_bytes());
                }
            }
            body.extend_from_slice(&(update.moves.len() as u32).to_le_bytes());
            for m in &update.moves {
                for v in [m.x, m.y, m.w, m.h, m.sx, m.sy] {
                    body.extend_from_slice(&v.to_le_bytes());
                }
            }
            body.extend_from_slice(&(update.data.len() as u32).to_le_bytes());
            body.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            body.extend_from_slice(&compressed);
        }
        Message::Input(input) => {
            body.push(MSG_INPUT);
            match input {
                Input::MouseMove { x, y } => {
                    body.push(INPUT_MOUSE_MOVE);
                    body.extend_from_slice(&x.to_le_bytes());
                    body.extend_from_slice(&y.to_le_bytes());
                }
                Input::MouseButton { button, down } => {
                    body.push(INPUT_MOUSE_BUTTON);
                    body.push(*button);
                    body.push(u8::from(*down));
                }
                Input::Key { scan, down } => {
                    body.push(INPUT_KEY);
                    body.extend_from_slice(&scan.to_le_bytes());
                    body.push(u8::from(*down));
                }
                Input::Wheel { delta } => {
                    body.push(INPUT_WHEEL);
                    body.extend_from_slice(&delta.to_le_bytes());
                }
            }
        }
        Message::Ping { millis } => {
            body.push(MSG_PING);
            body.extend_from_slice(&millis.to_le_bytes());
        }
        Message::Bye { reason } => {
            body.push(MSG_BYE);
            body.push(*reason);
        }
        Message::Monitors(monitors) => {
            body.push(MSG_MONITORS);
            let count = monitors.len().min(16) as u8;
            body.push(count);
            for monitor in monitors.iter().take(count as usize) {
                body.push(monitor.index);
                body.push(u8::from(monitor.primary));
                body.extend_from_slice(&monitor.x.to_le_bytes());
                body.extend_from_slice(&monitor.y.to_le_bytes());
                body.extend_from_slice(&monitor.width.to_le_bytes());
                body.extend_from_slice(&monitor.height.to_le_bytes());
            }
        }
        Message::SelectMonitor { index } => {
            body.push(MSG_SELECT);
            body.push(*index);
        }
        Message::Clipboard { text } => {
            body.push(MSG_CLIPBOARD);
            put_str(&mut body, text, MAX_CLIPBOARD)?;
        }
        Message::ClipboardState { enabled } => {
            body.push(MSG_CLIPBOARD_STATE);
            body.push(u8::from(*enabled));
        }
        Message::FileOffer { id, size, name } => {
            if *size > MAX_FILE {
                return Err(invalid("el archivo supera el tamaño máximo"));
            }
            body.push(MSG_FILE_OFFER);
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(&size.to_le_bytes());
            put_str(&mut body, name, MAX_FILE_NAME)?;
        }
        Message::FileAnswer { id, accept } => {
            body.push(MSG_FILE_ANSWER);
            body.extend_from_slice(&id.to_le_bytes());
            body.push(u8::from(*accept));
        }
        Message::FileChunk { id, offset, data } => {
            if data.is_empty() || data.len() > MAX_CHUNK {
                return Err(invalid("trozo de archivo de tamaño inválido"));
            }
            body.push(MSG_FILE_CHUNK);
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(data);
        }
        Message::FileDone { id, sha256 } => {
            body.push(MSG_FILE_DONE);
            body.extend_from_slice(&id.to_le_bytes());
            body.extend_from_slice(sha256);
        }
        Message::FileCancel { id } => {
            body.push(MSG_FILE_CANCEL);
            body.extend_from_slice(&id.to_le_bytes());
        }
        Message::Resume { token } => {
            body.push(MSG_RESUME);
            body.extend_from_slice(token);
        }
        Message::Chat { text } => {
            if text.chars().count() > MAX_CHAT_CHARS {
                return Err(invalid("mensaje de chat demasiado largo"));
            }
            body.push(MSG_CHAT);
            put_str(&mut body, text, MAX_CHAT_BYTES)?;
        }
        Message::Lock => body.push(MSG_LOCK),
        Message::Cursor { shape } => {
            body.push(MSG_CURSOR);
            body.push(*shape as u8);
        }
        Message::CursorImage(image) => {
            if !image.is_valid() {
                return Err(invalid("imagen de cursor inválida"));
            }
            body.push(MSG_CURSOR_IMAGE);
            for value in [image.width, image.height, image.hot_x, image.hot_y] {
                body.extend_from_slice(&value.to_le_bytes());
            }
            let compressed = lz4_flex::block::compress(&image.rgba);
            body.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            body.extend_from_slice(&compressed);
        }
        Message::ScreenState { protected } => {
            body.push(MSG_SCREEN_STATE);
            body.push(u8::from(*protected));
        }
        // ─── equipos de confianza y "quién llama" ───
        Message::Who { name } => {
            if name.chars().count() > MAX_NAME_CHARS {
                return Err(invalid("nombre de equipo demasiado largo"));
            }
            body.push(MSG_WHO);
            put_str(&mut body, name, MAX_NAME_BYTES)?;
        }
        Message::PairRequest => body.push(MSG_PAIR_REQUEST),
        Message::PairGrant { device, secret, unattended, host_name } => {
            if host_name.chars().count() > MAX_NAME_CHARS {
                return Err(invalid("nombre de equipo demasiado largo"));
            }
            body.push(MSG_PAIR_GRANT);
            body.extend_from_slice(device);
            body.extend_from_slice(secret);
            body.push(u8::from(*unattended));
            put_str(&mut body, host_name, MAX_NAME_BYTES)?;
        }
        Message::PairDeny => body.push(MSG_PAIR_DENY),
    }
    Ok(body)
}

fn put_str(body: &mut Vec<u8>, text: &str, max: usize) -> io::Result<()> {
    if text.len() > max {
        return Err(invalid("texto demasiado largo"));
    }
    body.extend_from_slice(&(text.len() as u32).to_le_bytes());
    body.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Texto UTF-8 con su largo delante, como mucho `max` bytes. El largo se revisa ANTES de
/// copiar nada, y `take_bytes` comprueba que esos bytes de verdad estén en el mensaje.
fn take_str(data: &[u8], i: &mut usize, max: usize) -> io::Result<String> {
    let len = take_u32(data, i)? as usize;
    if len > max {
        return Err(invalid("texto demasiado largo"));
    }
    let bytes = take_bytes(data, i, len)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| invalid("texto que no es UTF-8"))
}

/// El mensaje tiene que acabar justo donde acaba su último campo.
fn finish(body: &[u8], i: usize, msg: Message) -> io::Result<Message> {
    if i != body.len() {
        return Err(invalid("sobran bytes al final del mensaje"));
    }
    Ok(msg)
}

fn decode_body(body: &[u8]) -> io::Result<Message> {
    if body.is_empty() {
        return Err(incomplete());
    }
    let mut i = 0;
    let kind = body[0];
    i += 1;
    match kind {
        MSG_HELLO => Ok(Message::Hello {
            version: take_u8(body, &mut i)?,
            role: take_u8(body, &mut i)?,
        }),
        MSG_FRAME => {
            let width = take_u32(body, &mut i)?;
            let height = take_u32(body, &mut i)?;
            let flags = take_u8(body, &mut i)?;
            if flags & FLAG_LZ4 == 0 {
                return Err(invalid("el frame no viene comprimido"));
            }
            let count = take_u32(body, &mut i)? as usize;
            if count > MAX_RECTS {
                return Err(invalid("cantidad de bloques fuera de rango"));
            }
            // Las cabeceras tienen que estar de verdad en el mensaje antes de reservar nada.
            let headers = take_bytes(body, &mut i, count * 8)?;
            let u16_at = |c: &[u8], k: usize| u16::from_le_bytes([c[2 * k], c[2 * k + 1]]);
            let rects: Vec<TileRect> = headers
                .chunks_exact(8)
                .map(|c| TileRect {
                    x: u16_at(c, 0),
                    y: u16_at(c, 1),
                    w: u16_at(c, 2),
                    h: u16_at(c, 3),
                })
                .collect();
            let move_count = take_u32(body, &mut i)? as usize;
            if move_count > MAX_RECTS {
                return Err(invalid("cantidad de copias fuera de rango"));
            }
            let headers = take_bytes(body, &mut i, move_count * 12)?;
            let moves: Vec<MoveRect> = headers
                .chunks_exact(12)
                .map(|c| MoveRect {
                    x: u16_at(c, 0),
                    y: u16_at(c, 1),
                    w: u16_at(c, 2),
                    h: u16_at(c, 3),
                    sx: u16_at(c, 4),
                    sy: u16_at(c, 5),
                })
                .collect();
            let raw_len = take_u32(body, &mut i)? as usize;
            let comp_len = take_u32(body, &mut i)? as usize;
            let compressed = take_bytes(body, &mut i, comp_len)?;
            if i != body.len() {
                return Err(invalid("sobran bytes al final del frame"));
            }
            let mut update = FrameUpdate {
                width,
                height,
                key: flags & FLAG_KEY != 0,
                xor: flags & FLAG_XOR != 0,
                rects,
                moves,
                data: Vec::new(),
            };
            // Tamaños, bloques dentro de la imagen y largo de los datos: todo antes de
            // descomprimir, para no reservar memoria por lo que diga el otro lado.
            if check_geometry(&update)? != raw_len {
                return Err(invalid(
                    "el frame declara un tamaño que no coincide con sus bloques",
                ));
            }
            update.data = lz4_flex::block::decompress(compressed, raw_len)
                .map_err(|_| invalid("no pude descomprimir el frame"))?;
            if update.data.len() != raw_len {
                return Err(invalid("la imagen descomprimida no tiene el tamaño esperado"));
            }
            Ok(Message::Frame(update))
        }
        MSG_INPUT => match take_u8(body, &mut i)? {
            INPUT_MOUSE_MOVE => Ok(Message::Input(Input::MouseMove {
                x: take_i32(body, &mut i)?,
                y: take_i32(body, &mut i)?,
            })),
            INPUT_MOUSE_BUTTON => Ok(Message::Input(Input::MouseButton {
                button: take_u8(body, &mut i)?,
                down: take_u8(body, &mut i)? != 0,
            })),
            INPUT_KEY => Ok(Message::Input(Input::Key {
                scan: take_u16(body, &mut i)?,
                down: take_u8(body, &mut i)? != 0,
            })),
            INPUT_WHEEL => Ok(Message::Input(Input::Wheel {
                delta: take_i16(body, &mut i)?,
            })),
            _ => Err(io::Error::new(
                ErrorKind::InvalidData,
                "evento de entrada desconocido",
            )),
        },
        MSG_PING => Ok(Message::Ping {
            millis: take_u64(body, &mut i)?,
        }),
        MSG_BYE => Ok(Message::Bye {
            reason: take_u8(body, &mut i)?,
        }),
        MSG_MONITORS => {
            let count = take_u8(body, &mut i)? as usize;
            if count > 16 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "demasiados monitores",
                ));
            }
            let mut monitors = Vec::with_capacity(count);
            for _ in 0..count {
                monitors.push(MonitorInfo {
                    index: take_u8(body, &mut i)?,
                    primary: take_u8(body, &mut i)? != 0,
                    x: take_i32(body, &mut i)?,
                    y: take_i32(body, &mut i)?,
                    width: take_u32(body, &mut i)?,
                    height: take_u32(body, &mut i)?,
                });
            }
            Ok(Message::Monitors(monitors))
        }
        MSG_SELECT => Ok(Message::SelectMonitor {
            index: take_u8(body, &mut i)?,
        }),
        MSG_CLIPBOARD => {
            let text = take_str(body, &mut i, MAX_CLIPBOARD)?;
            finish(body, i, Message::Clipboard { text })
        }
        MSG_CLIPBOARD_STATE => {
            let enabled = take_u8(body, &mut i)? != 0;
            finish(body, i, Message::ClipboardState { enabled })
        }
        MSG_FILE_OFFER => {
            let id = take_u32(body, &mut i)?;
            let size = take_u64(body, &mut i)?;
            if size > MAX_FILE {
                return Err(invalid("el archivo supera el tamaño máximo"));
            }
            let name = take_str(body, &mut i, MAX_FILE_NAME)?;
            finish(body, i, Message::FileOffer { id, size, name })
        }
        MSG_FILE_ANSWER => {
            let id = take_u32(body, &mut i)?;
            let accept = take_u8(body, &mut i)? != 0;
            finish(body, i, Message::FileAnswer { id, accept })
        }
        MSG_FILE_CHUNK => {
            let id = take_u32(body, &mut i)?;
            let offset = take_u64(body, &mut i)?;
            let len = take_u32(body, &mut i)? as usize;
            if len == 0 || len > MAX_CHUNK {
                return Err(invalid("trozo de archivo de tamaño inválido"));
            }
            let data = take_bytes(body, &mut i, len)?.to_vec();
            finish(body, i, Message::FileChunk { id, offset, data })
        }
        MSG_FILE_DONE => {
            let id = take_u32(body, &mut i)?;
            let sha256 = take_bytes(body, &mut i, 32)?.try_into().unwrap();
            finish(body, i, Message::FileDone { id, sha256 })
        }
        MSG_FILE_CANCEL => {
            let id = take_u32(body, &mut i)?;
            finish(body, i, Message::FileCancel { id })
        }
        MSG_RESUME => {
            let token = take_bytes(body, &mut i, 32)?.try_into().unwrap();
            finish(body, i, Message::Resume { token })
        }
        MSG_CHAT => {
            let text = take_str(body, &mut i, MAX_CHAT_BYTES)?;
            if text.chars().count() > MAX_CHAT_CHARS {
                return Err(invalid("mensaje de chat demasiado largo"));
            }
            finish(body, i, Message::Chat { text })
        }
        MSG_LOCK => finish(body, i, Message::Lock),
        MSG_CURSOR => {
            let shape = CursorShape::from_u8(take_u8(body, &mut i)?)
                .ok_or_else(|| invalid("forma de cursor desconocida"))?;
            finish(body, i, Message::Cursor { shape })
        }
        MSG_CURSOR_IMAGE => {
            let width = take_u16(body, &mut i)?;
            let height = take_u16(body, &mut i)?;
            let hot_x = take_u16(body, &mut i)?;
            let hot_y = take_u16(body, &mut i)?;
            let comp_len = take_u32(body, &mut i)? as usize;
            let compressed = take_bytes(body, &mut i, comp_len)?;
            // Tamaño revisado ANTES de reservar y descomprimir: como mucho 256 x 256 x 4 = 256 KB.
            let side = 1..=MAX_CURSOR_SIDE;
            if !side.contains(&width) || !side.contains(&height) || hot_x >= width || hot_y >= height {
                return Err(invalid("imagen de cursor inválida"));
            }
            let raw_len = width as usize * height as usize * 4;
            let mut image = CursorImage { width, height, hot_x, hot_y, rgba: vec![0; raw_len] };
            let written = lz4_flex::block::decompress_into(compressed, &mut image.rgba)
                .map_err(|_| invalid("no pude descomprimir la imagen del cursor"))?;
            if written != raw_len {
                return Err(invalid("la imagen del cursor no tiene el tamaño esperado"));
            }
            finish(body, i, Message::CursorImage(image))
        }
        MSG_SCREEN_STATE => {
            let protected = match take_u8(body, &mut i)? {
                0 => false,
                1 => true,
                _ => return Err(invalid("estado de pantalla desconocido")),
            };
            finish(body, i, Message::ScreenState { protected })
        }
        // ─── equipos de confianza y "quién llama" ───
        MSG_WHO => {
            let name = take_str(body, &mut i, MAX_NAME_BYTES)?;
            if name.chars().count() > MAX_NAME_CHARS {
                return Err(invalid("nombre de equipo demasiado largo"));
            }
            finish(body, i, Message::Who { name })
        }
        MSG_PAIR_REQUEST => finish(body, i, Message::PairRequest),
        MSG_PAIR_GRANT => {
            let device = take_bytes(body, &mut i, 16)?.try_into().unwrap();
            let secret = take_bytes(body, &mut i, 32)?.try_into().unwrap();
            let unattended = take_u8(body, &mut i)? != 0;
            let host_name = take_str(body, &mut i, MAX_NAME_BYTES)?;
            if host_name.chars().count() > MAX_NAME_CHARS {
                return Err(invalid("nombre de equipo demasiado largo"));
            }
            finish(body, i, Message::PairGrant { device, secret, unattended, host_name })
        }
        MSG_PAIR_DENY => finish(body, i, Message::PairDeny),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "tipo de mensaje desconocido",
        )),
    }
}

fn pixel_len(width: u32, height: u32) -> io::Result<usize> {
    if width > MAX_FRAME_SIDE || height > MAX_FRAME_SIDE {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "frame más grande que cualquier pantalla",
        ));
    }
    let len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "dimensiones inválidas"))?;
    if len == 0 || len > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "dimensiones de frame fuera de rango",
        ));
    }
    Ok(len)
}

/// Valida un frame por bloques. Devuelve cuántos bytes de BGR le corresponden.
fn check_geometry(update: &FrameUpdate) -> io::Result<usize> {
    pixel_len(update.width, update.height)?;
    if update.rects.len() > MAX_RECTS || update.moves.len() > MAX_RECTS {
        return Err(invalid("cantidad de bloques fuera de rango"));
    }
    if update.rects.is_empty() && update.moves.is_empty() {
        return Err(invalid("un frame sin bloques"));
    }
    if update.key {
        let full = TileRect {
            x: 0,
            y: 0,
            w: update.width as u16,
            h: update.height as u16,
        };
        if update.xor
            || update.rects.len() != 1
            || update.rects[0] != full
            || !update.moves.is_empty()
        {
            return Err(invalid(
                "un frame completo debe ser un solo bloque con toda la imagen",
            ));
        }
    }
    let area = update.width as usize * update.height as usize;
    let inside = |x: u16, y: u16, w: u16, h: u16| {
        w != 0
            && h != 0
            && x as u32 + w as u32 <= update.width
            && y as u32 + h as u32 <= update.height
    };
    let mut copied = 0usize;
    for m in &update.moves {
        if !inside(m.x, m.y, m.w, m.h) || !inside(m.sx, m.sy, m.w, m.h) {
            return Err(invalid("una copia cae fuera de la imagen"));
        }
        copied += m.w as usize * m.h as usize;
        if copied > area {
            return Err(invalid("las copias suman más que la imagen"));
        }
    }
    let mut pixels = 0usize;
    for r in &update.rects {
        let right = r.x as u32 + r.w as u32;
        let bottom = r.y as u32 + r.h as u32;
        if r.w == 0 || r.h == 0 || right > update.width || bottom > update.height {
            return Err(invalid("un bloque cae fuera de la imagen"));
        }
        pixels += r.w as usize * r.h as usize;
        // Bloques repetidos o encimados no pueden sumar más que la imagen entera.
        if pixels > area {
            return Err(invalid("los bloques suman más que la imagen"));
        }
    }
    Ok(pixels * 3)
}

fn check_update(update: &FrameUpdate) -> io::Result<()> {
    if check_geometry(update)? != update.data.len() {
        return Err(invalid("el frame no coincide con sus bloques"));
    }
    Ok(())
}

fn invalid(text: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, text.to_string())
}

fn incomplete() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "mensaje incompleto")
}

fn take_u8(data: &[u8], i: &mut usize) -> io::Result<u8> {
    if *i >= data.len() {
        return Err(incomplete());
    }
    let v = data[*i];
    *i += 1;
    Ok(v)
}

fn take_bytes<'a>(data: &'a [u8], i: &mut usize, len: usize) -> io::Result<&'a [u8]> {
    let end = i.checked_add(len).ok_or_else(incomplete)?;
    if end > data.len() {
        return Err(incomplete());
    }
    let slice = &data[*i..end];
    *i = end;
    Ok(slice)
}

fn take_u16(data: &[u8], i: &mut usize) -> io::Result<u16> {
    let b = take_bytes(data, i, 2)?;
    Ok(u16::from_le_bytes(b.try_into().unwrap()))
}

fn take_i16(data: &[u8], i: &mut usize) -> io::Result<i16> {
    Ok(take_u16(data, i)? as i16)
}

fn take_u32(data: &[u8], i: &mut usize) -> io::Result<u32> {
    let b = take_bytes(data, i, 4)?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn take_i32(data: &[u8], i: &mut usize) -> io::Result<i32> {
    Ok(take_u32(data, i)? as i32)
}

fn take_u64(data: &[u8], i: &mut usize) -> io::Result<u64> {
    let b = take_bytes(data, i, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn roundtrip(msg: &Message) -> Message {
        let mut buf = Vec::new();
        write_msg(&mut buf, msg).unwrap();
        read_msg(&mut Cursor::new(buf)).unwrap()
    }

    /// El aviso de pantalla protegida viaja; un valor raro o bytes de más son un error.
    #[test]
    fn screen_state_roundtrip_and_limits() {
        for protected in [false, true] {
            let msg = Message::ScreenState { protected };
            assert_eq!(roundtrip(&msg), msg);
        }
        for body in [vec![MSG_SCREEN_STATE, 2], vec![MSG_SCREEN_STATE, 1, 0], vec![MSG_SCREEN_STATE]] {
            let mut buf = (body.len() as u32).to_le_bytes().to_vec();
            buf.extend_from_slice(&body);
            assert!(read_msg(&mut Cursor::new(buf)).is_err(), "aceptó {body:?}");
        }
    }

    /// La imagen de un cursor propio viaja entera; tamaños imposibles, un punto de clic fuera
    /// de la imagen o datos que no cuadran son un error (sin reservar memoria por ellos).
    #[test]
    fn cursor_image_roundtrip_and_limits() {
        let pixels = |w: u16, h: u16| -> Vec<u8> {
            (0..w as usize * h as usize * 4).map(|n| (n * 7 % 251) as u8).collect()
        };
        for (w, h, hx, hy) in [(32, 32, 0, 0), (48, 40, 47, 39), (256, 256, 128, 3), (1, 1, 0, 0)] {
            let msg = Message::CursorImage(CursorImage {
                width: w,
                height: h,
                hot_x: hx,
                hot_y: hy,
                rgba: pixels(w, h),
            });
            assert_eq!(roundtrip(&msg), msg);
        }
        // Al escribir: tamaños o punto de clic imposibles no salen.
        for (w, h, hx, hy, len) in [
            (0u16, 32u16, 0u16, 0u16, 0usize),
            (257, 1, 0, 0, 257 * 4),
            (32, 32, 32, 0, 32 * 32 * 4),
            (32, 32, 0, 0, 10),
        ] {
            let msg = Message::CursorImage(CursorImage {
                width: w,
                height: h,
                hot_x: hx,
                hot_y: hy,
                rgba: vec![0; len],
            });
            assert!(write_msg(&mut Vec::new(), &msg).is_err(), "salió {w}x{h}");
        }
        // Al leer: un anfitrión que declara 4000x4000 se rechaza antes de descomprimir.
        let mut body = vec![MSG_CURSOR_IMAGE];
        for value in [4000u16, 4000, 0, 0] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&0u32.to_le_bytes());
        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&body);
        assert!(read_msg(&mut Cursor::new(buf)).is_err());
        // Datos comprimidos que dan menos píxeles de los declarados: error.
        let short = lz4_flex::block::compress(&[0u8; 16]);
        let mut body = vec![MSG_CURSOR_IMAGE];
        for value in [32u16, 32, 0, 0] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&(short.len() as u32).to_le_bytes());
        body.extend_from_slice(&short);
        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&body);
        assert!(read_msg(&mut Cursor::new(buf)).is_err());
    }

    /// Todas las formas del cursor viajan; una forma desconocida o bytes de más son un error.
    #[test]
    fn cursor_shape_roundtrip_and_limits() {
        for value in 0..=u8::MAX {
            match CursorShape::from_u8(value) {
                Some(shape) => {
                    assert_eq!(shape as u8, value);
                    let msg = Message::Cursor { shape };
                    assert_eq!(roundtrip(&msg), msg);
                }
                None => {
                    let mut buf = Vec::new();
                    let body = [MSG_CURSOR, value];
                    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&body);
                    assert!(read_msg(&mut Cursor::new(buf)).is_err(), "forma {value} aceptada");
                }
            }
        }
        let body = [MSG_CURSOR, 0, 0];
        let mut buf = (body.len() as u32).to_le_bytes().to_vec();
        buf.extend_from_slice(&body);
        assert!(read_msg(&mut Cursor::new(buf)).is_err(), "aceptó bytes de más");
    }

    #[test]
    fn hello_ping_bye_and_input_roundtrip() {
        assert_eq!(
            roundtrip(&Message::Hello {
                version: PROTOCOL_VERSION,
                role: ROLE_VIEW,
            }),
            Message::Hello {
                version: PROTOCOL_VERSION,
                role: ROLE_VIEW,
            }
        );
        assert_eq!(
            roundtrip(&Message::Ping { millis: 42 }),
            Message::Ping { millis: 42 }
        );
        assert_eq!(
            roundtrip(&Message::Bye { reason: REASON_OK }),
            Message::Bye { reason: REASON_OK }
        );
        assert_eq!(
            roundtrip(&Message::Input(Input::MouseMove { x: 10, y: -3 })),
            Message::Input(Input::MouseMove { x: 10, y: -3 })
        );
        assert_eq!(
            roundtrip(&Message::Input(Input::MouseButton {
                button: 1,
                down: true,
            })),
            Message::Input(Input::MouseButton {
                button: 1,
                down: true,
            })
        );
        assert_eq!(
            roundtrip(&Message::Input(Input::Key {
                scan: 0x1E,
                down: false,
            })),
            Message::Input(Input::Key {
                scan: 0x1E,
                down: false,
            })
        );
        assert_eq!(
            roundtrip(&Message::Input(Input::Wheel { delta: -120 })),
            Message::Input(Input::Wheel { delta: -120 })
        );
        assert_eq!(
            roundtrip(&Message::Monitors(vec![
                MonitorInfo {
                    index: 0,
                    primary: true,
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                },
                MonitorInfo {
                    index: 1,
                    primary: false,
                    x: 1920,
                    y: 0,
                    width: 1280,
                    height: 720,
                },
            ])),
            Message::Monitors(vec![
                MonitorInfo {
                    index: 0,
                    primary: true,
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                },
                MonitorInfo {
                    index: 1,
                    primary: false,
                    x: 1920,
                    y: 0,
                    width: 1280,
                    height: 720,
                },
            ])
        );
        assert_eq!(
            roundtrip(&Message::SelectMonitor { index: 1 }),
            Message::SelectMonitor { index: 1 }
        );
    }

    fn key(width: u32, height: u32) -> FrameUpdate {
        FrameUpdate {
            width,
            height,
            key: true,
            xor: false,
            rects: vec![TileRect { x: 0, y: 0, w: width as u16, h: height as u16 }],
            moves: vec![],
            data: (0..width * height * 3).map(|v| v as u8).collect(),
        }
    }

    #[test]
    fn frame_roundtrip_keeps_blocks() {
        let msg = Message::Frame(key(2, 2));
        assert_eq!(roundtrip(&msg), msg);
        let delta = Message::Frame(FrameUpdate {
            width: 100,
            height: 80,
            key: false,
            xor: true,
            rects: vec![
                TileRect { x: 0, y: 0, w: 3, h: 2 },
                TileRect { x: 64, y: 64, w: 36, h: 16 },
            ],
            moves: vec![MoveRect { x: 0, y: 10, w: 100, h: 50, sx: 0, sy: 20 }],
            data: vec![5; (3 * 2 + 36 * 16) * 3],
        });
        assert_eq!(roundtrip(&delta), delta);
    }

    /// Escribe un frame a mano, sin las comprobaciones de `write_msg`, como haría un atacante.
    fn forged(width: u32, height: u32, flags: u8, rects: &[[u16; 4]], raw_len: u32, data: &[u8]) -> Vec<u8> {
        forged_moves(width, height, flags, rects, &[], raw_len, data)
    }

    fn forged_moves(
        width: u32,
        height: u32,
        flags: u8,
        rects: &[[u16; 4]],
        moves: &[[u16; 6]],
        raw_len: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let compressed = lz4_flex::block::compress(data);
        let mut body = vec![MSG_FRAME];
        body.extend_from_slice(&width.to_le_bytes());
        body.extend_from_slice(&height.to_le_bytes());
        body.push(flags);
        body.extend_from_slice(&(rects.len() as u32).to_le_bytes());
        for r in rects {
            for v in r {
                body.extend_from_slice(&v.to_le_bytes());
            }
        }
        body.extend_from_slice(&(moves.len() as u32).to_le_bytes());
        for m in moves {
            for v in m {
                body.extend_from_slice(&v.to_le_bytes());
            }
        }
        body.extend_from_slice(&raw_len.to_le_bytes());
        body.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        body.extend_from_slice(&compressed);
        let mut packet = (body.len() as u32).to_le_bytes().to_vec();
        packet.extend_from_slice(&body);
        packet
    }

    #[test]
    fn forged_frames_are_rejected_without_panicking() {
        let ok = forged(100, 80, FLAG_LZ4 | FLAG_XOR, &[[0, 0, 4, 4]], 48, &[1; 48]);
        assert!(read_msg(&mut Cursor::new(ok)).is_ok());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("bloque fuera", forged(100, 80, FLAG_LZ4, &[[98, 0, 4, 4]], 48, &[1; 48])),
            ("bloque vacío", forged(100, 80, FLAG_LZ4, &[[0, 0, 0, 4]], 0, &[])),
            ("largo falso", forged(100, 80, FLAG_LZ4, &[[0, 0, 4, 4]], 4_000_000, &[1; 48])),
            ("datos de menos", forged(100, 80, FLAG_LZ4, &[[0, 0, 4, 4]], 48, &[1; 20])),
            ("sin LZ4", forged(100, 80, 0, &[[0, 0, 4, 4]], 48, &[1; 48])),
            ("lado enorme", forged(9000, 10, FLAG_LZ4, &[[0, 0, 4, 4]], 48, &[1; 48])),
            ("área enorme", forged(8192, 8192, FLAG_LZ4, &[[0, 0, 4, 4]], 48, &[1; 48])),
            ("completo parcial", forged(100, 80, FLAG_LZ4 | FLAG_KEY, &[[0, 0, 4, 4]], 48, &[1; 48])),
            ("completo XOR", forged(2, 2, FLAG_LZ4 | FLAG_KEY | FLAG_XOR, &[[0, 0, 2, 2]], 12, &[1; 12])),
            ("sin bloques", forged(100, 80, FLAG_LZ4, &[], 0, &[])),
            (
                "bloques repetidos",
                forged(8, 8, FLAG_LZ4, &[[0, 0, 8, 8], [0, 0, 8, 8]], 384, &[1; 384]),
            ),
            (
                "copia desde fuera",
                forged_moves(100, 80, FLAG_LZ4, &[], &[[0, 0, 10, 10, 0, 75]], 0, &[]),
            ),
            (
                "copia hacia fuera",
                forged_moves(100, 80, FLAG_LZ4, &[], &[[95, 0, 10, 10, 0, 0]], 0, &[]),
            ),
            (
                "completo con copia",
                forged_moves(2, 2, FLAG_LZ4 | FLAG_KEY, &[[0, 0, 2, 2]], &[[0, 0, 1, 1, 1, 1]], 12, &[1; 12]),
            ),
        ];
        let scroll = forged_moves(100, 80, FLAG_LZ4, &[], &[[0, 0, 100, 60, 0, 20]], 0, &[]);
        assert!(read_msg(&mut Cursor::new(scroll)).is_ok(), "un scroll puro es válido");
        for (what, packet) in cases {
            let result = read_msg(&mut Cursor::new(packet));
            assert!(result.is_err(), "{what}: debió rechazarse");
        }
        // Una cantidad de bloques absurda se rechaza antes de mirar nada más.
        let mut body = vec![MSG_FRAME];
        body.extend_from_slice(&100u32.to_le_bytes());
        body.extend_from_slice(&80u32.to_le_bytes());
        body.push(FLAG_LZ4);
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        let mut packet = (body.len() as u32).to_le_bytes().to_vec();
        packet.extend_from_slice(&body);
        assert!(read_msg(&mut Cursor::new(packet)).is_err());
        // Y `write_msg` tampoco deja salir un frame incoherente.
        let mut bad = key(4, 4);
        bad.data.pop();
        assert!(write_msg(&mut Vec::new(), &Message::Frame(bad)).is_err());
    }

    fn packet(body: &[u8]) -> Cursor<Vec<u8>> {
        let mut p = (body.len() as u32).to_le_bytes().to_vec();
        p.extend_from_slice(body);
        Cursor::new(p)
    }

    #[test]
    fn clipboard_and_file_messages_roundtrip() {
        for msg in [
            Message::Clipboard { text: "hola ñandú € 😀".into() },
            Message::ClipboardState { enabled: true },
            Message::FileOffer { id: 7, size: MAX_FILE, name: "informe final.xlsx".into() },
            Message::FileAnswer { id: 7, accept: false },
            Message::FileChunk { id: 7, offset: 65536, data: vec![1, 2, 3] },
            Message::FileDone { id: 7, sha256: [9; 32] },
            Message::FileCancel { id: 7 },
        ] {
            assert_eq!(roundtrip(&msg), msg);
        }
    }

    /// Límites de tamaño: se rechazan al escribir y, sobre todo, al leer lo que mande el otro.
    #[test]
    fn clipboard_and_file_limits_are_enforced() {
        let big = "a".repeat(MAX_CLIPBOARD + 1);
        assert!(write_msg(&mut Vec::new(), &Message::Clipboard { text: big }).is_err());
        let ok = "a".repeat(MAX_CLIPBOARD);
        assert!(write_msg(&mut Vec::new(), &Message::Clipboard { text: ok }).is_ok());
        assert!(write_msg(
            &mut Vec::new(),
            &Message::FileOffer { id: 1, size: MAX_FILE + 1, name: "x".into() }
        )
        .is_err());
        assert!(write_msg(
            &mut Vec::new(),
            &Message::FileChunk { id: 1, offset: 0, data: vec![0; MAX_CHUNK + 1] }
        )
        .is_err());

        // Portapapeles que dice medir 4 GB: error sin reservar nada.
        let mut body = vec![MSG_CLIPBOARD];
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_msg(&mut packet(&body)).is_err());
        // Dice 2 MB pero trae 3 bytes.
        let mut body = vec![MSG_CLIPBOARD];
        body.extend_from_slice(&(2_000_000u32).to_le_bytes());
        body.extend_from_slice(b"abc");
        assert!(read_msg(&mut packet(&body)).is_err());
        // UTF-8 inválido.
        let mut body = vec![MSG_CLIPBOARD];
        body.extend_from_slice(&2u32.to_le_bytes());
        body.extend_from_slice(&[0xff, 0xfe]);
        assert!(read_msg(&mut packet(&body)).is_err());
        // Archivo de más de 2 GB.
        let mut body = vec![MSG_FILE_OFFER];
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&(MAX_FILE + 1).to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(b'x');
        assert!(read_msg(&mut packet(&body)).is_err());
        // Nombre larguísimo.
        let mut body = vec![MSG_FILE_OFFER];
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&10u64.to_le_bytes());
        body.extend_from_slice(&(MAX_FILE_NAME as u32 + 1).to_le_bytes());
        body.extend(std::iter::repeat_n(b'a', MAX_FILE_NAME + 1));
        assert!(read_msg(&mut packet(&body)).is_err());
        // Trozo vacío o enorme.
        for len in [0u32, MAX_CHUNK as u32 + 1] {
            let mut body = vec![MSG_FILE_CHUNK];
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&0u64.to_le_bytes());
            body.extend_from_slice(&len.to_le_bytes());
            body.extend(std::iter::repeat_n(0u8, len as usize));
            assert!(read_msg(&mut packet(&body)).is_err(), "trozo de {len}");
        }
        // Bytes de sobra al final.
        let mut body = vec![MSG_FILE_CANCEL];
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(0);
        assert!(read_msg(&mut packet(&body)).is_err());
    }

    #[test]
    fn chat_lock_and_resume_roundtrip_with_limits() {
        for msg in [
            Message::Resume { token: [7; 32] },
            Message::Chat { text: "¿Te reinicio la impresora?".into() },
            Message::Lock,
        ] {
            assert_eq!(roundtrip(&msg), msg);
        }
        let long = "ñ".repeat(MAX_CHAT_CHARS + 1);
        assert!(write_msg(&mut Vec::new(), &Message::Chat { text: long.clone() }).is_err());
        // Forjado: 501 caracteres (cabe en bytes, se pasa en caracteres).
        let mut body = vec![MSG_CHAT];
        body.extend_from_slice(&(long.len() as u32).to_le_bytes());
        body.extend_from_slice(long.as_bytes());
        assert!(read_msg(&mut packet(&body)).is_err());
        // Forjado: largo enorme.
        let mut body = vec![MSG_CHAT];
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_msg(&mut packet(&body)).is_err());
        // Secreto de reanudación incompleto.
        let mut body = vec![MSG_RESUME];
        body.extend_from_slice(&[1; 31]);
        assert!(read_msg(&mut packet(&body)).is_err());
        // Texto plano: sin saltos, tabuladores, ni marcas de dirección.
        assert_eq!(clean_chat("  hola\n\tmundo\u{202E}  ").as_deref(), Some("hola  mundo"));
        assert_eq!(clean_chat(" \n "), None);
        assert_eq!(clean_chat(&"a".repeat(MAX_CHAT_CHARS + 1)), None);
        assert!(Message::Chat { text: "x".into() }.needs_consent());
        assert!(Message::Lock.needs_consent());
    }

    // ─── equipos de confianza y "quién llama" ───

    #[test]
    fn who_and_pairing_roundtrip_with_limits() {
        for msg in [
            Message::Who { name: "Ángel · PC-CASA".into() },
            Message::PairRequest,
            Message::PairGrant { device: [1; 16], secret: [2; 32], unattended: false, host_name: "OFICINA-2".into() },
            Message::PairDeny,
        ] {
            assert_eq!(roundtrip(&msg), msg);
        }
        // Pedir que te recuerden solo vale dentro de una sesión ya aceptada.
        assert!(Message::PairRequest.needs_consent());
        assert!(!Message::Who { name: "x".into() }.needs_consent());
        let long = "ñ".repeat(MAX_NAME_CHARS + 1);
        assert!(write_msg(&mut Vec::new(), &Message::Who { name: long.clone() }).is_err());
        // Forjado: 41 caracteres (cabe en bytes, se pasa en caracteres).
        let mut body = vec![MSG_WHO];
        body.extend_from_slice(&(long.len() as u32).to_le_bytes());
        body.extend_from_slice(long.as_bytes());
        assert!(read_msg(&mut packet(&body)).is_err());
        // Forjado: largo enorme, sin reservar nada.
        let mut body = vec![MSG_WHO];
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_msg(&mut packet(&body)).is_err());
        // Secreto incompleto.
        let mut body = vec![MSG_PAIR_GRANT];
        body.extend_from_slice(&[1; 16]);
        body.extend_from_slice(&[2; 20]);
        assert!(read_msg(&mut packet(&body)).is_err());
        // Bytes de sobra.
        assert!(read_msg(&mut packet(&[MSG_PAIR_REQUEST, 0])).is_err());
        assert!(read_msg(&mut packet(&[MSG_PAIR_DENY, 1])).is_err());
    }

    #[test]
    fn rejects_huge_declared_length_before_allocating_the_body() {
        let data = (MAX_PAYLOAD as u32 + 1).to_le_bytes();
        let err = read_msg(&mut Cursor::new(data)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
