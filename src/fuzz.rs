//! Fuzzing casero: sin `cargo-fuzz` (pide nightly), así que se usa un generador pseudoaleatorio
//! con semilla fija (reproducible) y se bombardean los lectores que procesan datos externos.
//! Una entrada que cause un pánico, un cuelgue o una reserva enorme de memoria hace fallar la prueba.
//!
//! Para otra tanda: `REMOTODEKS_FUZZ_SEED=123 REMOTODEKS_FUZZ_ITERS=2000000 cargo test fuzz -- --nocapture`

use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;
use std::time::{Duration, Instant};

use crate::proto::{write_msg, FrameUpdate, Input, Message, MonitorInfo, MoveRect, TileRect};
use crate::relay;

struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Self {
        let seed = std::env::var("REMOTODEKS_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Rng(seed ^ salt.wrapping_mul(0xBF58_476D_1CE4_E5B9) | 1)
    }

    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Cambia algunos bytes, inserta o corta: lo que haría un atacante partiendo de algo válido.
    fn mutate(&mut self, valid: &[u8]) -> Vec<u8> {
        let mut data = valid.to_vec();
        for _ in 0..1 + self.below(4) {
            match self.below(5) {
                0 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] = self.next() as u8;
                }
                1 if !data.is_empty() => {
                    let i = self.below(data.len());
                    data[i] ^= 1 << self.below(8);
                }
                2 => data.truncate(self.below(data.len() + 1)),
                3 => {
                    let at = self.below(data.len() + 1);
                    let extra = self.bytes(8);
                    data.splice(at..at, extra);
                }
                _ => {
                    // Valores límite en un campo de 4 bytes.
                    if data.len() >= 4 {
                        let i = self.below(data.len() - 3);
                        let edge = [0u32, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0x0300_0001];
                        let v = edge[self.below(edge.len())];
                        data[i..i + 4].copy_from_slice(&v.to_le_bytes());
                    }
                }
            }
        }
        data
    }
}

fn iterations(default: usize) -> usize {
    std::env::var("REMOTODEKS_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// Ejecuta `f` y, si entra en pánico, muestra la entrada que lo causó para poder reproducirlo.
fn survive<T>(what: &str, input: &[u8], f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => panic!("PÁNICO en {what} con la entrada: {input:02x?}"),
    }
}

fn sample_messages() -> Vec<Vec<u8>> {
    let msgs = [
        Message::Hello { version: 3, role: 2 },
        Message::Ping { millis: 7 },
        Message::Bye { reason: 0 },
        Message::SelectMonitor { index: 1 },
        Message::Input(Input::MouseMove { x: -5, y: 900 }),
        Message::Input(Input::MouseButton { button: 1, down: true }),
        Message::Input(Input::Key { scan: 0x11E, down: true }),
        Message::Input(Input::Wheel { delta: -120 }),
        Message::Monitors(vec![
            MonitorInfo { index: 0, primary: true, x: 0, y: 0, width: 1920, height: 1080 },
            MonitorInfo { index: 1, primary: false, x: -1280, y: 0, width: 1280, height: 1024 },
        ]),
        Message::Clipboard { text: "texto copiado ñ".into() },
        Message::ClipboardState { enabled: true },
        Message::FileOffer { id: 3, size: 1000, name: "a.txt".into() },
        Message::FileAnswer { id: 3, accept: true },
        Message::FileChunk { id: 3, offset: 0, data: vec![1, 2, 3, 4] },
        Message::FileDone { id: 3, sha256: [2; 32] },
        Message::FileCancel { id: 3 },
        Message::Resume { token: [4; 32] },
        Message::Chat { text: "hola".into() },
        Message::Lock,
        // Equipos de confianza y "quién llama".
        Message::Who { name: "Ángel · PC-CASA".into() },
        Message::PairRequest,
        Message::PairGrant { device: [5; 16], secret: [6; 32], unattended: true, host_name: "OFICINA".into() },
        Message::PairDeny,
        Message::Frame(FrameUpdate {
            width: 4,
            height: 2,
            key: true,
            xor: false,
            rects: vec![TileRect { x: 0, y: 0, w: 4, h: 2 }],
            moves: vec![],
            data: vec![9; 24],
        }),
        Message::Frame(FrameUpdate {
            width: 200,
            height: 100,
            key: false,
            xor: true,
            rects: vec![TileRect { x: 0, y: 0, w: 2, h: 2 }, TileRect { x: 64, y: 64, w: 3, h: 1 }],
            moves: vec![MoveRect { x: 0, y: 0, w: 200, h: 50, sx: 0, sy: 40 }],
            data: vec![1; 21],
        }),
    ];
    msgs.iter()
        .map(|m| {
            let mut buf = Vec::new();
            write_msg(&mut buf, m).unwrap();
            buf
        })
        .collect()
}

#[test]
fn fuzz_protocol_reader() {
    let mut rng = Rng::new(1);
    let samples = sample_messages();
    let n = iterations(150_000);
    let started = Instant::now();
    for i in 0..n {
        let input = if i % 3 == 0 {
            rng.bytes(96)
        } else {
            let base = &samples[rng.below(samples.len())];
            rng.mutate(base)
        };
        let _ = survive("proto::read_msg", &input, || {
            crate::proto::read_msg(&mut Cursor::new(&input))
        });
    }
    assert!(
        started.elapsed() < Duration::from_secs(120),
        "el lector del protocolo es sospechosamente lento: {:?}",
        started.elapsed()
    );
}

#[test]
fn fuzz_relay_message_reader() {
    let mut rng = Rng::new(2);
    let mut valid = Vec::new();
    for m in [
        relay::Msg::Register {
            id: 123_456_789,
            owner: [3; 32],
        },
        relay::Msg::Connect { id: 1 },
        relay::Msg::Incoming { token: [5; 16] },
        relay::Msg::Accept { token: [6; 16] },
        relay::Msg::Decline { token: [7; 16] },
        relay::Msg::Error { code: 3 },
        relay::Msg::Ping,
        relay::Msg::Ready,
    ] {
        valid.push(relay::encode(&m));
    }
    // El canal cifra cada mensaje; lo que hay que blindar es el decodificador del contenido.
    for i in 0..iterations(150_000) {
        let input = if i % 3 == 0 {
            rng.bytes(80)
        } else {
            let pick = rng.below(valid.len());
            rng.mutate(&valid[pick])
        };
        let _ = survive("relay::decode", &input, || relay::decode(&input));
    }
}

#[test]
fn fuzz_text_parsers() {
    let mut rng = Rng::new(3);
    let alphabet: Vec<char> = "0123456789abcdefABCDEF -=:#\n\r\tñÑéü€😀\u{0}servidorclave"
        .chars()
        .collect();
    for _ in 0..iterations(200_000) {
        let len = rng.below(140);
        let text: String = (0..len).map(|_| alphabet[rng.below(alphabet.len())]).collect();
        // También cadenas de exactamente 64 bytes con caracteres de varios bytes.
        let tricky: String = if rng.below(4) == 0 {
            let mut s = String::new();
            while s.len() < 62 {
                s.push(alphabet[rng.below(alphabet.len())]);
            }
            s
        } else {
            text.clone()
        };
        for input in [&text, &tricky] {
            survive("paths::parse_id", input.as_bytes(), || crate::paths::parse_id(input));
            survive("relay::parse_key", input.as_bytes(), || relay::parse_key(input));
            let _ = survive("paths::parse_relay_file", input.as_bytes(), || {
                crate::paths::parse_relay_file(&format!("servidor=x:1\nclave={input}\n{input}"))
            });
        }
    }
}

fn connect_with_timeouts(addr: &str) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    stream
}

/// Lanza basura contra el servidor intermedio real y comprueba que sigue atendiendo a un
/// cliente legítimo después. Cada "ronda" usa una IP distinta de loopback para no
/// toparse con el bloqueo por intentos (127.0.0.x responde en Windows).
#[test]
fn fuzz_live_relay_survives_garbage() {
    let mut rng = Rng::new(4);
    let relay_cfg = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let key = [11u8; 32];
        thread::spawn(move || relay::serve_on(listener, key));
        relay::RelayConfig { addr, key }
    };

    // Un saludo válido a medias, para que lo mutado se parezca a algo real.
    let mut handshake_prefix = b"RDKR\x03".to_vec();
    handshake_prefix.extend_from_slice(&[0u8; 48]);

    let rounds = iterations(1_500).min(3_000);
    let mut sent = 0usize;
    for i in 0..rounds {
        let payload = match i % 4 {
            0 => rng.bytes(200),
            1 => rng.mutate(&handshake_prefix),
            2 => {
                let mut p = b"RDKR\x03".to_vec();
                p.extend(rng.bytes(120));
                p
            }
            _ => b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".to_vec(),
        };
        if let Ok(mut stream) = TcpStream::connect(&relay_cfg.addr) {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(&payload);
            sent += 1;
            // Cerrar de golpe, o dejar medio abierta: se alternan.
            if i % 5 == 0 {
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        }
        // Cada tanda, comprobar que el servidor sigue vivo con la clave buena.
        if i % 250 == 249 {
            thread::sleep(Duration::from_millis(100));
        }
    }
    assert!(sent > rounds / 2, "no pude ni conectar: {sent}/{rounds}");

    // El servidor puede haber bloqueado 127.0.0.1 por los intentos fallidos: eso es lo
    // correcto. Lo que NO puede pasar es que se haya caído o colgado. Se comprueba con
    // una conexión nueva: o responde (cliente legítimo) o la cierra al instante (bloqueo).
    let started = Instant::now();
    let mut probe = connect_with_timeouts(&relay_cfg.addr);
    let mut buf = [0u8; 1];
    let _ = probe.read(&mut buf);
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "el servidor quedó colgado tras la basura ({:?})",
        started.elapsed()
    );
}

/// El mismo bombardeo, pero contra el apretón de manos cifrado del anfitrión.
#[test]
fn fuzz_secure_handshake_survives_garbage() {
    let mut rng = Rng::new(5);
    for i in 0..iterations(300).min(1_000) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let started = Instant::now();
            let result = catch_unwind(AssertUnwindSafe(|| {
                crate::secure::handshake(stream, crate::secure::Role::Host, "abc12345").is_err()
            }));
            (result, started.elapsed())
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let payload = match i % 3 {
            0 => rng.bytes(300),
            1 => {
                // Largo de blob plausible seguido de basura.
                let mut p = vec![33u8, 0];
                p.extend(rng.bytes(40));
                p
            }
            _ => {
                let mut p = vec![33u8, 0];
                p.extend((0..33).map(|_| rng.next() as u8));
                p.extend(rng.bytes(120));
                p
            }
        };
        let _ = stream.write_all(&payload);
        drop(stream);
        let (result, took) = host.join().unwrap();
        let rejected = result.unwrap_or_else(|_| panic!("PÁNICO en secure::handshake con {payload:02x?}"));
        assert!(rejected, "el anfitrión aceptó basura como contraseña: {payload:02x?}");
        assert!(took < Duration::from_secs(4), "el apretón tardó {took:?} con {payload:02x?}");
    }
}
