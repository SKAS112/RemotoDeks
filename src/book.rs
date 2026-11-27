//! Libreta de equipos del visor: las PCs a las que te conectas, con nombre editable y, si son
//! de confianza, el id y el secreto que dio esa PC al emparejar.
//!
//! - Nunca se guarda una contraseña.
//! - Todo el archivo va cifrado con DPAPI (solo este usuario de Windows en esta PC lo lee).
//! - Las conexiones recientes que no se guardaron a mano se recuerdan solo con nombre y
//!   dirección, y como mucho las últimas `MAX_RECENT`.

use std::sync::{Mutex, MutexGuard};

use crate::journal;
use crate::paths::parse_id;
use crate::trust::{clean_name, hex, load_sealed, now_secs, save_sealed, unhex, DeviceId};

const FILE: &str = "equipos.dat";
const ENTROPY: &[u8] = b"remotodeks-libreta-v1";
const HEADER: &str = "remotodeks-libreta-v1";
const MAX_SAVED: usize = 200;
const MAX_RECENT: usize = 5;
/// Una dirección IP:puerto o nombre:puerto razonable.
const MAX_TARGET: usize = 255;

#[derive(Clone, PartialEq, Eq)]
pub struct PeerTrust {
    pub device: DeviceId,
    pub secret: [u8; 32],
    /// Esa PC me deja entrar sin que nadie acepte allá.
    pub unattended: bool,
}

impl std::fmt::Debug for PeerTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerTrust")
            .field("device", &crate::trust::short_id(&self.device))
            .field("unattended", &self.unattended)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    /// ID de 9 dígitos (sin espacios) o IP:puerto.
    pub target: String,
    /// Última conexión (segundos Unix; 0 = nunca).
    pub last: u64,
    /// Guardado a mano (si no, es un "reciente").
    pub saved: bool,
    pub trust: Option<PeerTrust>,
}

static BOOK: Mutex<Option<Vec<Peer>>> = Mutex::new(None);
static DEMO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Forma única de una dirección: un ID va como 9 dígitos; lo demás tiene que ser
/// algo:puerto, sin espacios ni caracteres raros.
pub fn normalize_target(text: &str) -> Option<String> {
    if let Some(id) = parse_id(text) {
        return Some(id.to_string());
    }
    let text = text.trim();
    // Una IPv4 sola (sin puerto) también vale: se conecta probando los puertos de RemotoDeks.
    let bare_ip = text.parse::<std::net::Ipv4Addr>().is_ok();
    let ok = !text.is_empty()
        && text.len() <= MAX_TARGET
        && (text.contains(':') || bare_ip)
        && text.chars().all(|c| c.is_ascii_alphanumeric() || ".:-_[]%".contains(c));
    ok.then(|| text.to_string())
}

/// La parte de la IP de una dirección guardada ("100.64.12.34:47900" → "100.64.12.34").
/// Para reconocer que un equipo de Tailscale ya está en la libreta, con o sin puerto.
pub fn host_of(target: &str) -> &str {
    target.split(':').next().unwrap_or(target)
}

/// Cómo se muestra una dirección: los IDs en grupos de tres.
pub fn shown_target(target: &str) -> String {
    parse_id(target)
        .map(crate::paths::format_id)
        .unwrap_or_else(|| target.to_string())
}

fn parse(text: &str) -> Vec<Peer> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    lines
        .filter_map(|line| {
            let f: Vec<&str> = line.splitn(7, '\t').collect();
            let [target, last, saved, device, secret, unattended, name] = f.as_slice() else {
                return None;
            };
            let trust = match (unhex(device), unhex(secret)) {
                (Some(device), Some(secret)) => Some(PeerTrust {
                    device,
                    secret,
                    unattended: *unattended == "1",
                }),
                _ => None,
            };
            Some(Peer {
                target: normalize_target(target)?,
                last: last.parse().ok()?,
                saved: *saved == "1",
                trust,
                name: clean_name(name)?,
            })
        })
        .filter(|p| seen.insert(p.target.clone()))
        .take(MAX_SAVED + MAX_RECENT)
        .collect()
}

fn render(book: &[Peer]) -> String {
    let mut text = format!("{HEADER}\n");
    for p in book {
        let (device, secret, unattended) = match &p.trust {
            Some(t) => (hex(&t.device), hex(&t.secret), u8::from(t.unattended)),
            None => ("-".into(), "-".into(), 0),
        };
        text.push_str(&format!(
            "{}\t{}\t{}\t{device}\t{secret}\t{unattended}\t{}\n",
            p.target,
            p.last,
            u8::from(p.saved),
            p.name
        ));
    }
    text
}

fn with_book<R>(f: impl FnOnce(&mut Vec<Peer>) -> R) -> R {
    let mut guard = lock(&BOOK);
    let book = guard.get_or_insert_with(|| match load_sealed(FILE, ENTROPY) {
        Ok(Some(text)) => parse(&text),
        Ok(None) => Vec::new(),
        Err(error) => {
            journal::error(&format!("no pude leer la libreta de equipos: {error}"));
            Vec::new()
        }
    });
    f(book)
}

/// Cambia la libreta y la guarda. Las recientes sin guardar se recortan a las últimas.
fn change<R>(f: impl FnOnce(&mut Vec<Peer>) -> R) -> Result<R, String> {
    with_book(|book| {
        let mut next = book.clone();
        let result = f(&mut next);
        let mut recent: Vec<u64> = next.iter().filter(|p| !p.saved && p.trust.is_none()).map(|p| p.last).collect();
        if recent.len() > MAX_RECENT {
            recent.sort_unstable_by(|a, b| b.cmp(a));
            let cutoff = recent[MAX_RECENT - 1];
            let mut kept = 0;
            next.retain(|p| {
                if p.saved || p.trust.is_some() {
                    return true;
                }
                if p.last >= cutoff && kept < MAX_RECENT {
                    kept += 1;
                    return true;
                }
                false
            });
        }
        if next.iter().filter(|p| p.saved || p.trust.is_some()).count() > MAX_SAVED {
            return Err(format!("La libreta ya tiene {MAX_SAVED} equipos: quita alguno primero"));
        }
        if !DEMO.load(std::sync::atomic::Ordering::Acquire) {
            save_sealed(FILE, &render(&next), ENTROPY).map_err(|e| format!("No se pudo guardar la libreta: {e}"))?;
        }
        *book = next;
        Ok(result)
    })
}

/// Todos los equipos: primero los de confianza y guardados, después los recientes; dentro de
/// cada grupo, el último usado primero.
pub fn peers() -> Vec<Peer> {
    let mut list = with_book(|book| book.clone());
    list.sort_by(|a, b| {
        let rank = |p: &Peer| u8::from(!(p.saved || p.trust.is_some()));
        rank(a).cmp(&rank(b)).then(b.last.cmp(&a.last))
    });
    list
}

#[cfg(test)]
pub fn find(target: &str) -> Option<Peer> {
    let target = normalize_target(target)?;
    with_book(|book| book.iter().find(|p| p.target == target).cloned())
}

/// Conexión que salió bien: se anota (como reciente si no estaba).
pub fn note_connected(target: &str) {
    let Some(target) = normalize_target(target) else {
        return;
    };
    let result = change(|book| match book.iter_mut().find(|p| p.target == target) {
        Some(peer) => peer.last = now_secs(),
        None => book.push(Peer {
            name: shown_target(&target),
            target: target.clone(),
            last: now_secs(),
            saved: false,
            trust: None,
        }),
    });
    if let Err(error) = result {
        journal::error(&error);
    }
}

/// Guarda a mano una dirección (solo nombre y dirección).
pub fn save(target: &str, name: Option<&str>) -> Result<(), String> {
    let target = normalize_target(target).ok_or("Esa dirección no es un ID ni IP:puerto")?;
    let name = name.and_then(clean_name).unwrap_or_else(|| shown_target(&target));
    change(|book| match book.iter_mut().find(|p| p.target == target) {
        Some(peer) => peer.saved = true,
        None => book.push(Peer { name, target: target.clone(), last: 0, saved: true, trust: None }),
    })
}

pub fn rename(target: &str, name: &str) -> Result<String, String> {
    let name = clean_name(name).ok_or("El nombre no puede quedar vacío")?;
    let shown = name.clone();
    change(|book| {
        if let Some(peer) = book.iter_mut().find(|p| p.target == target) {
            peer.name = name;
            peer.saved = true;
        }
    })?;
    Ok(shown)
}

/// Quita el equipo de la libreta, con su secreto si era de confianza ("Olvidar esta PC").
pub fn remove(target: &str) -> Result<(), String> {
    let was_trusted = with_book(|book| book.iter().any(|p| p.target == target && p.trust.is_some()));
    change(|book| book.retain(|p| p.target != target))?;
    if was_trusted {
        journal::info(&format!("olvidé el equipo de confianza {}: su secreto se borró", shown_target(target)));
    }
    Ok(())
}

/// La otra PC aceptó recordarme: se guarda su secreto (cifrado) junto a su dirección.
pub fn set_trust(target: &str, trust: PeerTrust, host_name: &str) -> Result<String, String> {
    let target = normalize_target(target).ok_or("dirección inválida")?;
    let host_name = clean_name(host_name);
    let mut shown = String::new();
    change(|book| {
        let index = match book.iter().position(|p| p.target == target) {
            Some(index) => index,
            None => {
                book.push(Peer {
                    name: shown_target(&target),
                    target: target.clone(),
                    last: now_secs(),
                    saved: true,
                    trust: None,
                });
                book.len() - 1
            }
        };
        let peer = &mut book[index];
        // Si todavía tenía el nombre automático (la dirección), toma el de la otra PC.
        if peer.name == shown_target(&target) {
            if let Some(name) = host_name {
                peer.name = name;
            }
        }
        peer.saved = true;
        peer.trust = Some(trust);
        shown = peer.name.clone();
    })?;
    journal::info(&format!("{} me recuerda como equipo de confianza: secreto guardado con DPAPI", shown_target(&target)));
    Ok(shown)
}

/// Solo demostración: libreta de ejemplo en memoria, nunca guardada.
#[cfg(debug_assertions)]
pub fn demo_fill() {
    DEMO.store(true, std::sync::atomic::Ordering::Release);
    let now = now_secs();
    *lock(&BOOK) = Some(vec![
        Peer {
            name: "Oficina · recepción".into(),
            target: "315870224".into(),
            last: now - 3_600 * 2,
            saved: true,
            trust: Some(PeerTrust { device: [1; 16], secret: [0; 32], unattended: true }),
        },
        Peer {
            name: "PC de contabilidad".into(),
            target: "100.64.12.34:47900".into(),
            last: now - 86_400 * 2,
            saved: true,
            trust: None,
        },
        Peer {
            name: "482 193 705".into(),
            target: "482193705".into(),
            last: now - 600,
            saved: false,
            trust: None,
        },
    ]);
}

#[cfg(not(debug_assertions))]
pub fn demo_fill() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() {
        *lock(&BOOK) = None;
        if let Ok(dir) = crate::trust::data_dir() {
            let _ = std::fs::remove_file(dir.join(FILE));
        }
    }

    #[test]
    fn targets_are_normalized() {
        assert_eq!(normalize_target(" 123 456 789 ").as_deref(), Some("123456789"));
        assert_eq!(normalize_target("100.64.1.2:47900").as_deref(), Some("100.64.1.2:47900"));
        assert_eq!(normalize_target("[::1]:47900").as_deref(), Some("[::1]:47900"));
        assert_eq!(normalize_target("sin puerto"), None);
        assert_eq!(normalize_target("a b:1"), None);
        assert_eq!(normalize_target("x\t:1"), None);
        assert_eq!(shown_target("123456789"), "123 456 789");
    }

    /// La libreta: recientes, guardar, renombrar, confianza (con DPAPI) y olvidar. Nunca hay
    /// una contraseña en ella.
    #[test]
    fn book_keeps_names_trust_and_recent_ones() {
        let _serial = crate::trust::tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        fresh();
        note_connected("123 456 789");
        assert_eq!(peers().len(), 1);
        assert!(!peers()[0].saved);
        assert_eq!(rename("123456789", "Oficina\u{202E}").unwrap(), "Oficina");
        let trust = PeerTrust { device: [3; 16], secret: [4; 32], unattended: false };
        set_trust("10.0.0.5:47900", trust.clone(), "PC-CASA").unwrap();
        // Se relee desde el disco.
        *lock(&BOOK) = None;
        let casa = find("10.0.0.5:47900").unwrap();
        assert_eq!(casa.name, "PC-CASA");
        assert_eq!(casa.trust, Some(trust));
        assert_eq!(find("123456789").unwrap().name, "Oficina");
        let raw = std::fs::read(crate::trust::data_dir().unwrap().join(FILE)).unwrap();
        assert!(!raw.windows(32).any(|w| w == [4u8; 32]), "el secreto quedó en claro");
        // Las recientes se recortan; las guardadas y de confianza, no.
        for n in 0..(MAX_RECENT as u32 + 3) {
            note_connected(&format!("192.168.1.{n}:47900"));
        }
        let all = peers();
        assert_eq!(all.iter().filter(|p| !p.saved && p.trust.is_none()).count(), MAX_RECENT);
        assert!(find("10.0.0.5:47900").is_some() && find("123456789").is_some());
        // Olvidar borra también el secreto.
        remove("10.0.0.5:47900").unwrap();
        *lock(&BOOK) = None;
        assert!(find("10.0.0.5:47900").is_none());
        fresh();
    }
}
