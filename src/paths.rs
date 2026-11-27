use std::fs;
use std::io::{self, ErrorKind};
use std::path::PathBuf;

use crate::relay::RelayConfig;

pub fn app_dir() -> io::Result<PathBuf> {
    if let Ok(custom) = std::env::var("REMOTODEKS_HOME") {
        if !custom.is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA").map_err(|_| {
            io::Error::new(
                ErrorKind::NotFound,
                "LOCALAPPDATA no está definido; no hay carpeta para la clave y el registro",
            )
        })?;
        Ok(PathBuf::from(base).join("RemotoDeks"))
    }
    #[cfg(not(windows))]
    {
        let home = std::env::var("HOME").map_err(|_| {
            io::Error::new(
                ErrorKind::NotFound,
                "HOME no está definido; usa --home CARPETA para elegir dónde guardar la clave",
            )
        })?;
        Ok(PathBuf::from(home).join(".local/share/remotodeks"))
    }
}

/// Si la casilla "conexiones directas" quedó marcada la última vez. Se guarda como un archivo
/// vacío: existe = marcada.
pub fn direct_enabled() -> bool {
    app_dir().is_ok_and(|dir| dir.join("direct.on").exists())
}

pub fn set_direct_enabled(on: bool) -> io::Result<()> {
    let dir = app_dir()?;
    let flag = dir.join("direct.on");
    if on {
        fs::create_dir_all(&dir)?;
        fs::write(flag, b"")
    } else {
        match fs::remove_file(flag) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// "Solo por Tailscale" para la conexión directa. Activado por defecto: solo se desactiva si
/// existe `solo-tailscale.off` (la persona lo desmarcó para usar la red local).
pub fn tailscale_only() -> bool {
    !app_dir().is_ok_and(|dir| dir.join("solo-tailscale.off").exists())
}

pub fn set_tailscale_only(on: bool) -> io::Result<()> {
    let dir = app_dir()?;
    let flag = dir.join("solo-tailscale.off");
    if on {
        match fs::remove_file(flag) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    } else {
        fs::create_dir_all(&dir)?;
        fs::write(flag, b"")
    }
}

/// ID de 9 dígitos de esta PC, derivado de su clave local (no cambia entre reinicios).
pub fn machine_id() -> io::Result<u32> {
    use sha2::{Digest, Sha256};
    let path = ensure_key()?;
    let key = fs::read_to_string(path)?;
    let digest = Sha256::digest(key.trim().as_bytes());
    let n = u32::from_le_bytes(digest[..4].try_into().unwrap());
    Ok(100_000_000 + n % 900_000_000)
}

/// Prueba de que esta PC es la dueña de su ID: sale de la misma clave local, pero por un
/// camino distinto (no revela la clave ni sirve para calcularla). El relay la recuerda la
/// primera vez y rechaza a cualquier otra PC que intente registrarse con ese ID.
pub fn owner_proof() -> io::Result<crate::relay::Owner> {
    use sha2::{Digest, Sha256};
    let path = ensure_key()?;
    let key = fs::read_to_string(path)?;
    let mut hasher = Sha256::new();
    hasher.update(b"remotodeks-id-owner-v1");
    hasher.update(key.trim().as_bytes());
    Ok(hasher.finalize().into())
}

pub fn format_id(id: u32) -> String {
    let digits = id.to_string();
    let (a, rest) = digits.split_at(3);
    let (b, c) = rest.split_at(3);
    format!("{a} {b} {c}")
}

/// Acepta "123 456 789", "123-456-789" o "123456789".
pub fn parse_id(text: &str) -> Option<u32> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.len() == 9 && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse().ok()
    } else {
        None
    }
}

fn with_port(addr: &str) -> String {
    let addr = addr.trim();
    if addr.contains(':') {
        addr.to_string()
    } else {
        format!("{addr}:{}", crate::relay::DEFAULT_PORT)
    }
}

/// Lee un `relay.txt`:
/// ```text
/// servidor=midominio.duckdns.org:47920
/// clave=<64 caracteres que imprime `remotodeks relay`>
/// ```
pub fn parse_relay_file(text: &str) -> Result<RelayConfig, String> {
    let mut addr = None;
    let mut key = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.split_once('=') {
            Some((name, value)) => match name.trim().to_lowercase().as_str() {
                "servidor" | "server" | "relay" => addr = Some(with_port(value)),
                "clave" | "key" => {
                    key = Some(crate::relay::parse_key(value).ok_or(
                        "la clave de relay.txt no es válida (deben ser 64 caracteres hexadecimales)",
                    )?)
                }
                _ => {}
            },
            None if addr.is_none() => addr = Some(with_port(line)),
            None => {}
        }
    }
    let addr = addr.ok_or("relay.txt no tiene la línea servidor=")?;
    let key = key.ok_or(
        "relay.txt no tiene la línea clave= (cópiala de lo que muestra `remotodeks relay`)",
    )?;
    Ok(RelayConfig { addr, key })
}

/// Configuración del servidor intermedio, en este orden:
/// 1. variables de entorno `REMOTODEKS_RELAY` y `REMOTODEKS_RELAY_KEY`
/// 2. archivo `relay.txt` junto al .exe (para distribuirlo ya configurado)
/// 3. archivo `%LOCALAPPDATA%\RemotoDeks\relay.txt`
/// 4. lo que se fijó al compilar con esas mismas variables
///
/// `Ok(None)`: no hay nada configurado. `Err`: hay un relay.txt pero está incompleto.
pub fn relay_config() -> Result<Option<RelayConfig>, String> {
    let from_vars = |addr: Option<&str>, key: Option<&str>| -> Option<Result<RelayConfig, String>> {
        let addr = addr?;
        Some(
            key.and_then(crate::relay::parse_key)
                .map(|key| RelayConfig {
                    addr: with_port(addr),
                    key,
                })
                .ok_or_else(|| "falta o no es válida REMOTODEKS_RELAY_KEY".to_string()),
        )
    };
    let env_addr = std::env::var("REMOTODEKS_RELAY").ok();
    let env_key = std::env::var("REMOTODEKS_RELAY_KEY").ok();
    if let Some(config) = from_vars(env_addr.as_deref(), env_key.as_deref()) {
        return config.map(Some);
    }
    let beside_exe = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("relay.txt")));
    let in_app_dir = app_dir().ok().map(|dir| dir.join("relay.txt"));
    for path in [beside_exe, in_app_dir].into_iter().flatten() {
        if let Ok(text) = fs::read_to_string(&path) {
            return parse_relay_file(&text)
                .map(Some)
                .map_err(|error| format!("{error} ({})", path.display()));
        }
    }
    match from_vars(
        option_env!("REMOTODEKS_RELAY"),
        option_env!("REMOTODEKS_RELAY_KEY"),
    ) {
        Some(config) => config.map(Some),
        None => Ok(None),
    }
}

/// Escribe un archivo secreto. En Linux se crea con permisos 600 (solo su dueño) desde el
/// primer instante, sin una ventana en la que otro usuario de la máquina pueda leerlo; y la
/// carpeta queda en 700. En Windows los permisos los fija la carpeta (ver `setup.rs`).
pub fn write_secret(path: &std::path::Path, text: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(dir) = path.parent() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, text)
    }
}

/// Clave del servidor intermedio. Se crea la primera vez que se corre `remotodeks relay`.
pub fn relay_server_key() -> io::Result<crate::relay::Key> {
    let dir = app_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("relay-key.txt");
    if path.exists() {
        let text = fs::read_to_string(&path)?;
        return crate::relay::parse_key(text.trim()).ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidData,
                format!("{} no es válida; bórrala para generar otra", path.display()),
            )
        });
    }
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key)
        .map_err(|e| io::Error::new(ErrorKind::Other, format!("no pude generar la clave: {e}")))?;
    write_secret(&path, &format!("{}\n", crate::relay::key_hex(&key)))?;
    Ok(key)
}

/// Crea la clave local si no existe. Todavía no viaja por la red.
pub fn ensure_key() -> io::Result<PathBuf> {
    let dir = app_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("key");
    if path.exists() {
        let text = fs::read_to_string(&path)?;
        let hex = text.trim();
        if hex.len() < 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "la clave en {} no es válida. Bórrala para generar otra, o copia la del otro equipo",
                    path.display()
                ),
            ));
        }
        return Ok(path);
    }

    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| io::Error::new(ErrorKind::Other, format!("no pude generar la clave: {e}")))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    write_secret(&path, &format!("{hex}\n"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_parse_and_format() {
        assert_eq!(parse_id("123 456 789"), Some(123_456_789));
        assert_eq!(parse_id("123-456-789"), Some(123_456_789));
        assert_eq!(parse_id("192.168.1.5:47900"), None);
        assert_eq!(format_id(123_456_789), "123 456 789");
    }

    #[test]
    fn relay_file_needs_server_and_key() {
        let key = "ab".repeat(32);
        let config = parse_relay_file(&format!(
            "# comentario\nservidor=ejemplo.duckdns.org\nclave={key}\n"
        ))
        .unwrap();
        assert_eq!(config.addr, "ejemplo.duckdns.org:47920");
        assert_eq!(config.key, [0xab; 32]);
        assert!(parse_relay_file("ejemplo.duckdns.org:47920").is_err());
        assert!(parse_relay_file("servidor=x:1\nclave=123").is_err());
    }
}
