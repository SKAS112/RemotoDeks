//! DuckDNS: mantiene `midominio.duckdns.org` apuntando a la IP pública de la PC del relay,
//! para que el `relay.txt` de las demás PCs no se rompa cuando el proveedor cambia la IP.
//!
//! - Solo HTTPS, con WinHTTP de Windows (valida el certificado; sin librerías extra).
//! - El token nunca se escribe en el registro ni en mensajes de error.
//! - Dominio y token se validan antes de armar la URL: no se puede inyectar nada en ella.
//!
//! Configuración en `relay-server.txt` (en la carpeta del relay):
//! ```text
//! duckdns=midominio
//! duckdns_token=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
//! ```

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::journal;

const EVERY: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
pub struct DuckDns {
    pub domain: String,
    token: String,
}

impl std::fmt::Debug for DuckDns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // El token no se muestra ni por error en un registro.
        write!(f, "DuckDns({}.duckdns.org)", self.domain)
    }
}

pub fn valid_domain(domain: &str) -> bool {
    (1..=63).contains(&domain.len())
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !domain.starts_with('-')
        && !domain.ends_with('-')
}

pub fn valid_token(token: &str) -> bool {
    token.len() == 36
        && token
            .bytes()
            .enumerate()
            .all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
}

/// Acepta "midominio" o "midominio.duckdns.org".
pub fn normalize_domain(text: &str) -> String {
    text.trim()
        .to_lowercase()
        .trim_end_matches(".duckdns.org")
        .to_string()
}

impl DuckDns {
    pub fn new(domain: &str, token: &str) -> Result<Self, String> {
        let domain = normalize_domain(domain);
        let token = token.trim().to_lowercase();
        if !valid_domain(&domain) {
            return Err("el dominio de DuckDNS solo puede tener letras, números y guiones".into());
        }
        if !valid_token(&token) {
            return Err("el token de DuckDNS no tiene el formato esperado (36 caracteres)".into());
        }
        Ok(Self { domain, token })
    }

    pub fn host(&self) -> String {
        format!("{}.duckdns.org", self.domain)
    }

    pub fn to_file(&self) -> String {
        format!(
            "# Configuración del servidor intermedio de RemotoDeks\nduckdns={}\nduckdns_token={}\n",
            self.domain, self.token
        )
    }
}

/// Lee `relay-server.txt`. Sin archivo o sin DuckDNS: `None`.
pub fn load(dir: &Path) -> Option<DuckDns> {
    let text = fs::read_to_string(dir.join("relay-server.txt")).ok()?;
    let mut domain = None;
    let mut token = None;
    for line in text.lines().map(str::trim) {
        if let Some((name, value)) = line.split_once('=') {
            match name.trim() {
                "duckdns" => domain = Some(value.to_string()),
                "duckdns_token" => token = Some(value.to_string()),
                _ => {}
            }
        }
    }
    match DuckDns::new(&domain?, &token?) {
        Ok(config) => Some(config),
        Err(error) => {
            journal::error(&format!("relay-server.txt: {error}"));
            None
        }
    }
}

/// Actualiza ahora y luego cada 5 minutos, en un hilo aparte.
pub fn spawn(config: DuckDns) {
    thread::Builder::new()
        .name("duckdns".into())
        .spawn(move || {
            let mut last: Option<Result<String, String>> = None;
            loop {
                let result = update(&config);
                if last.as_ref() != Some(&result) {
                    match &result {
                        Ok(ip) => journal::info(&format!("DuckDNS: {} → {ip}", config.host())),
                        Err(error) => journal::error(&format!("DuckDNS: {error}")),
                    }
                    last = Some(result);
                }
                thread::sleep(EVERY);
            }
        })
        .ok();
}

/// Pide a DuckDNS que use la IP desde la que llega la petición. Devuelve esa IP.
pub fn update(config: &DuckDns) -> Result<String, String> {
    let path = format!(
        "/update?domains={}&token={}&verbose=true",
        config.domain, config.token
    );
    let body = https_get("www.duckdns.org", &path)?;
    let mut lines = body.lines();
    match lines.next() {
        Some("OK") => Ok(lines.next().unwrap_or("").trim().to_string()),
        Some("KO") => Err("DuckDNS rechazó el dominio o el token".into()),
        _ => Err("respuesta inesperada de DuckDNS".into()),
    }
}

struct WinHttpHandle(*mut std::ffi::c_void);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = windows::Win32::Networking::WinHttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// GET por HTTPS con WinHTTP. El error nunca incluye la ruta (que lleva el token).
fn https_get(host: &str, path: &str) -> Result<String, String> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::Networking::WinHttp::*;

    unsafe {
        let session = WinHttpHandle(WinHttpOpen(
            w!("RemotoDeks"),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            return Err("no pude iniciar WinHTTP".into());
        }
        let _ = WinHttpSetTimeouts(session.0, 10_000, 10_000, 10_000, 15_000);
        let host_w = wide(host);
        let connect = WinHttpHandle(WinHttpConnect(
            session.0,
            PCWSTR(host_w.as_ptr()),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        ));
        if connect.0.is_null() {
            return Err(format!("no pude conectar con {host}"));
        }
        let path_w = wide(path);
        let request = WinHttpHandle(WinHttpOpenRequest(
            connect.0,
            w!("GET"),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return Err("no pude preparar la petición".into());
        }
        WinHttpSendRequest(request.0, None, None, 0, 0, 0)
            .map_err(|e| format!("no pude enviar la petición a {host}: {}", e.message()))?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut())
            .map_err(|e| format!("{host} no respondió: {}", e.message()))?;
        let mut body = Vec::new();
        loop {
            let mut buf = [0u8; 1024];
            let mut read = 0u32;
            WinHttpReadData(
                request.0,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut read,
            )
            .map_err(|e| format!("no pude leer la respuesta: {}", e.message()))?;
            if read == 0 || body.len() > 8192 {
                break;
            }
            body.extend_from_slice(&buf[..read as usize]);
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Solo a pedido (`cargo test duckdns_live -- --ignored`): sale a internet. Usa datos
    /// inventados, así que DuckDNS debe contestar KO; confirma que HTTPS por WinHTTP funciona.
    #[test]
    #[ignore]
    fn duckdns_live_rejects_fake_credentials() {
        let fake = DuckDns::new(
            "remotodeks-prueba-inexistente",
            "00000000-0000-0000-0000-000000000000",
        )
        .unwrap();
        assert_eq!(
            update(&fake),
            Err("DuckDNS rechazó el dominio o el token".to_string())
        );
    }

    #[test]
    fn domain_and_token_are_validated() {
        let token = "a1b2c3d4-e5f6-7890-abcd-ef0123456789";
        assert!(DuckDns::new("mi-pc", token).is_ok());
        assert_eq!(DuckDns::new("Mi-PC.duckdns.org", token).unwrap().domain, "mi-pc");
        // Nada que pueda colarse en la URL.
        assert!(DuckDns::new("x&token=y", token).is_err());
        assert!(DuckDns::new("a/b", token).is_err());
        assert!(DuckDns::new("mi-pc", "x&domains=otro").is_err());
        assert!(DuckDns::new("mi-pc", "a1b2c3d4e5f67890abcdef0123456789abcd").is_err());
        // El token no aparece en Debug.
        let shown = format!("{:?}", DuckDns::new("mi-pc", token).unwrap());
        assert!(!shown.contains("a1b2c3d4"));
    }
}
