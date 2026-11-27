//! Secretos guardados en disco con DPAPI de Windows (`CryptProtectData`, ámbito de usuario).
//!
//! Lo cifrado solo lo puede descifrar el MISMO usuario de Windows en la MISMA PC: copiar el
//! archivo a otra PC, o leerlo desde otra cuenta, no sirve de nada. No hace falta ninguna DLL
//! aparte (crypt32.dll es del sistema y la cubre `/DEPENDENTLOADFLAG` de build.rs).
//!
//! `entropy` separa los usos: un blob de la lista de equipos de confianza no se descifra como
//! libreta del visor ni al revés.

use std::io::{self, ErrorKind};

use windows::core::w;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// Copia lo que devolvió Windows y lo libera, borrándolo antes (puede ser texto en claro).
fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    if out.pbData.is_null() {
        return Vec::new();
    }
    unsafe {
        let data = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        std::ptr::write_bytes(out.pbData, 0, out.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
        data
    }
}

pub fn protect(plain: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(plain);
    let extra = blob(entropy);
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            w!("RemotoDeks"),
            Some(&extra),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    }
    .map_err(|error| io::Error::new(ErrorKind::Other, format!("DPAPI no pudo cifrar: {error}")))?;
    Ok(take(out))
}

pub fn unprotect(sealed: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
    let input = blob(sealed);
    let extra = blob(entropy);
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&extra),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    }
    .map_err(|error| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("DPAPI no pudo descifrar (¿otra PC, otro usuario o archivo dañado?): {error}"),
        )
    })?;
    Ok(take(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_tampering() {
        let secret = b"secreto de prueba \x00\x01\xff";
        let sealed = protect(secret, b"uso-a").unwrap();
        assert!(!sealed.windows(secret.len()).any(|w| w == secret), "quedó en claro");
        assert_eq!(unprotect(&sealed, b"uso-a").unwrap(), secret);
        // Otra "entropía" (otro uso): no se descifra.
        assert!(unprotect(&sealed, b"uso-b").is_err());
        // Un byte cambiado: no se descifra.
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(unprotect(&bad, b"uso-a").is_err());
        assert!(unprotect(b"basura", b"uso-a").is_err());
    }
}
