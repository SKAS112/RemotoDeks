use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::paths;

/// Al pasar de este tamaño, el registro se renombra a `remotodeks.old.log` y empieza de cero.
/// Así nunca ocupa más de unos 10 MB, aunque el relay pase meses recibiendo basura.
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

struct Log {
    file: File,
    path: PathBuf,
    written: u64,
}

static LOG: Mutex<Option<Log>> = Mutex::new(None);

pub fn init() -> std::io::Result<PathBuf> {
    let dir = paths::app_dir()?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("remotodeks.log");
    let file = OpenOptions::new().create(true).append(true).open(&path)?;
    let written = file.metadata().map(|m| m.len()).unwrap_or(0);
    *LOG.lock().unwrap_or_else(|e| e.into_inner()) = Some(Log {
        file,
        path: path.clone(),
        written,
    });
    Ok(path)
}

pub fn info(message: &str) {
    write_line("INFO", message);
}

pub fn error(message: &str) {
    write_line("ERROR", message);
}

fn write_line(level: &str, message: &str) {
    let line = format!("{} {level} {message}", timestamp());
    if level == "ERROR" {
        // Sin pánico si la consola no existe o falla: el registro sigue en el archivo.
        let _ = writeln!(std::io::stderr(), "{line}");
    } else {
        let _ = writeln!(std::io::stdout(), "{line}");
    }
    let mut guard = LOG.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(log) = guard.as_mut() {
        if log.written > MAX_LOG_BYTES {
            rotate(log);
        }
        if writeln!(log.file, "{line}").is_ok() {
            log.written += line.len() as u64 + 1;
        }
        let _ = log.file.flush();
    }
}

fn rotate(log: &mut Log) {
    let old = log.path.with_extension("old.log");
    let _ = fs::remove_file(&old);
    let _ = fs::rename(&log.path, &old);
    if let Ok(file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log.path)
    {
        log.file = file;
    }
    log.written = 0;
}

#[cfg(windows)]
fn timestamp() -> String {
    use windows::Win32::System::SystemInformation::GetLocalTime;

    let now = unsafe { GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond
    )
}

/// Fuera de Windows (el servidor intermedio en Linux): hora UTC, calculada a mano para no
/// depender de ninguna librería. Algoritmo de fecha civil de Howard Hinnant.
#[cfg(not(windows))]
fn timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}
