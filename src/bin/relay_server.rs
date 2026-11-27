//! Servidor intermedio de RemotoDeks como programa aparte, pensado para correr en Linux
//! (p. ej. la máquina gratis de Oracle Cloud). Es el mismo código que `remotodeks relay` en
//! Windows: comparte `relay.rs`, `paths.rs` y `journal.rs`, sin nada de interfaz gráfica.
//!
//! Uso: remotodeks-relay [--port 47920] [--home CARPETA]
//!
//! La clave del servidor se crea sola la primera vez en CARPETA/relay-key.txt. Todo lo que
//! hay ahí es secreto: la carpeta debe ser legible solo por quien corre el servidor.

#![allow(dead_code)] // relay.rs también trae la parte de cliente, que aquí no se usa.

#[path = "../journal.rs"]
mod journal;
#[path = "../paths.rs"]
mod paths;
#[path = "../relay.rs"]
mod relay;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut port = relay::DEFAULT_PORT.to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                match args.get(i) {
                    Some(p) if p.parse::<u16>().is_ok() => port = p.clone(),
                    _ => {
                        eprintln!("--port necesita un número de puerto válido");
                        return ExitCode::from(2);
                    }
                }
            }
            "--home" => {
                i += 1;
                match args.get(i) {
                    Some(dir) => std::env::set_var("REMOTODEKS_HOME", dir),
                    None => {
                        eprintln!("--home necesita una carpeta");
                        return ExitCode::from(2);
                    }
                }
            }
            "-h" | "--help" | "help" => {
                println!("remotodeks-relay [--port 47920] [--home CARPETA]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("opción desconocida: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match journal::init() {
        Ok(path) => journal::info(&format!("registro en {}", path.display())),
        Err(error) => {
            eprintln!("error: no pude abrir el registro: {error}");
            return ExitCode::from(1);
        }
    }
    let key = match paths::relay_server_key() {
        Ok(key) => key,
        Err(error) => {
            journal::error(&error.to_string());
            return ExitCode::from(1);
        }
    };
    println!();
    println!("  Servidor intermedio de RemotoDeks (Linux).");
    println!("  En cada PC con Windows, relay.txt debe llevar:");
    println!();
    println!("    servidor=IP-PUBLICA-DE-ESTE-SERVIDOR:{port}");
    println!("    clave={}", relay::key_hex(&key));
    println!();
    if let Err(error) = relay::serve(&format!("0.0.0.0:{port}"), key) {
        journal::error(&error.to_string());
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
