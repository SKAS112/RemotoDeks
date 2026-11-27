// Sin consola negra al abrir la ventana con doble clic. Los comandos de terminal
// (host, relay, help) se enganchan a la consola desde la que se lanzaron.
#![cfg_attr(not(test), windows_subsystem = "windows")]

mod awake;
mod book;
mod capture;
mod clipboard;
mod ddns;
mod delta;
mod dpapi;
#[cfg(test)]
mod fuzz;
mod host;
mod input;
mod journal;
mod kb;
mod paths;
mod proto;
mod relay;
mod secure;
mod session;
mod setup;
mod slot;
mod tailnet;
mod transfer;
mod trust;
mod view;

use std::process::ExitCode;

/// Con `windows_subsystem = "windows"` no hay consola. Si se lanzó desde una terminal con un
/// comando, se usa esa; si no había ninguna (p. ej. un acceso directo a `relay`), se abre una.
fn attach_console(allow_new: bool) {
    use windows::Win32::System::Console::{AllocConsole, AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() && allow_new {
            let _ = AllocConsole();
        }
    }
}

/// Con "edición rápida", seleccionar texto en la consola congela al programa que escribe en
/// ella. Para el relay eso pararía a todos los clientes: se desactiva.
fn disable_quick_edit() {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_EXTENDED_FLAGS,
        ENABLE_QUICK_EDIT_MODE, STD_INPUT_HANDLE,
    };
    unsafe {
        if let Ok(input) = GetStdHandle(STD_INPUT_HANDLE) {
            let mut mode = CONSOLE_MODE::default();
            if GetConsoleMode(input, &mut mode).is_ok() {
                let _ = SetConsoleMode(input, (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS);
            }
        }
    }
}

/// Las DLL que se carguen desde ahora se buscan solo en System32, nunca junto al .exe ni en
/// la carpeta actual (auditoría F-02; las de antes de `main` las cubre build.rs).
fn harden_dll_search() {
    use windows::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn main() -> ExitCode {
    harden_dll_search();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `--home DIR`: carpeta de datos propia (la usa el relay instalado como LOCAL SERVICE).
    if let Some(i) = args.iter().position(|a| a == "--home") {
        if let Some(dir) = args.get(i + 1) {
            std::env::set_var("REMOTODEKS_HOME", dir);
        }
    }
    let background = args.iter().any(|a| a == "--home");
    if args.first().is_some_and(|arg| arg != "view") {
        // El relay instalado corre sin nadie mirando: no abre una consola.
        attach_console(!background);
    }
    match args.first().map(String::as_str) {
        Some("relay-install") => {
            let port = args
                .iter()
                .position(|a| a == "--port")
                .and_then(|i| args.get(i + 1))
                .and_then(|p| p.parse().ok())
                .unwrap_or(relay::DEFAULT_PORT);
            let _ = journal::init();
            return setup::install(&args, port);
        }
        Some("relay-uninstall") => {
            let _ = journal::init();
            return setup::uninstall(&args);
        }
        _ => {}
    }
    enable_dpi();
    match journal::init() {
        Ok(path) => journal::info(&format!(
            "registro en {} · RemotoDeks {} (versión {}) · {}",
            path.display(),
            env!("CARGO_PKG_VERSION"),
            env!("REMOTODEKS_BUILD"),
            std::env::current_exe()
                .map(|exe| exe.display().to_string())
                .unwrap_or_default()
        )),
        Err(error) => {
            eprintln!("error: no pude abrir el registro: {error}");
            return ExitCode::from(1);
        }
    }
    if let Err(error) = paths::ensure_key() {
        journal::error(&error.to_string());
        return ExitCode::from(1);
    }

    match parse_args() {
        Ok(Command::Host {
            addr,
            once,
            relay,
            lan,
            unattended,
        }) => {
            // Sin ventana nadie puede pulsar "Permitir": quien lo lance así debe pedirlo a
            // propósito, nunca por descuido (auditoría F-01).
            if !unattended {
                eprintln!(
                    "\n  `remotodeks host` deja controlar esta PC SIN pedir permiso en pantalla.\n  \
                     Si eso es lo que quieres (una PC sin nadie enfrente), añade --sin-permiso.\n  \
                     Para compartir con permiso, abre RemotoDeks con doble clic.\n"
                );
                return ExitCode::from(2);
            }
            println!();
            println!("  ATENCIÓN: modo SIN PERMISO. Quien tenga la contraseña controla esta PC");
            println!("  sin que nadie lo acepte. Cada contraseña sirve para UNA conexión.");
            journal::info("anfitrión en modo consola SIN permiso (--sin-permiso)");
            // La contraseña fija viene de una variable de entorno, nunca de la línea de
            // comandos: los argumentos los puede leer cualquier programa de la PC.
            let password = match std::env::var("REMOTODEKS_PASSWORD") {
                Ok(pw) if pw.trim().len() >= 8 => pw.trim().to_string(),
                Ok(_) => {
                    eprintln!("REMOTODEKS_PASSWORD debe tener al menos 8 caracteres");
                    return ExitCode::from(2);
                }
                Err(_) => secure::new_password(),
            };
            let config = match paths::relay_config() {
                Ok(config) => config.map(|mut config| {
                    if let Some(addr) = relay {
                        config.addr = addr;
                    }
                    config
                }),
                Err(error) => {
                    journal::error(&error);
                    None
                }
            };
            let generation = host::current_generation();
            awake::while_sharing(generation);
            let has_relay = config.is_some();
            match (paths::machine_id(), config) {
                (Ok(id), Some(config)) => {
                    println!();
                    println!("  ID:          {}", paths::format_id(id));
                    println!("  Contraseña:  {password}");
                    println!("  Servidor:    {}", config.addr);
                    println!();
                    let pw = password.clone();
                    let relay_thread = std::thread::spawn(move || {
                        host::run_relay(
                            &config,
                            id,
                            &pw,
                            std::sync::Arc::new(|text: &str| journal::info(text)),
                            generation,
                        )
                    });
                    // Sin --lan ni --addr, esta PC solo es alcanzable por el servidor intermedio.
                    if !lan && addr.is_none() {
                        let _ = relay_thread.join();
                        return ExitCode::SUCCESS;
                    }
                }
                (Err(error), _) => journal::error(&format!("no pude calcular el ID: {error}")),
                (_, None) => {
                    println!("\n  Sin servidor intermedio: solo red local.");
                    println!("  Contraseña:  {password}\n");
                }
            }
            if has_relay && !lan && addr.is_none() {
                return ExitCode::from(1);
            }
            let result = match addr {
                Some(addr) => host::run(&addr, once, &password),
                None => host::run_lan(once, &password),
            };
            if let Err(error) = result {
                journal::error(&error.to_string());
                return ExitCode::from(1);
            }
        }
        Ok(Command::Relay { addr }) => {
            let key = match paths::relay_server_key() {
                Ok(key) => key,
                Err(error) => {
                    journal::error(&error.to_string());
                    return ExitCode::from(1);
                }
            };
            let port = addr.rsplit(':').next().unwrap_or("47920");
            // Sin suspensión mientras el relay corre: si la PC se duerme, ningún ID funciona.
            let _awake = awake::KeepAwake::on();
            if let Some(dns) = paths::app_dir().ok().and_then(|dir| ddns::load(&dir)) {
                ddns::spawn(dns);
            }
            if !background {
                disable_quick_edit();
                println!();
                println!("  Servidor intermedio de RemotoDeks.");
                println!("  En CADA PC que va a compartir o conectar, crea relay.txt");
                println!("  (junto al .exe o en %LOCALAPPDATA%\\RemotoDeks) con estas dos líneas:");
                println!();
                println!("    servidor=TU-IP-PUBLICA-O-DOMINIO:{port}");
                println!("    clave={}", relay::key_hex(&key));
                println!();
                println!("  En esta misma PC usa servidor=127.0.0.1:{port}.");
                println!("  La clave es secreta: quien no la tenga no puede usar este servidor.");
                println!("  Para dejarlo instalado y arrancando con Windows: remotodeks relay-install");
                println!();
            }
            if let Err(error) = relay::serve(&addr, key) {
                journal::error(&error.to_string());
                return ExitCode::from(1);
            }
        }
        Ok(Command::View { addr }) => {
            if let Err(error) = view::run(addr) {
                journal::error(&error.to_string());
                return ExitCode::from(1);
            }
        }
        Err(Parse::Help) => {
            print!("{}", help_text());
        }
        Err(Parse::Invalid(message)) => {
            eprintln!("{message}\n");
            eprint!("{}", help_text());
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn enable_dpi() {
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };

    unsafe {
        if let Err(error) =
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)
        {
            eprintln!("aviso: no pude activar el DPI por monitor: {error}");
        }
    }
}

enum Command {
    Host {
        addr: Option<String>,
        once: bool,
        relay: Option<String>,
        lan: bool,
        /// `--sin-permiso`: confirmación explícita de que no se pedirá permiso en pantalla.
        unattended: bool,
    },
    Relay {
        addr: String,
    },
    View {
        addr: Option<String>,
    },
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, Parse> {
    args.next()
        .ok_or_else(|| Parse::Invalid(format!("falta el valor de {flag}")))
}

enum Parse {
    Help,
    Invalid(String),
}

fn parse_args() -> Result<Command, Parse> {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return Ok(Command::View { addr: None });
    };
    match command.as_str() {
        "help" | "--help" | "-h" => Err(Parse::Help),
        "host" => {
            let mut addr = None;
            let mut once = false;
            let mut relay = None;
            let mut lan = false;
            let mut unattended = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--once" => once = true,
                    "--lan" => lan = true,
                    "--sin-permiso" => unattended = true,
                    "--addr" => addr = Some(value(&mut args, "--addr")?),
                    "--relay" => relay = Some(value(&mut args, "--relay")?),
                    "--password" => {
                        return Err(Parse::Invalid(
                            "--password ya no existe: usa la variable REMOTODEKS_PASSWORD \
                             (la línea de comandos la puede leer cualquier programa)"
                                .to_string(),
                        ));
                    }
                    other => {
                        return Err(Parse::Invalid(format!("opción desconocida: {other}")));
                    }
                }
            }
            Ok(Command::Host {
                addr,
                once,
                relay,
                lan,
                unattended,
            })
        }
        "relay" => {
            let mut addr = format!("0.0.0.0:{}", relay::DEFAULT_PORT);
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--addr" => addr = value(&mut args, "--addr")?,
                    "--port" => {
                        let port = value(&mut args, "--port")?;
                        port.parse::<u16>().map_err(|_| {
                            Parse::Invalid(format!("puerto inválido: {port}"))
                        })?;
                        addr = format!("0.0.0.0:{port}");
                    }
                    // Ya se aplicó al arrancar (antes de abrir el registro).
                    "--home" => {
                        value(&mut args, "--home")?;
                    }
                    other => {
                        return Err(Parse::Invalid(format!("opción desconocida: {other}")));
                    }
                }
            }
            Ok(Command::Relay { addr })
        }
        "view" => {
            let mut addr = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--window" => {}
                    // Lanzado al iniciar Windows (si la persona lo marcó): ventana minimizada.
                    "--inicio" => {}
                    "--addr" | "--id" => addr = Some(value(&mut args, &arg)?),
                    other => {
                        return Err(Parse::Invalid(format!("opción desconocida: {other}")));
                    }
                }
            }
            Ok(Command::View { addr })
        }
        other => Err(Parse::Invalid(format!("comando desconocido: {other}"))),
    }
}

fn help_text() -> String {
    "\
RemotoDeks — escritorio remoto personal

Uso:
  remotodeks
  remotodeks host  --sin-permiso [--relay SERVIDOR:PUERTO] [--lan] [--once] [--addr IP:PUERTO]
  remotodeks view  [--id 123456789 | --addr IP:PUERTO]
  remotodeks relay [--port 47920]
  remotodeks relay-install [--port 47920]
  remotodeks relay-uninstall

Sin argumentos se abre la ventana. Desde ahí puedes conectar o compartir esta PC.
  host   comparte esta PC: muestra su ID y una contraseña nueva.
         Se registra en el servidor intermedio (para otras redes). Con --lan
         también escucha en la red local, puerto 47900 a 47910. Sin ventana NO
         se pide permiso al entrar, por eso exige --sin-permiso: úsalo solo en
         PCs sin nadie enfrente. Cada contraseña sirve para una sola conexión
         (o un solo intento fallido): después hay que volver a lanzarlo.
  view   abre la ventana y conecta a ese ID o dirección
  relay  corre el servidor intermedio. Va en una PC con IP pública o con el
         puerto 47920/TCP redirigido en su router.
  relay-install    deja el servidor intermedio instalado: arranca con Windows
         como LOCAL SERVICE, abre solo su puerto en el firewall, no deja que la
         PC se suspenda, actualiza DuckDNS (opcional) y crea los relay.txt.
         Pide administrador una vez. Lo único manual: el puerto en el router.
  relay-uninstall  lo quita todo y cierra el puerto (conserva la clave).

Servidor intermedio: se lee de relay.txt junto al .exe o de
%LOCALAPPDATA%\\RemotoDeks\\relay.txt, con dos líneas:
  servidor=midominio.duckdns.org:47920
  clave=<la que muestra `remotodeks relay`>
o de las variables REMOTODEKS_RELAY y REMOTODEKS_RELAY_KEY.
Contraseña fija del anfitrión (opcional): variable REMOTODEKS_PASSWORD.
  --once cierra el anfitrión cuando termina esa sesión
  --addr fija la dirección local, si no quieres la automática

Pantalla completa: botón o Ctrl+Alt+Mayús+W. Vuelve a la ventana con bordes con el mismo atajo.
Salir: Ctrl+Alt+Mayús+Q
Cambiar de pantalla remota: botones < > o Ctrl+Alt+Mayús+Izquierda/Derecha
"
    .to_string()
}
