//! `remotodeks relay-install`: deja el servidor intermedio funcionando solo, arrancando con
//! Windows, con lo mínimo de permisos. Pide administrador una vez (UAC).
//!
//! Qué hace y por qué:
//! 1. Copia el .exe a `C:\Program Files\RemotoDeks`: solo un administrador puede cambiarlo ahí.
//!    Si la tarea apuntara a Descargas, cualquier programa del usuario podría reemplazarlo.
//! 2. Carpeta de datos `C:\ProgramData\RemotoDeks-Relay` con permisos cerrados: solo
//!    LOCAL SERVICE (el relay) y administradores. La clave del relay vive ahí.
//! 3. Tarea programada al arrancar Windows, como LOCAL SERVICE (sin acceso a tus archivos),
//!    sin límite de duración y que se reinicia sola si falla.
//! 4. Firewall: borra reglas viejas de RemotoDeks y abre SOLO el puerto TCP del relay y SOLO
//!    para ese .exe.
//! 5. Deja listo `relay.txt` para esta PC y una copia en el Escritorio para las demás.
//!
//! Lo único manual: redirigir el puerto en el router (no se usa UPnP a propósito).

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::ddns::DuckDns;
use crate::relay;

const TASK_NAME: &str = "RemotoDeks Relay";
const RULE_NAME: &str = "RemotoDeks relay";

fn program_dir() -> PathBuf {
    let base = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    PathBuf::from(base).join("RemotoDeks")
}

pub fn data_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(base).join("RemotoDeks-Relay")
}

fn is_admin() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

/// Sin permisos de administrador, se relanza a sí mismo con UAC y termina.
fn elevate(args: &[String]) -> io::Result<()> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let params: String = args
        .iter()
        .map(|a| format!("\"{}\"", a.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w: Vec<u16> = params.encode_utf16().chain(Some(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(params_w.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if result.0 as isize <= 32 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no se concedió el permiso de administrador",
        ));
    }
    Ok(())
}

/// Herramienta de Windows por ruta absoluta (System32). Por nombre, Windows buscaría primero
/// junto al .exe, p. ej. en Descargas: un `netsh.exe` falso ahí se ejecutaría como
/// administrador durante la instalación (auditoría, setup.rs).
fn system_tool(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(format!("{name}.exe"))
}

fn run(program: &str, args: &[&str]) -> io::Result<String> {
    let out = Command::new(system_tool(program)).args(args).output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(io::Error::new(io::ErrorKind::Other, text.trim().to_string()))
    }
}

fn step(text: &str) {
    println!("  • {text}");
}

fn wait_enter() {
    print!("\nPulsa Enter para cerrar...");
    let _ = io::stdout().flush();
    let _ = io::stdin().lock().read_line(&mut String::new());
}

fn ask(question: &str) -> String {
    print!("{question}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
    line.trim().to_string()
}

/// ¿El archivo es de Administradores, SYSTEM o LOCAL SERVICE? (comparado por SID, no por
/// nombre, que cambia con el idioma de Windows).
fn trusted_owner(path: &Path) -> bool {
    let script = format!(
        "(Get-Acl -LiteralPath '{}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        path.to_string_lossy().replace('\'', "''")
    );
    let ps = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .is_some_and(|sid| matches!(sid.as_str(), "S-1-5-32-544" | "S-1-5-18" | "S-1-5-19"))
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn task_xml(exe: &Path, port: u16, data: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Servidor intermedio de RemotoDeks (escritorio remoto privado)</Description></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Relay"><UserId>S-1-5-19</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Relay"><Exec><Command>{exe}</Command><Arguments>relay --port {port} --home "{data}"</Arguments></Exec></Actions>
</Task>
"#,
        exe = xml_escape(&exe.to_string_lossy()),
        data = xml_escape(&data.to_string_lossy()),
    )
}

fn write_utf16(path: &Path, text: &str) -> io::Result<()> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    fs::write(path, bytes)
}

pub fn install(args: &[String], port: u16) -> ExitCode {
    if !is_admin() {
        println!("Se necesita permiso de administrador una sola vez. Acepta la ventana de Windows.");
        return match elevate(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        };
    }
    println!("\nInstalando el servidor intermedio de RemotoDeks (puerto {port})\n");
    let result = do_install(port);
    match &result {
        Ok(()) => {}
        Err(error) => eprintln!("\nNo se pudo terminar: {error}"),
    }
    wait_enter();
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn do_install(port: u16) -> io::Result<()> {
    // 1. Parar una instalación anterior para poder reemplazar el .exe.
    let _ = run("schtasks", &["/End", "/TN", TASK_NAME]);

    let exe_dir = program_dir();
    fs::create_dir_all(&exe_dir)?;
    let installed = exe_dir.join("remotodeks.exe");
    let current = std::env::current_exe()?;
    if current != installed {
        let mut copied = false;
        for _ in 0..10 {
            if fs::copy(&current, &installed).is_ok() {
                copied = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        if !copied {
            fs::copy(&current, &installed)?;
        }
    }
    step(&format!("Programa copiado a {}", installed.display()));

    // 2. Carpeta de datos con permisos cerrados. Si ya existía (quizá creada por un usuario
    //    sin privilegios), primero se le quita la propiedad y se rehacen los permisos de
    //    TODO su contenido.
    let data = data_dir();
    let existed = data.exists();
    fs::create_dir_all(&data)?;
    let data_s = data.to_string_lossy().to_string();
    // Orden importante: 1) dueño = Administradores en todo; 2) todo vuelve a heredar (borra
    // permisos sueltos que alguien hubiera puesto en archivos); 3) AL FINAL se cierra la
    // carpeta, y como todo hereda de ella, queda cerrado también lo de adentro.
    run("icacls", &[&data_s, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"])?;
    run("icacls", &[&data_s, "/reset", "/T", "/C", "/Q"])?;
    run(
        "icacls",
        &[
            &data_s,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F", // Administradores
            "*S-1-5-18:(OI)(CI)F",     // SYSTEM
            "*S-1-5-19:(OI)(CI)M",     // LOCAL SERVICE (el relay)
            "/Q",
        ],
    )?;
    step(&format!(
        "Datos en {} (solo el servicio y administradores pueden leerlos)",
        data.display()
    ));

    // Clave: se reutiliza la que ya tenías, para no romper los relay.txt ya repartidos.
    // Pero si la carpeta ya existía antes, una clave que estuviera ahí pudo dejarla otra
    // persona (y la conocería): en ese caso se genera una nueva.
    let key_path = data.join("relay-key.txt");
    if existed && key_path.exists() && !trusted_owner(&key_path) {
        fs::remove_file(&key_path)?;
        step("Aviso: había una clave de origen desconocido; se descarta y se genera otra");
    }
    if !key_path.exists() {
        let previous = crate::paths::app_dir()
            .ok()
            .map(|dir| dir.join("relay-key.txt"))
            .filter(|p| p.exists());
        match previous {
            Some(old) => {
                fs::copy(&old, &key_path)?;
                step("Clave del servidor: se conserva la que ya tenías");
            }
            None => {
                let mut key = [0u8; 32];
                getrandom::getrandom(&mut key)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                fs::write(&key_path, format!("{}\n", relay::key_hex(&key)))?;
                step("Clave del servidor: generada una nueva");
            }
        }
    } else {
        step("Clave del servidor: se conserva la existente");
    }
    let key = relay::parse_key(fs::read_to_string(&key_path)?.trim()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "la clave guardada no es válida")
    })?;

    // DuckDNS (opcional).
    let mut public_name = None;
    if let Some(existing) = crate::ddns::load(&data) {
        step(&format!("DuckDNS ya configurado: {}", existing.host()));
        public_name = Some(existing.host());
    } else {
        println!();
        println!("  ¿Tu IP pública cambia? DuckDNS (gratis) da un nombre fijo que la sigue.");
        println!("  Crea una cuenta en https://www.duckdns.org, agrega un dominio y copia el token.");
        let domain = ask("  Dominio de DuckDNS (Enter para omitir): ");
        if !domain.is_empty() {
            let token = ask("  Token de DuckDNS: ");
            match DuckDns::new(&domain, &token) {
                Ok(config) => {
                    match crate::ddns::update(&config) {
                        Ok(ip) => step(&format!("DuckDNS probado: {} → {ip}", config.host())),
                        Err(error) => step(&format!(
                            "Aviso: DuckDNS no respondió bien ({error}). Se reintentará solo."
                        )),
                    }
                    fs::write(data.join("relay-server.txt"), config.to_file())?;
                    public_name = Some(config.host());
                }
                Err(error) => step(&format!("DuckDNS omitido: {error}")),
            }
        }
        println!();
    }

    // 4. Firewall: fuera las reglas viejas, una sola regla estrecha.
    let _ = run(
        "netsh",
        &["advfirewall", "firewall", "delete", "rule", "name=remotodeks.exe"],
    );
    let _ = run(
        "netsh",
        &["advfirewall", "firewall", "delete", "rule", &format!("name={RULE_NAME}")],
    );
    run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME}"),
            "dir=in",
            "action=allow",
            &format!("program={}", installed.display()),
            "protocol=TCP",
            &format!("localport={port}"),
            "profile=any",
            "enable=yes",
        ],
    )?;
    step(&format!(
        "Firewall: abierto solo el puerto TCP {port} y solo para RemotoDeks (reglas viejas borradas)"
    ));

    // 3. Tarea al arrancar Windows, como LOCAL SERVICE. El XML se escribe en la carpeta ya
    //    cerrada, no en %TEMP%: ahí otro programa del usuario podría cambiarlo justo antes de
    //    registrarlo y lograr que se ejecute lo suyo como servicio (auditoría, setup.rs).
    let xml_path = data.join("tarea.xml");
    write_utf16(&xml_path, &task_xml(&installed, port, &data))?;
    let created = run(
        "schtasks",
        &[
            "/Create",
            "/TN",
            TASK_NAME,
            "/XML",
            &xml_path.to_string_lossy(),
            "/F",
        ],
    );
    let _ = fs::remove_file(&xml_path);
    created?;
    run("schtasks", &["/Run", "/TN", TASK_NAME])?;
    step("Arranca solo con Windows (cuenta LOCAL SERVICE, se reinicia si falla) y ya está corriendo");
    step("La PC no se suspenderá mientras el servidor esté encendido (la pantalla sí puede apagarse)");

    // 5. relay.txt para esta PC y para las demás.
    let key_hex = relay::key_hex(&key);
    if let Ok(dir) = crate::paths::app_dir() {
        let _ = fs::create_dir_all(&dir);
        let local = dir.join("relay.txt");
        if !local.exists() {
            fs::write(
                &local,
                format!("servidor=127.0.0.1:{port}\nclave={key_hex}\n"),
            )?;
            step("Esta PC ya puede compartir y conectar por el servidor (relay.txt local creado)");
        }
    }
    let server = public_name.unwrap_or_else(|| "TU-IP-PUBLICA".into());
    let for_others = format!(
        "# Copia este archivo junto a remotodeks.exe en las demás PCs.\n\
         # La clave es secreta: no lo publiques.\n\
         servidor={server}:{port}\nclave={key_hex}\n"
    );
    let desktop = std::env::var("USERPROFILE")
        .map(|home| PathBuf::from(home).join("Desktop").join("relay.txt"))
        .ok();
    if let Some(desktop) = desktop.filter(|p| p.parent().is_some_and(Path::exists)) {
        fs::write(&desktop, &for_others)?;
        step(&format!("Para las demás PCs: {}", desktop.display()));
        step("  Lleva ese archivo a cada PC (USB o en mano) y BÓRRALO del Escritorio después:");
        step("  contiene la clave del servidor. No lo mandes por correo ni chat sin cifrar.");
    }

    println!("\n  Listo. Falta UN paso manual, en el router de esta red:");
    println!(
        "    Redirige el puerto {port}/TCP hacia esta PC ({}).",
        crate::host::lan_ip()
    );
    println!("    Y reserva esa IP para esta PC (reserva DHCP), para que no cambie.");
    if server == "TU-IP-PUBLICA" {
        println!("    En relay.txt del Escritorio cambia TU-IP-PUBLICA por tu IP pública.");
    }
    println!("  Para quitarlo todo: remotodeks relay-uninstall");
    Ok(())
}

pub fn uninstall(args: &[String]) -> ExitCode {
    if !is_admin() {
        println!("Se necesita permiso de administrador. Acepta la ventana de Windows.");
        return match elevate(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(1)
            }
        };
    }
    println!("\nQuitando el servidor intermedio de RemotoDeks\n");
    let _ = run("schtasks", &["/End", "/TN", TASK_NAME]);
    match run("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]) {
        Ok(_) => step("Tarea de arranque borrada"),
        Err(_) => step("No había tarea de arranque"),
    }
    let _ = run(
        "netsh",
        &["advfirewall", "firewall", "delete", "rule", &format!("name={RULE_NAME}")],
    );
    step("Regla de firewall borrada: el puerto queda cerrado");
    let installed = program_dir().join("remotodeks.exe");
    if std::env::current_exe().ok().as_deref() != Some(installed.as_path()) {
        let _ = fs::remove_dir_all(program_dir());
        step("Programa borrado de Program Files");
    }
    step(&format!(
        "Se conserva {} (la clave), para que una reinstalación no rompa los relay.txt repartidos",
        data_dir().display()
    ));
    println!("  Quita también la redirección del puerto en el router.");
    wait_enter();
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_definition_is_least_privilege_and_unlimited() {
        let xml = task_xml(
            Path::new(r"C:\Program Files\RemotoDeks\remotodeks.exe"),
            47920,
            Path::new(r"C:\ProgramData\RemotoDeks-Relay"),
        );
        assert!(xml.contains("<UserId>S-1-5-19</UserId>"), "debe correr como LOCAL SERVICE");
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("relay --port 47920 --home"));
        assert!(xml_escape("a&b<c>\"").eq("a&amp;b&lt;c&gt;&quot;"));
    }
}
