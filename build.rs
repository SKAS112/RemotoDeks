//! Protección contra DLL falsas (auditoría F-02).
//!
//! El .exe se reparte suelto y suele ejecutarse desde Descargas. Windows, al arrancar un
//! programa, busca algunas de sus DLL (winhttp, dwmapi, uxtheme, d3d11...) primero en la
//! carpeta del .exe: una `winhttp.dll` falsa dejada en Descargas se cargaría dentro de
//! RemotoDeks, y con `relay-install` incluso como administrador.
//!
//! `/DEPENDENTLOADFLAG:0x800` (LOAD_LIBRARY_SEARCH_SYSTEM32) marca el .exe para que Windows
//! busque esas DLL solo en System32. Cubre las que se cargan ANTES de `main`; las que se
//! cargan después las cubre `SetDefaultDllDirectories` al empezar `main`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Qué versión es este .exe: el commit con el que se compiló (y si había cambios sin
    // guardar). Se anota al arrancar, para saber siempre qué .exe se abrió.
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let commit = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "desconocido".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|s| !s.is_empty());
    let build = if dirty { format!("{commit}+cambios") } else { commit };
    println!("cargo:rustc-env=REMOTODEKS_BUILD={build}");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    // Solo el enlazador de Microsoft entiende la opción; el relay para Linux no la necesita.
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-arg-bin=remotodeks=/DEPENDENTLOADFLAG:0x800");
    }
}
