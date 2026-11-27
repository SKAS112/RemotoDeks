# RemotoDeks

Escritorio remoto propio para Windows, escrito en Rust: desde una PC se ve y se controla otra, al estilo de AnyDesk. Se distribuye como **un solo `.exe`**, sin instalador ni programas adicionales, pensado para PCs de oficina "limpias" y personas sin conocimientos técnicos.

## Qué hace

- **Conectar por ID** de 9 dígitos (a través de un servidor intermedio propio) o **por IP** directa (red local o Tailscale).
- **Dos modos de uso:**
  - *Soporte*: contraseña de un solo uso y la otra persona pulsa «Permitir».
  - *Acceso propio*: equipos de confianza emparejados una vez, después un clic en «Conectar».
- **Sesión:** video de la pantalla remota, teclado y ratón (incluidas Win y Alt+Tab), varias pantallas, portapapeles compartido, envío de archivos y chat.
- **En la PC compartida:** aviso de permiso, barra roja de «PC controlada» con «Terminar sesión» y registro de todo lo que pasa.
- **Reconexión automática** si la red se corta.

## Seguridad

- La contraseña nunca viaja por la red: el saludo usa **SPAKE2** (PAKE) y el canal va cifrado con **ChaCha20-Poly1305**, con claves distintas por sentido derivadas con HKDF.
- Contraseña de **un solo intento y un solo uso**; cualquier entrada antes del permiso rechaza la sesión.
- La conexión directa solo se acepta desde redes privadas o Tailscale.
- El servidor intermedio solo ve datos cifrados; su clave se genera al azar en cada instalación.
- Los secretos locales (equipos de confianza, libreta) se guardan cifrados con DPAPI.
- Protección contra *DLL planting*; nombres de archivo y de equipo saneados.

## Cómo está hecho

```
PC que controla (visor)            PC compartida (anfitrión)
  ventana egui                       captura DXGI ─▶ codificador por bloques
  gancho de teclado  ◀── canal cifrado ──▶  inyección SendInput
  decodificador de video   (relay propio o LAN/Tailscale)
```

- **Rust 2021**, runtime de C enlazado estáticamente (`+crt-static`): el `.exe` no depende de nada instalado.
- **Interfaz:** egui/eframe dibujando con Direct3D 12 (wgpu), con OpenGL de respaldo.
- **Video propio:** bloques de 64×64 que solo se envían si cambian, con detección de desplazamiento y compresión LZ4.
- **Protocolo binario propio** con tamaños validados antes de reservar memoria, y pruebas con datos aleatorios (*fuzzing*).
- **Servidor intermedio** (`remotodeks-relay`) que compila también para Linux como ejecutable estático.

Más detalle (módulos, librerías y decisiones de diseño) en [docs/PROYECTO.md](docs/PROYECTO.md).

## Compilar

Requisitos: Windows 10/11 y [Rust](https://rustup.rs/) estable.

```powershell
cargo test          # pruebas automáticas
.\compilar.ps1      # genera dist\RemotoDeks.exe (con -Tests corre antes las pruebas)
```

Servidor intermedio para Linux:

```powershell
cargo build --release --bin remotodeks-relay --target x86_64-unknown-linux-musl
```

En [deploy/oracle/](deploy/oracle/) hay un instalador de ejemplo como servicio de systemd.

## Uso rápido

1. Abre `RemotoDeks.exe` en las dos PCs.
2. En la PC que se va a compartir, pulsa «Compartir esta PC» y dile a la otra persona el ID y la contraseña.
3. En la otra PC, escribe el ID (o la IP), la contraseña y pulsa «Conectar».
4. En la PC compartida, acepta el aviso de permiso.

## Licencia

[MIT](LICENSE).
