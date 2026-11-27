# RemotoDeks: qué es, cómo está hecho y con qué

Documento de referencia para evaluar un rediseño de la interfaz y las librerías con las que se podría hacer. Estado a 19 de noviembre de 2026 (rama `funciones-trabajo`).

---

## 1. Qué hace el proyecto

RemotoDeks es un **escritorio remoto propio**, del estilo de AnyDesk: desde una PC se ve y se controla otra. Está pensado para oficinas con PCs de Windows "limpias" y personas sin conocimientos técnicos. Se reparte como **un solo `.exe` suelto**, sin instalador ni programas adicionales.

### Dos formas de usarlo

| Flujo | Situación | Cómo se entra |
|---|---|---|
| **A. Soporte** | Alguien está frente a la otra PC y necesita ayuda | ID o IP + contraseña de un solo uso + la otra persona pulsa «Permitir» |
| **B. Acceso propio** | Entrar a tu otra PC sin nadie enfrente | Equipo de confianza: emparejado una vez, después un clic en «Conectar» |

### Funciones actuales

**Conectar**
- Por **ID de 9 dígitos** (a través de un servidor intermedio propio, el *relay*) o por **IP** directa (red local o Tailscale).
- **Libreta «Mis equipos»**: equipos guardados, recientes y de confianza; nunca guarda contraseñas.
- **Lista de Tailscale**: las PCs Windows de tu red Tailscale con su estado (en línea / sin conexión).
- **Equipos de confianza**: entran sin contraseña; opcionalmente sin que nadie acepte; se pueden quitar.
- **Reconexión automática** si la red se corta (30 s, con un secreto de un solo uso).

**Durante la sesión**
- Video de la pantalla remota: solo se envían los bloques de 64×64 que cambian.
- Teclado y ratón remotos, forma del cursor remoto (manita, flechas…).
- Varias pantallas, pantalla completa, menú de atajos (Administrador de tareas, Alt+Tab, Win+R, bloquear la PC).
- Portapapeles de texto compartido, envío de archivos arrastrándolos, chat.

**En la PC que se comparte**
- Contraseña de un solo intento y un solo uso (se regenera solo con clic manual).
- Aviso de permiso en pantalla y **barra roja de «PC controlada»** con «Terminar sesión».
- Registro de todo lo que pasa (`%LOCALAPPDATA%\RemotoDeks\remotodeks.log`).
- Opciones: escuchar a los equipos de confianza aunque no se comparta, abrir al iniciar Windows.

**Servidor intermedio (relay)**
- Un programa aparte que empareja visor y anfitrión por ID. Corre en Windows o en Linux (p. ej. una VM gratuita de Oracle Cloud). Solo ve datos cifrados.

---

## 2. Lenguaje: Rust

- **Rust, edición 2021**, compilado con `rustc 1.98.1`.
- **Por qué Rust aquí:**
  - Produce **un `.exe` autónomo**: el runtime de C va dentro (`+crt-static` en `.cargo/config.toml`), no hace falta instalar nada en la PC de destino.
  - Seguridad de memoria: casi todo el código que procesa datos de la red no puede tener desbordamientos de búfer.
  - Rendimiento suficiente para codificar video en tiempo real sin aceleración por hardware.
- **Plataformas:** la aplicación es solo para **Windows** (usa muchas APIs de Win32). El relay compila también para **Linux** (`x86_64-unknown-linux-musl`, ejecutable estático de ~0,6 MB).
- **Tamaño del código:** unas 18 300 líneas en 25 archivos, con 108 pruebas automáticas.

---

## 3. Arquitectura

```mermaid
flowchart LR
    subgraph Visor["PC que controla (visor)"]
        V1[Ventana egui] --> V2[Gancho de teclado<br/>WH_KEYBOARD_LL]
        V1 --> V3[Decodificador de video<br/>delta.rs]
    end
    subgraph Anfitrion["PC compartida (anfitrión)"]
        H1[Captura de pantalla<br/>DXGI] --> H2[Codificador por bloques<br/>delta.rs]
        H3[Inyección de teclado y ratón<br/>SendInput]
        H4[Permiso y barra roja]
    end
    Visor <-->|"Canal cifrado SPAKE2 + ChaCha20-Poly1305"| R{{"Relay propio<br/>o conexión directa<br/>(LAN / Tailscale)"}}
    R <--> Anfitrion
```

- **Un mismo `.exe` hace de todo**: visor, anfitrión, y relay (con `remotodeks relay`).
- **Protocolo propio** (versión 7, en `proto.rs`): mensajes binarios con tamaños validados antes de reservar memoria.
- **Cifrado**: la contraseña nunca viaja; se usa SPAKE2 (intercambio de claves con contraseña) y después ChaCha20-Poly1305 con claves distintas por sentido.

---

## 4. Librerías

### Interfaz gráfica

| Librería | Versión | Para qué sirve | Nota |
|---|---|---|---|
| **eframe** | 0.31.1 | El "marco": crea la ventana, arranca el bucle y une egui con el dibujo en GPU | Fijada a propósito (`=0.31.1`): la API cambia entre versiones |
| **egui** | 0.31.1 | La interfaz en sí: botones, cajas de texto, tarjetas, avisos | GUI de **modo inmediato** (ver sección 6) |
| **egui-wgpu** + **wgpu** | 0.31.1 / 24.0.5 | Dibuja con la tarjeta gráfica (Direct3D 12) | Principal |
| **egui_glow** | 0.31.1 | Dibujo con OpenGL | Respaldo si Direct3D 12 falla (VMs, drivers básicos) |
| **winit** | 0.30.13 | Abre la ventana y recibe teclado y ratón de Windows | Causó el fallo del teclado remoto (ver 6.3) |
| **egui-phosphor** | 0.9.0 | Iconos (familia [Phosphor](https://phosphoricons.com/), variante *Regular*) | Fijada |

### Sistema operativo

| Librería | Versión | Para qué sirve |
|---|---|---|
| **windows** (windows-rs, de Microsoft) | 0.61.3 | Acceso a la API de Windows: captura DXGI/Direct3D 11, GDI, SendInput, gancho de teclado, portapapeles, DPAPI, registro, energía, bloqueo de la PC, WinHTTP (DuckDNS) |

### Seguridad y red

| Librería | Versión | Para qué sirve |
|---|---|---|
| **spake2** | 0.4.0 | Saludo con contraseña sin enviarla (PAKE) |
| **chacha20poly1305** | 0.10.1 | Cifrado autenticado del canal |
| **hkdf** + **hmac** | 0.12.4 / 0.12.1 | Derivar claves por sentido; firmas del relay |
| **sha2** | 0.10.9 | SHA-256 (verificar archivos enviados, identificadores) |
| **getrandom** | 0.2.17 | Números aleatorios del sistema (contraseñas, secretos) |
| **lz4_flex** | 0.11.6 | Compresión rápida del video |

Todas son de la familia **RustCrypto** o crates muy usados y escritos en Rust puro: no añaden DLLs.

### Hecho en casa (sin librería)

- **Codificador de video por bloques** (`delta.rs`): bloques 64×64, XOR, detección de scroll.
- **Lector JSON mínimo** (`tailnet.rs`) para leer la salida de Tailscale sin añadir dependencias.
- **Protocolo y relay** (`proto.rs`, `relay.rs`).

---

## 5. Módulos del código

| Archivo | Líneas | Qué hace |
|---|---:|---|
| `view.rs` | 4 275 | **Toda la interfaz**: inicio, conectar, sesión, barra roja, chat, libreta, demos |
| `host.rs` | 3 604 | Anfitrión: escucha, contraseña, permiso, sesión, reconexión, emparejado |
| `proto.rs` | 1 262 | Protocolo binario y sus límites |
| `relay.rs` | 1 224 | Servidor intermedio |
| `delta.rs` | 755 | Video por bloques (codificar y decodificar) |
| `trust.rs` | 752 | Equipos de confianza, nombre del equipo, opciones de arranque |
| `secure.rs` | 712 | SPAKE2 y canal cifrado |
| `kb.rs` | 657 | Gancho de teclado del visor |
| `tailnet.rs` | 654 | Lista de equipos de Tailscale y búsqueda de puerto |
| `transfer.rs` | 584 | Recepción de archivos (nombres saneados, Mark of the Web) |
| `capture.rs` | 540 | Captura de pantalla (DXGI, GDI) y forma del cursor |
| `setup.rs` | 470 | Instalar el relay como tarea de Windows |
| `main.rs` | 420 | Arranque, línea de comandos, protecciones del proceso |
| `book.rs` | 375 | Libreta «Mis equipos» (cifrada con DPAPI) |
| `fuzz.rs` | 341 | Pruebas con datos aleatorios |
| `paths.rs` | 282 | Carpetas, ID de la máquina, configuración del relay |
| `ddns.rs` | 262 | DuckDNS (IP pública cambiante del relay) |
| `session.rs` | 260 | Saludo de sesión y versión del protocolo |
| `input.rs` | 226 | Inyección de teclado y ratón |
| `clipboard.rs` | 219 | Portapapeles compartido |
| `journal.rs` | 112 | Registro |
| `dpapi.rs` | 100 | Cifrado de secretos con DPAPI |
| `slot.rs` | 77 | Buzón de "último fotograma" entre hilos |
| `awake.rs` | 41 | Evitar que la PC se suspenda mientras se comparte |
| `bin/relay_server.rs` | 85 | Ejecutable del relay para Linux |

---

## 6. Lo que importa para un rediseño

### 6.1 Cómo está hecha la interfaz hoy

- **Modo inmediato (egui).** No hay HTML ni archivos de diseño. Cada fotograma (hasta 60 por segundo) el código **vuelve a describir toda la pantalla** y egui la dibuja. Ventajas: simple, rápido, cero estado escondido. Inconvenientes: el diseño se escribe en Rust, no en CSS; las animaciones y los diseños complejos cuestan más.
- **Todo está en `view.rs`.** Funciones principales por pantalla:
  - `home` → inicio; `share_card` (Esta PC), `connect_card` (Conectar a otra PC), `trusted_card` (Equipos de confianza), `book_card` (Mis equipos + Tailscale).
  - `session` / `toolbar_contents` / `floating_toolbar` → pantalla de sesión y su barra.
  - `host_overlays` → aviso de permiso y barra roja de la PC compartida.
  - `chat_view`, `upload_panel`, `reconnecting_overlay`, avisos (*toasts*).
- **Estilo actual** (tema oscuro único, definido en `setup_style` y constantes al principio de `view.rs`):

  | Token | Color | Uso |
  |---|---|---|
  | `BG` | `#0D1015` | Fondo |
  | `SURFACE` / `SURFACE_2` | `#151A21` / `#1E252F` | Tarjetas / filas |
  | `BORDER` | `#2A323E` | Bordes |
  | `TEXT` / `MUTED` | `#E6EAF0` / `#8B96A5` | Texto / texto secundario |
  | `ACCENT` / `ACCENT_HOVER` | `#3B82F6` / `#609AFF` | Botones principales |
  | `SUCCESS` / `WARNING` / `DANGER` | `#22C55E` / `#F59E0B` / `#EF4444` | Estados |

- **Tipografía:** Segoe UI (normal y negrita) cargada de `C:\Windows\Fonts` en tiempo de ejecución; si faltara, la fuente propia de egui. Iconos Phosphor.
- **Ver la interfaz sin tocar el escritorio:** el modo demostración (solo compilación de desarrollo) abre la ventana fuera de pantalla con datos de ejemplo:
  `REMOTODEKS_DEMO=home|share|connect|session|menu|banner|consent|tailnet|trust-home|…`
  Útil para revisar un rediseño con capturas.

### 6.2 Restricciones que cualquier diseño o librería debe respetar

1. **Un solo `.exe`, sin instalar nada.** Nada de runtimes extra (.NET, Java, Windows App SDK). Las fuentes se cargan de Windows o se incrustan.
2. **Video fluido dentro de la ventana.** La pantalla remota es una textura de GPU que se actualiza **por trozos** (`set_partial`) hasta 30 veces por segundo. La librería elegida tiene que permitir eso con eficiencia.
3. **Captura global del teclado.** Durante la sesión, un gancho de Windows (`WH_KEYBOARD_LL`) roba las teclas (Win, Alt+Tab…) para mandarlas a la otra PC. Ver 6.3.
4. **La PC compartida debe ver siempre** la barra roja y el aviso de permiso (es parte de la seguridad).
5. **Textos en español** con tildes y ñ; nombres de equipo saneados (sin caracteres invisibles).
6. **Funcionar en PCs modestas**: si Direct3D 12 falla, OpenGL.

### 6.3 El aviso importante sobre winit

**winit** registra el teclado en *raw input* al arrancar, y Windows desactiva entonces el gancho de teclado del propio programa cuando su ventana tiene el foco. RemotoDeks lo corrige quitando ese registro (`kb::release_raw_keyboard`, commit `05ebc9c`).

**Cualquier librería de interfaz basada en winit, o en su derivado `tao`, puede repetir el problema**, y hay que volver a comprobarlo. El test de teclado no lo detecta, porque en los tests la ventana del frente nunca es la de RemotoDeks.

---

## 7. Opciones de diseño y librerías para evaluar

| Opción | Qué es | A favor | En contra para este proyecto |
|---|---|---|---|
| **Seguir con egui y rediseñar** | Cambiar estilo, colores, tipografía, componentes propios | Cero riesgo técnico; el video y el teclado ya funcionan; un solo `.exe` | El diseño se programa en Rust; animaciones y diseños muy elaborados cuestan más |
| **[Slint](https://slint.dev/)** | Interfaz declarativa en archivos `.slint` (parecido a QML), compilada en Rust | Diseño separado del código; buena herramienta de vista previa; nativo, sin runtime | Reescribir toda la interfaz; **revisar su licencia** (GPL, gratuita con condiciones o comercial); comprobar el teclado si usa winit |
| **[iced](https://iced.rs/)** | Interfaz en Rust con arquitectura tipo Elm (estado + mensajes) | Estructura más ordenada para apps grandes; dibuja con wgpu | Reescritura completa; usa winit (comprobar el teclado); menos widgets listos |
| **[Tauri](https://tauri.app/)** | Interfaz en HTML/CSS/JS dentro de WebView2, lógica en Rust | Diseño con tecnologías web y librerías de componentes conocidas | Depende de **WebView2** (viene en Windows 11; en Windows 10 suele estar, no siempre); llevar video a 30 fps a la página web es un rediseño grande; usa `tao` (derivado de winit) |
| **Win32 / Direct2D nativo** | Ventanas y dibujo con la API de Windows directamente | Aspecto 100 % Windows; control total | Muchísimo trabajo; difícil de mantener |
| **WinUI 3 / Windows App SDK** | El estilo moderno de Windows 11 | Aspecto nativo de Windows 11 | Necesita el runtime de Windows App SDK: **rompe la regla del `.exe` suelto** |

### Recursos para profundizar en egui

- Video: [tutorial de egui/eframe](https://www.youtube.com/watch?v=NtUkr_z7l84) (el que recomienda la documentación oficial de eframe; en inglés).
- Demostración en línea con todos los widgets: [egui.rs](https://www.egui.rs/).
- Plantilla oficial: [eframe_template](https://github.com/emilk/eframe_template/).
- Documentación: [egui 0.31](https://docs.rs/egui/0.31.1/egui/), [eframe 0.31](https://docs.rs/eframe/0.31.1/eframe/), [winit 0.30](https://docs.rs/winit/0.30.13/winit/).
- Complementos oficiales: `egui_extras` (tablas, imágenes). Cualquier crate de terceros (temas, avisos, animaciones) debe ser **compatible con egui 0.31**.

### Recomendación

Para empezar, **rediseñar dentro de egui**: es la única opción que no pone en riesgo el video, el teclado ni la distribución en un `.exe`. Se puede definir un sistema de diseño (colores, espaciado, tipografía, componentes) y aplicarlo pantalla por pantalla, revisando cada una con el modo demostración. Cambiar de librería tiene sentido solo si el diseño buscado no se puede lograr con egui, y conviene hacer antes una prueba pequeña con video y teclado.
