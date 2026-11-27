# RemotoDeks: flujo de trabajo

Escritorio remoto propio en Rust para Windows. Todo en español (código, comentarios, interfaz, mensajes de commit). Referencia técnica: `docs/PROYECTO.md`.

## 1. Un solo programa
- El ÚNICO .exe que se usa es **`dist\RemotoDeks.exe`**. Se genera con **`.\compilar.ps1`** (`-Tests` corre antes las pruebas).
- Nunca compilar en otras carpetas (`--target-dir`, copias sueltas): ya provocó probar versiones viejas sin saberlo.
- `compilar.ps1` aparta el .exe si está abierto y borra los viejos: no se conservan versiones anteriores.
- La versión (commit) se ve en el **título de la ventana** («RemotoDeks · versión abc1234») y en la primera línea del registro al arrancar, junto con la ruta del .exe.

## 2. Ciclo de prueba entre las dos PCs
1. **Claude:** cambio → `cargo test` → `.\compilar.ps1` → commit. Dice el número de versión esperado.
2. **Usuario:** cierra RemotoDeks en las dos PCs, pasa `dist\RemotoDeks.exe` a la otra (Taildrop o «enviar archivo» de la propia app) y lo abre en las dos.
3. **Usuario:** comprueba que el título muestra la versión esperada en las dos.
4. **Usuario:** prueba y dice solo «funciona / no funciona» y qué hizo.
5. **Claude:** lee el registro de esta PC (`%LOCALAPPDATA%\RemotoDeks\remotodeks.log`). **Primero comprueba la línea de versión**; si no es la esperada, la prueba no vale.
6. Si hace falta el registro de la otra PC, se le da al usuario este comando para copiar y pegar allá:
   ```powershell
   Select-String -Path "$env:LOCALAPPDATA\RemotoDeks\remotodeks.log" -Pattern "versión|tecla|Windows no aceptó|entrada remota|video|sesión" | Select-Object -Last 40
   ```

## 3. Pruebas automáticas
- `cargo test` debe quedar en verde antes de compilar. Los tests de `host::tests` crean una tanda nueva con `begin_sharing()` antes de cada anfitrión; pueden fallar de forma intermitente por la captura real: repetir antes de concluir.
- **No tocar el escritorio del usuario:** nada de clics, teclear ni robar el foco. Para teclado se usa F24 (ningún programa la usa) y el hook se traga lo que inyecta la prueba.
- Límite conocido: en los tests la ventana del frente nunca es la de RemotoDeks. Lo que dependa del foco (p. ej. el hook de teclado con winit) solo se confirma con la prueba real del punto 2.
- No ejecutar en bloque los tests `#[ignore]` (uno llama a duckdns.org). Red solo a 127.0.0.1.
- Revisar la interfaz sin tocar el escritorio: compilación de desarrollo con `REMOTODEKS_DEMO=home|share|connect|session|menu|banner|consent|tailnet|trust-home` (ventana fuera de pantalla) y captura con PrintWindow.

## 3b. Al escribir código
- Textos largos de Rust (con `\` de continuación de línea): escribirlos con el editor, NO con scripts de Python dentro de un heredoc de bash, que se comen el `\` y dejan el texto con espacios de más (ya pasó tres veces). Comprobación: buscar `"[^"]*[^ ] {6,}[^ ]` en `src/`.

## 4. Git
- `main` = estable. Se trabaja en la rama `funciones-trabajo`; se pasa a `main` solo tras probar entre las dos PCs.
- Commits en español, con la línea de coautoría que indique el sistema.
- No se suben secretos: `relay.txt`, claves, `direct.on`, registros (ya en `.gitignore`).

## 5. Reglas de seguridad (no relajar sin hablarlo)
Contraseña de un solo intento y un solo uso; permiso en pantalla; entrada antes del permiso rechaza la sesión; `host` en consola exige `--sin-permiso`; conexión directa solo desde redes privadas/Tailscale; anti DLL planting; hook de teclado solo durante sesiones; nada de servicio con permisos de sistema por ahora.

## 6. Diagnóstico rápido
- **Teclado:** el indicador de la barra dice «Teclado → otra PC» o «Teclado en esta PC» (con motivo). El registro del visor anota «vistas / enviadas» y al arrancar «lectura directa de winit desactivada». En la otra PC: «llegó la primera tecla» y «Windows no aceptó…».
- **Fluidez:** en la otra PC, líneas `video … frames/s, … KB/s` cada 10 s.
- **Conexión:** «conectado a … (como equipo de confianza, sin contraseña)» confirma el emparejado.
