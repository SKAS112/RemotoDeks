use std::fmt;

use windows::core::Interface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIOutput, IDXGIOutput1, IDXGIOutputDuplication,
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
    HGDIOBJ, SRCCOPY,
};
use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

use crate::proto::{DesktopFrame, MonitorInfo};

#[derive(Debug)]
pub struct CaptureError {
    pub access_lost: bool,
    message: String,
}

impl CaptureError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            access_lost: false,
            message: message.into(),
        }
    }

    fn lost() -> Self {
        Self {
            access_lost: true,
            message: "el modo de pantalla cambió y hay que reabrir la captura".to_string(),
        }
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CaptureError {}

impl From<windows::core::Error> for CaptureError {
    fn from(error: windows::core::Error) -> Self {
        if error.code() == DXGI_ERROR_ACCESS_LOST {
            Self::lost()
        } else {
            Self::new(format!("error de Windows: {error}"))
        }
    }
}

pub struct Capturer {
    duplication: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    context: ID3D11DeviceContext,
    // Hay que conservar el dispositivo: la duplicación y la textura dependen de él.
    #[allow(dead_code)]
    device: ID3D11Device,
    pub width: u32,
    pub height: u32,
    pub origin_x: i32,
    pub origin_y: i32,
}

impl Capturer {
    #[allow(dead_code)]
    pub fn open() -> Result<Self, CaptureError> {
        Self::open_monitor(0)
    }

    pub fn open_monitor(index: u8) -> Result<Self, CaptureError> {
        unsafe {
            let (device, context, adapter) = d3d_adapter()?;
            let mut outputs = attached_outputs(&adapter)?;
            let position = outputs
                .iter()
                .position(|output| output.info.index == index)
                .ok_or_else(|| CaptureError::new("ese monitor no está conectado"))?;
            let chosen = outputs.swap_remove(position);
            let rect_left = chosen.info.x;
            let rect_top = chosen.info.y;
            let width = chosen.info.width;
            let height = chosen.info.height;
            let output1: IDXGIOutput1 = chosen.output.cast()?;
            let duplication = output1.DuplicateOutput(&device)?;
            let mode = duplication.GetDesc();
            if mode.ModeDesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
                return Err(CaptureError::new(
                    "el escritorio no está en BGRA de 32 bits",
                ));
            }
            let texture_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging = None;
            device.CreateTexture2D(&texture_desc, None, Some(&mut staging))?;
            let staging =
                staging.ok_or_else(|| CaptureError::new("no pude crear la textura de lectura"))?;
            Ok(Self {
                duplication,
                staging,
                context,
                device,
                width,
                height,
                origin_x: rect_left,
                origin_y: rect_top,
            })
        }
    }

    /// None significa que la pantalla no cambió dentro del tiempo de espera.
    pub fn next(&self, timeout_ms: u32) -> Result<Option<DesktopFrame>, CaptureError> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource = None;
            match self
                .duplication
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
            {
                Ok(()) => {}
                Err(error) if error.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
                Err(error) if error.code() == DXGI_ERROR_ACCESS_LOST => {
                    return Err(CaptureError::lost())
                }
                Err(error) => return Err(error.into()),
            }
            // AcquireNextFrame obliga a soltar el frame aunque no lo usemos.
            let _release = ReleaseGuard(&self.duplication);
            if info.AccumulatedFrames == 0 {
                return Ok(None);
            }
            let Some(resource) = resource else {
                return Ok(None);
            };
            let texture: ID3D11Texture2D = resource.cast()?;
            self.context.CopyResource(&self.staging, &texture);
            self.read_staging().map(Some)
        }
    }

    fn read_staging(&self) -> Result<DesktopFrame, CaptureError> {
        unsafe {
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let _unmap = MapGuard {
                context: &self.context,
                texture: &self.staging,
            };
            if mapped.pData.is_null() {
                return Err(CaptureError::new("la textura de la pantalla llegó vacía"));
            }
            let row_bytes = self.width as usize * 4;
            let pitch = mapped.RowPitch as usize;
            if pitch < row_bytes {
                return Err(CaptureError::new("el paso de fila es menor que el ancho"));
            }
            let mut pixels = vec![0u8; row_bytes * self.height as usize];
            for y in 0..self.height as usize {
                std::ptr::copy_nonoverlapping(
                    (mapped.pData as *const u8).add(y * pitch),
                    pixels.as_mut_ptr().add(y * row_bytes),
                    row_bytes,
                );
            }
            Ok(DesktopFrame {
                width: self.width,
                height: self.height,
                pixels,
            })
        }
    }
}

struct ReleaseGuard<'a>(&'a IDXGIOutputDuplication);

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.ReleaseFrame();
        }
    }
}

struct MapGuard<'a> {
    context: &'a ID3D11DeviceContext,
    texture: &'a ID3D11Texture2D,
}

impl Drop for MapGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            self.context.Unmap(self.texture, 0);
        }
    }
}

struct AttachedOutput {
    output: IDXGIOutput,
    info: MonitorInfo,
}

pub fn list_monitors() -> Vec<MonitorInfo> {
    match d3d_adapter() {
        Ok((_, _, adapter)) => match attached_outputs(&adapter) {
            Ok(outputs) if !outputs.is_empty() => {
                outputs.into_iter().map(|output| output.info).collect()
            }
            _ => fallback_monitor(),
        },
        Err(_) => fallback_monitor(),
    }
}

fn fallback_monitor() -> Vec<MonitorInfo> {
    match primary_size() {
        Some((width, height)) => vec![MonitorInfo {
            index: 0,
            primary: true,
            x: 0,
            y: 0,
            width,
            height,
        }],
        None => Vec::new(),
    }
}

fn d3d_adapter() -> Result<(ID3D11Device, ID3D11DeviceContext, IDXGIAdapter), CaptureError> {
    unsafe { d3d_adapter_inner() }
}

unsafe fn d3d_adapter_inner(
) -> Result<(ID3D11Device, ID3D11DeviceContext, IDXGIAdapter), CaptureError> {
    let levels = [D3D_FEATURE_LEVEL_11_0];
    let mut device = None;
    let mut context = None;
    D3D11CreateDevice(
        None::<&IDXGIAdapter>,
        D3D_DRIVER_TYPE_HARDWARE,
        HMODULE::default(),
        D3D11_CREATE_DEVICE_BGRA_SUPPORT,
        Some(&levels),
        D3D11_SDK_VERSION,
        Some(&mut device),
        None,
        Some(&mut context),
    )?;
    let device = device.ok_or_else(|| CaptureError::new("Direct3D no creó un dispositivo"))?;
    let context = context.ok_or_else(|| CaptureError::new("Direct3D no creó un contexto"))?;
    let dxgi: IDXGIDevice = device.cast()?;
    let adapter = dxgi.GetAdapter()?;
    Ok((device, context, adapter))
}

fn attached_outputs(adapter: &IDXGIAdapter) -> Result<Vec<AttachedOutput>, CaptureError> {
    let mut found = Vec::new();
    for index in 0..8 {
        let output = match unsafe { adapter.EnumOutputs(index) } {
            Ok(output) => output,
            Err(_) => break,
        };
        let desc = unsafe { output.GetDesc()? };
        if !desc.AttachedToDesktop.as_bool() {
            continue;
        }
        let rect = desc.DesktopCoordinates;
        let width = rect.right.saturating_sub(rect.left);
        let height = rect.bottom.saturating_sub(rect.top);
        if width <= 0 || height <= 0 {
            continue;
        }
        let primary = rect.left <= 0 && rect.top <= 0 && rect.right > 0 && rect.bottom > 0;
        found.push(AttachedOutput {
            output,
            info: MonitorInfo {
                index: 0,
                primary,
                x: rect.left,
                y: rect.top,
                width: width as u32,
                height: height as u32,
            },
        });
    }
    if found.is_empty() {
        return Err(CaptureError::new("no encontré un monitor"));
    }
    found.sort_by(|left, right| {
        right
            .info
            .primary
            .cmp(&left.info.primary)
            .then(left.info.x.cmp(&right.info.x))
            .then(left.info.y.cmp(&right.info.y))
    });
    for (index, output) in found.iter_mut().enumerate() {
        output.info.index = index as u8;
    }
    Ok(found)
}

pub fn capture_screen(
    x: i32,
    y: i32,
    width: u32,
    height: u32,
) -> Result<DesktopFrame, CaptureError> {
    if width == 0 || height == 0 || width > 7680 || height > 4320 {
        return Err(CaptureError::new("tamaño de pantalla fuera de rango"));
    }
    unsafe {
        let hdc = GetDC(None);
        if hdc.is_invalid() {
            return Err(CaptureError::new("no pude leer la pantalla"));
        }
        let mem = CreateCompatibleDC(Some(hdc));
        if mem.is_invalid() {
            ReleaseDC(None, hdc);
            return Err(CaptureError::new(
                "no pude preparar el dibujo de la pantalla",
            ));
        }
        let bitmap = CreateCompatibleBitmap(hdc, width as i32, height as i32);
        if bitmap.is_invalid() {
            let _ = DeleteDC(mem);
            ReleaseDC(None, hdc);
            return Err(CaptureError::new("no pude reservar la imagen"));
        }
        let previous = SelectObject(mem, HGDIOBJ::from(bitmap));
        let copied = BitBlt(
            mem,
            0,
            0,
            width as i32,
            height as i32,
            Some(hdc),
            x,
            y,
            SRCCOPY,
        );
        if let Err(error) = copied {
            cleanup_gdi(hdc, mem, bitmap, previous);
            return Err(CaptureError::new(format!(
                "no pude copiar la pantalla: {error}"
            )));
        }
        let mut info = bitmap_info(width, height);
        let mut pixels = vec![0u8; width as usize * height as usize * 4];
        let lines = GetDIBits(
            mem,
            bitmap,
            0,
            height,
            Some(pixels.as_mut_ptr() as *mut _),
            &mut info,
            DIB_RGB_COLORS,
        );
        cleanup_gdi(hdc, mem, bitmap, previous);
        if lines <= 0 {
            return Err(CaptureError::new("no pude leer los pixeles de la pantalla"));
        }
        Ok(DesktopFrame {
            width,
            height,
            pixels,
        })
    }
}

fn bitmap_info(width: u32, height: u32) -> BITMAPINFO {
    let mut info = BITMAPINFO::default();
    info.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        // Negativo: la imagen va de arriba hacia abajo, igual que DXGI.
        biHeight: -(height as i32),
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..BITMAPINFOHEADER::default()
    };
    info
}

fn cleanup_gdi(screen: HDC, memory: HDC, bitmap: HBITMAP, previous: HGDIOBJ) {
    unsafe {
        if !previous.is_invalid() {
            SelectObject(memory, previous);
        }
        let _ = DeleteObject(HGDIOBJ::from(bitmap));
        let _ = DeleteDC(memory);
        ReleaseDC(None, screen);
    }
}

pub fn primary_size() -> Option<(u32, u32)> {
    let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
    if width > 0 && height > 0 {
        Some((width as u32, height as u32))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdi_snapshot_matches_the_primary_monitor() {
        let Some((width, height)) = primary_size() else {
            return;
        };
        let frame = capture_screen(0, 0, width, height).expect("captura básica");
        assert_eq!(frame.width, width);
        assert_eq!(frame.height, height);
        assert_eq!(frame.pixels.len(), width as usize * height as usize * 4);
    }

    #[test]
    fn dxgi_opens_in_this_session() {
        match Capturer::open() {
            Ok(capturer) => {
                assert!(capturer.width > 0 && capturer.height > 0);
                match capturer.next(200) {
                    Ok(Some(frame)) => {
                        assert_eq!(frame.width, capturer.width);
                        assert_eq!(
                            frame.pixels.len(),
                            frame.width as usize * frame.height as usize * 4
                        );
                    }
                    Ok(None) => {}
                    Err(error) => eprintln!("DXGI no entregó un frame: {error}"),
                }
            }
            Err(error) => eprintln!("DXGI no disponible en esta sesión: {error}"),
        }
    }
}

// ───────────────────────────── forma del cursor ─────────────────────────────

/// Forma del cursor que Windows muestra ahora mismo en esta PC. La captura de pantalla no
/// incluye el puntero, así que el visor dibuja el suyo con esta forma.
///
/// Los cursores estándar (flecha, manita, redimensionar...) son compartidos por todo el sistema:
/// el que devuelve `GetCursorInfo` es exactamente el mismo identificador que `LoadCursorW` con
/// `IDC_*`. Un cursor propio de algún programa (juegos, programas de diseño) es `Custom`, con
/// su identificador, para que `cursor_image` saque su dibujo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorNow {
    Shape(crate::proto::CursorShape),
    Custom(usize),
}

pub fn cursor_now() -> CursorNow {
    use crate::proto::CursorShape;
    use std::sync::OnceLock;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetCursorInfo, LoadCursorW, CURSORINFO, CURSOR_SHOWING, IDC_APPSTARTING, IDC_ARROW,
        IDC_CROSS, IDC_HAND, IDC_HELP, IDC_IBEAM, IDC_NO, IDC_SIZEALL, IDC_SIZENESW,
        IDC_SIZENS, IDC_SIZENWSE, IDC_SIZEWE, IDC_UPARROW, IDC_WAIT,
    };

    // Identificadores de los cursores del sistema, guardados como números (se cargan una vez).
    static KNOWN: OnceLock<Vec<(usize, CursorShape)>> = OnceLock::new();
    let known = KNOWN.get_or_init(|| {
        let table = [
            (IDC_ARROW, CursorShape::Arrow),
            (IDC_IBEAM, CursorShape::Text),
            (IDC_WAIT, CursorShape::Wait),
            (IDC_APPSTARTING, CursorShape::Progress),
            (IDC_CROSS, CursorShape::Crosshair),
            (IDC_HAND, CursorShape::Hand),
            (IDC_HELP, CursorShape::Help),
            (IDC_NO, CursorShape::NotAllowed),
            (IDC_SIZEALL, CursorShape::Move),
            (IDC_SIZEWE, CursorShape::ResizeHorizontal),
            (IDC_SIZENS, CursorShape::ResizeVertical),
            (IDC_SIZENWSE, CursorShape::ResizeNwSe),
            (IDC_SIZENESW, CursorShape::ResizeNeSw),
            (IDC_UPARROW, CursorShape::UpArrow),
        ];
        table
            .iter()
            .filter_map(|(id, shape)| {
                let handle = unsafe { LoadCursorW(None, *id) }.ok()?;
                Some((handle.0 as usize, *shape))
            })
            .collect()
    });

    let mut info = CURSORINFO {
        cbSize: std::mem::size_of::<CURSORINFO>() as u32,
        ..Default::default()
    };
    if unsafe { GetCursorInfo(&mut info) }.is_err() {
        return CursorNow::Shape(CursorShape::Arrow);
    }
    if info.flags.0 & CURSOR_SHOWING.0 == 0 || info.hCursor.is_invalid() {
        return CursorNow::Shape(CursorShape::Hidden);
    }
    let handle = info.hCursor.0 as usize;
    known
        .iter()
        .find(|(known, _)| *known == handle)
        .map(|(_, shape)| CursorNow::Shape(*shape))
        .unwrap_or(CursorNow::Custom(handle))
}

/// Dibujo de un cursor (de cualquier programa: los cursores son objetos de todo el escritorio)
/// en RGBA, con su punto de clic. Solo lee. `None` si no se puede leer o es más grande que
/// `MAX_CURSOR_SIDE`: entonces el visor muestra la flecha.
///
/// Dos clases de cursor en Windows:
/// - de color: una imagen de color (con o sin transparencia propia) y una máscara;
/// - de blanco y negro: una sola máscara del doble de alto (arriba la parte "AND", que dice
///   qué es transparente; abajo la "XOR", que dice qué es blanco).
pub fn cursor_image(handle: usize) -> Option<crate::proto::CursorImage> {
    use crate::proto::{CursorImage, MAX_CURSOR_SIDE};
    use windows::Win32::Graphics::Gdi::{DeleteObject, GetDC, ReleaseDC, HBITMAP, HGDIOBJ};
    use windows::Win32::UI::WindowsAndMessaging::{GetIconInfo, HICON, ICONINFO};

    /// Borra los dos mapas de bits que crea `GetIconInfo` (son copias, de quien llama).
    struct Bitmaps(HBITMAP, HBITMAP);
    impl Drop for Bitmaps {
        fn drop(&mut self) {
            for bitmap in [self.0, self.1] {
                if !bitmap.is_invalid() {
                    unsafe {
                        let _ = DeleteObject(HGDIOBJ(bitmap.0));
                    }
                }
            }
        }
    }

    let mut info = ICONINFO::default();
    unsafe { GetIconInfo(HICON(handle as *mut _), &mut info) }.ok()?;
    let bitmaps = Bitmaps(info.hbmMask, info.hbmColor);
    let dc = unsafe { GetDC(None) };
    if dc.is_invalid() {
        return None;
    }
    let mask = read_bitmap(dc, bitmaps.0);
    let color = if bitmaps.1.is_invalid() { None } else { read_bitmap(dc, bitmaps.1) };
    unsafe {
        ReleaseDC(None, dc);
    }
    let (mask_w, mask_h, mask) = mask?;
    // Blanco en la máscara = bit a 1 (GDI pasa el blanco y negro a 0x000000 / 0xFFFFFF).
    let set = |pixels: &[u8], index: usize| pixels[index * 4] != 0;

    let (width, height, rgba) = match color {
        Some((width, height, color)) => {
            if mask_w != width || mask_h < height {
                return None;
            }
            let count = (width * height) as usize;
            let has_alpha = (0..count).any(|n| color[n * 4 + 3] != 0);
            let mut rgba = Vec::with_capacity(count * 4);
            for n in 0..count {
                let (b, g, r) = (color[n * 4], color[n * 4 + 1], color[n * 4 + 2]);
                let alpha = if has_alpha {
                    color[n * 4 + 3]
                } else if !set(&mask, n) || (r, g, b) != (0, 0, 0) {
                    // Máscara a 0: se ve el color. Máscara a 1 con color: invierte lo de
                    // debajo; se dibuja con su color, que es lo más parecido.
                    255
                } else {
                    0
                };
                rgba.extend_from_slice(&[r, g, b, alpha]);
            }
            (width, height, rgba)
        }
        None => {
            let (width, height) = (mask_w, mask_h / 2);
            let count = (width * height) as usize;
            let mut rgba = Vec::with_capacity(count * 4);
            for n in 0..count {
                let and = set(&mask, n);
                let xor = set(&mask, n + count);
                rgba.extend_from_slice(&match (and, xor) {
                    (false, false) => [0, 0, 0, 255],
                    (false, true) => [255, 255, 255, 255],
                    (true, false) => [0, 0, 0, 0],
                    // Invierte lo de debajo: en negro, que se ve sobre casi todo.
                    (true, true) => [0, 0, 0, 255],
                });
            }
            (width, height, rgba)
        }
    };
    let side = 1..=MAX_CURSOR_SIDE as u32;
    if !side.contains(&width) || !side.contains(&height) {
        return None;
    }
    let image = CursorImage {
        width: width as u16,
        height: height as u16,
        hot_x: (info.xHotspot).min(width - 1) as u16,
        hot_y: (info.yHotspot).min(height - 1) as u16,
        rgba,
    };
    image.is_valid().then_some(image)
}

/// Pixeles de un mapa de bits en BGRA de 32 bits, fila a fila desde arriba.
fn read_bitmap(
    dc: windows::Win32::Graphics::Gdi::HDC,
    bitmap: windows::Win32::Graphics::Gdi::HBITMAP,
) -> Option<(u32, u32, Vec<u8>)> {
    use windows::Win32::Graphics::Gdi::{
        GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        HGDIOBJ,
    };
    if bitmap.is_invalid() {
        return None;
    }
    let mut bm = BITMAP::default();
    let got = unsafe {
        GetObjectW(
            HGDIOBJ(bitmap.0),
            std::mem::size_of::<BITMAP>() as i32,
            Some(&mut bm as *mut BITMAP as *mut _),
        )
    };
    // Un cursor de blanco y negro tiene la máscara del doble de alto: hasta 512.
    if got == 0 || !(1..=512).contains(&bm.bmWidth) || !(1..=512).contains(&bm.bmHeight) {
        return None;
    }
    let (width, height) = (bm.bmWidth as u32, bm.bmHeight as u32);
    let mut header = BITMAPINFO::default();
    header.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: width as i32,
        biHeight: -(height as i32),
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    let lines = unsafe {
        GetDIBits(
            dc,
            bitmap,
            0,
            height,
            Some(pixels.as_mut_ptr() as *mut _),
            &mut header,
            DIB_RGB_COLORS,
        )
    };
    (lines == height as i32).then_some((width, height, pixels))
}

#[cfg(test)]
mod cursor_tests {
    use super::*;

    /// Solo lectura: preguntar la forma del cursor no mueve ni cambia nada en esta PC.
    #[test]
    fn reading_the_cursor_shape_does_not_fail() {
        let _ = cursor_now();
    }

    /// Se sacan bien los dibujos de cursores reales: uno de color (la flecha) y uno de blanco
    /// y negro creado aquí. No se pone ninguno en pantalla.
    #[test]
    fn cursor_images_are_read_from_real_cursors() {
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateCursor, DestroyCursor, LoadCursorW, IDC_ARROW,
        };
        let arrow = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap();
        let image = cursor_image(arrow.0 as usize).expect("la flecha se puede leer");
        assert!(image.is_valid());
        assert!(image.rgba.chunks(4).any(|p| p[3] == 255), "la flecha tiene partes visibles");
        assert!(image.rgba.chunks(4).any(|p| p[3] == 0), "y partes transparentes");

        // 32x32 de blanco y negro: la mitad de arriba se ve en blanco, la de abajo es transparente.
        let (w, h) = (32usize, 32usize);
        let row = w / 8;
        let mut and = vec![0u8; row * h];
        let xor = {
            let mut xor = vec![0u8; row * h];
            xor[..row * h / 2].fill(0xFF);
            xor
        };
        and[row * h / 2..].fill(0xFF);
        let custom = unsafe {
            CreateCursor(None, 5, 7, w as i32, h as i32, and.as_ptr() as _, xor.as_ptr() as _)
        }
        .unwrap();
        let image = cursor_image(custom.0 as usize);
        unsafe {
            let _ = DestroyCursor(custom);
        }
        let image = image.expect("el cursor propio se puede leer");
        assert_eq!((image.width, image.height, image.hot_x, image.hot_y), (32, 32, 5, 7));
        assert_eq!(&image.rgba[..4], &[255, 255, 255, 255], "arriba: blanco visible");
        assert_eq!(image.rgba[(w * h - 1) * 4 + 3], 0, "abajo: transparente");
    }
}

// ───────────────────────────── pantalla protegida ─────────────────────────────

/// ¿Windows está mostrando una pantalla protegida? La pantalla de bloqueo, la ventana de
/// «¿Permitir que esta aplicación haga cambios?» (UAC) y el protector de pantalla seguro van en
/// un escritorio aparte ("Winlogon", "Screen-saver") que un programa normal no puede capturar
/// ni controlar. El escritorio normal se llama "Default". Si ni siquiera se puede abrir el
/// escritorio que recibe el teclado, es que está protegido.
pub fn protected_screen() -> bool {
    match input_desktop_name() {
        Some(name) => !name.eq_ignore_ascii_case("Default"),
        None => true,
    }
}

/// Nombre del escritorio que recibe ahora el teclado y el ratón (`None` si no se puede abrir).
pub fn input_desktop_name() -> Option<String> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_ACCESS_FLAGS,
        DESKTOP_CONTROL_FLAGS, UOI_NAME,
    };
    unsafe {
        let desktop = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_ACCESS_FLAGS(0)).ok()?;
        let mut name = [0u16; 128];
        let mut needed = 0u32;
        let read = GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            (name.len() * 2) as u32,
            Some(&mut needed),
        );
        let _ = CloseDesktop(desktop);
        read.ok()?;
        let len = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        Some(String::from_utf16_lossy(&name[..len]))
    }
}

#[cfg(test)]
mod protected_tests {
    /// En esta PC, con la sesión abierta y desbloqueada mientras corren las pruebas, el
    /// escritorio del teclado es el normal: no debe dar una falsa alarma.
    #[test]
    fn an_unlocked_session_is_not_a_protected_screen() {
        assert_eq!(super::input_desktop_name().as_deref(), Some("Default"));
        assert!(!super::protected_screen());
    }
}
