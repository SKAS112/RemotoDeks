//! Video por bloques: solo viaja lo que cambió.
//!
//! La pantalla se parte en bloques de `TILE`×`TILE`. El anfitrión compara cada captura con lo
//! ÚLTIMO QUE ENVIÓ al visor (no con la captura anterior): el `Slot` del anfitrión descarta
//! capturas intermedias cuando la red va lenta, y un delta contra una captura que nunca salió
//! dejaría cambios sin enviar. Así, lo que el visor tiene en pantalla es siempre exactamente lo
//! último que el codificador recuerda.
//!
//! Los bloques que cambian viajan en BGR (sin el canal alfa, que no se usa) y, en los deltas,
//! como XOR contra lo que el visor ya tiene: los pixeles que no cambiaron dentro de un bloque
//! valen cero y LZ4 los reduce casi a nada (un cursor que parpadea, una letra nueva).

use crate::proto::{DesktopFrame, FrameUpdate, MoveRect, TileRect};

/// Lado del bloque en pixeles.
pub const TILE: usize = 64;

/// Recuerda lo último que se envió y calcula qué hay que mandar para llegar a la captura nueva.
pub struct Encoder {
    width: u32,
    height: u32,
    /// BGRA exactamente como lo tiene el visor ahora mismo.
    last: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            last: Vec::new(),
        }
    }

    /// Lo necesario para que el visor pase de lo último enviado a `frame`. `None` si no cambió
    /// nada. `force_key` pide un frame completo (al empezar o al cambiar de monitor); también lo
    /// es si cambió el tamaño. Quien llama DEBE enviar lo devuelto: el codificador ya lo da por
    /// entregado.
    pub fn encode(&mut self, frame: DesktopFrame, force_key: bool) -> Option<FrameUpdate> {
        let (w, h) = (frame.width as usize, frame.height as usize);
        if w == 0 || h == 0 || frame.pixels.len() != w * h * 4 {
            return None;
        }
        let key = force_key
            || self.last.is_empty()
            || frame.width != self.width
            || frame.height != self.height;
        let update = if key {
            let mut data = Vec::with_capacity(w * h * 3);
            for px in frame.pixels.chunks_exact(4) {
                data.extend_from_slice(&px[..3]);
            }
            FrameUpdate {
                width: frame.width,
                height: frame.height,
                key: true,
                xor: false,
                rects: vec![TileRect {
                    x: 0,
                    y: 0,
                    w: w as u16,
                    h: h as u16,
                }],
                moves: Vec::new(),
                data,
            }
        } else {
            let grid = Grid::new(w, h);
            let mut dirty = dirty_tiles(&self.last, &frame.pixels, &grid);
            let dirty_count = dirty.iter().filter(|d| **d).count();
            if dirty_count == 0 {
                return None;
            }
            // Scroll: bloques que son lo que ya había, corrido en vertical. Viajan como
            // "copia desde aquí" (12 bytes) en lugar de sus pixeles.
            let mut moved = vec![false; dirty.len()];
            let mut dy = 0isize;
            if dirty_count >= MIN_TILES_FOR_SCROLL {
                if let Some(shift) = find_scroll(&self.last, &frame.pixels, &grid, &dirty) {
                    dy = shift;
                    for (i, flag) in dirty.iter_mut().enumerate() {
                        if *flag && tile_moved(&self.last, &frame.pixels, &grid, i, shift) {
                            *flag = false;
                            moved[i] = true;
                        }
                    }
                }
            }
            let rects = merge_runs(&grid, &dirty);
            let moves = merge_runs(&grid, &moved)
                .into_iter()
                .map(|r| MoveRect {
                    x: r.x,
                    y: r.y,
                    w: r.w,
                    h: r.h,
                    sx: r.x,
                    sy: (r.y as isize + dy) as u16,
                })
                .collect();
            // XOR gana cuando dentro de los bloques cambió poco (un cursor, letras nuevas); si
            // cambió casi todo (otra ventana), XOR mezcla dos imágenes y comprime peor. En
            // cambios chicos se usa XOR sin más; en los grandes se comprimen las dos formas y
            // se envía la menor (LZ4 es rápido; la subida del anfitrión es lo que limita).
            let xor_data = gather(&self.last, &frame.pixels, w, &rects, true);
            let (xor, data) = if xor_data.len() <= SMALL_UPDATE {
                (true, xor_data)
            } else {
                let raw_data = gather(&self.last, &frame.pixels, w, &rects, false);
                let xor_size = lz4_flex::block::compress(&xor_data).len();
                let raw_size = lz4_flex::block::compress(&raw_data).len();
                if xor_size <= raw_size {
                    (true, xor_data)
                } else {
                    (false, raw_data)
                }
            };
            FrameUpdate {
                width: frame.width,
                height: frame.height,
                key: false,
                xor,
                rects,
                moves,
                data,
            }
        };
        self.width = frame.width;
        self.height = frame.height;
        self.last = frame.pixels;
        Some(update)
    }
}

/// Hasta este tamaño (BGR sin comprimir) un delta va siempre en XOR.
const SMALL_UPDATE: usize = 64 * 1024;
/// Con menos bloques cambiados no vale la pena buscar un scroll.
const MIN_TILES_FOR_SCROLL: usize = 12;
/// Filas que tienen que coincidir corridas para creer que hubo scroll.
const MIN_SCROLL_VOTES: usize = 48;

/// La imagen partida en bloques: `cols`×`rows`, el último de cada fila/columna puede ser menor.
struct Grid {
    w: usize,
    h: usize,
    cols: usize,
    rows: usize,
}

impl Grid {
    fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            cols: w.div_ceil(TILE),
            rows: h.div_ceil(TILE),
        }
    }

    /// Columnas y filas de pixeles del bloque `i`.
    fn span(&self, i: usize) -> (usize, usize, usize, usize) {
        let (tx, ty) = (i % self.cols, i / self.cols);
        let x0 = tx * TILE;
        let y0 = ty * TILE;
        (x0, (x0 + TILE).min(self.w), y0, (y0 + TILE).min(self.h))
    }

    fn row<'a>(&self, pixels: &'a [u8], y: usize, x0: usize, x1: usize) -> &'a [u8] {
        let start = (y * self.w + x0) * 4;
        &pixels[start..start + (x1 - x0) * 4]
    }
}

/// Qué bloques son distintos entre `old` y `new` (BGRA, mismo tamaño).
fn dirty_tiles(old: &[u8], new: &[u8], grid: &Grid) -> Vec<bool> {
    let mut dirty = vec![false; grid.cols * grid.rows];
    for ty in 0..grid.rows {
        let y0 = ty * TILE;
        for y in y0..(y0 + TILE).min(grid.h) {
            for tx in 0..grid.cols {
                let i = ty * grid.cols + tx;
                if dirty[i] {
                    continue;
                }
                let x0 = tx * TILE;
                let x1 = (x0 + TILE).min(grid.w);
                if grid.row(old, y, x0, x1) != grid.row(new, y, x0, x1) {
                    dirty[i] = true;
                }
            }
        }
    }
    dirty
}

/// Bloques marcados contiguos de una misma fila → un rectángulo: menos cabeceras y LZ4
/// comprime mejor.
fn merge_runs(grid: &Grid, marked: &[bool]) -> Vec<TileRect> {
    let mut rects = Vec::new();
    for ty in 0..grid.rows {
        let mut tx = 0;
        while tx < grid.cols {
            if !marked[ty * grid.cols + tx] {
                tx += 1;
                continue;
            }
            let start = tx;
            while tx < grid.cols && marked[ty * grid.cols + tx] {
                tx += 1;
            }
            let (x0, _, y0, y1) = grid.span(ty * grid.cols + start);
            let x1 = (tx * TILE).min(grid.w);
            rects.push(TileRect {
                x: x0 as u16,
                y: y0 as u16,
                w: (x1 - x0) as u16,
                h: (y1 - y0) as u16,
            });
        }
    }
    rects
}

fn hash_row(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for chunk in bytes.chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        h = (h ^ u64::from_le_bytes(word)).wrapping_mul(0x0000_0100_0000_01b3).rotate_left(29);
    }
    h
}

/// Busca un desplazamiento vertical común (scroll). Por cada columna de bloques con cambios,
/// cada fila nueva "vota" por la distancia a la fila vieja idéntica, si esa fila vieja es
/// única (las filas en blanco se repiten y no dicen nada). Gana la distancia más votada.
/// Es solo una pista: cada bloque se comprueba después pixel a pixel.
fn find_scroll(old: &[u8], new: &[u8], grid: &Grid, dirty: &[bool]) -> Option<isize> {
    use std::collections::HashMap;
    let mut votes: HashMap<isize, usize> = HashMap::new();
    for tx in 0..grid.cols {
        if !(0..grid.rows).any(|ty| dirty[ty * grid.cols + tx]) {
            continue;
        }
        let x0 = tx * TILE;
        let x1 = (x0 + TILE).min(grid.w);
        // Fila vieja por hash; `None` si ese contenido aparece más de una vez.
        let mut rows: HashMap<u64, Option<usize>> = HashMap::with_capacity(grid.h);
        for y in 0..grid.h {
            rows.entry(hash_row(grid.row(old, y, x0, x1)))
                .and_modify(|v| *v = None)
                .or_insert(Some(y));
        }
        for ty in 0..grid.rows {
            if !dirty[ty * grid.cols + tx] {
                continue;
            }
            for y in ty * TILE..((ty + 1) * TILE).min(grid.h) {
                if let Some(Some(oy)) = rows.get(&hash_row(grid.row(new, y, x0, x1))) {
                    if *oy != y {
                        *votes.entry(*oy as isize - y as isize).or_default() += 1;
                    }
                }
            }
        }
    }
    votes
        .into_iter()
        .filter(|(_, n)| *n >= MIN_SCROLL_VOTES)
        .max_by_key(|(_, n)| *n)
        .map(|(dy, _)| dy)
}

/// ¿El bloque `i` de `new` es exactamente lo que había en `old` `dy` filas más abajo?
fn tile_moved(old: &[u8], new: &[u8], grid: &Grid, i: usize, dy: isize) -> bool {
    let (x0, x1, y0, y1) = grid.span(i);
    let (top, bottom) = (y0 as isize + dy, y1 as isize + dy);
    if top < 0 || bottom > grid.h as isize {
        return false;
    }
    (y0..y1).all(|y| {
        grid.row(new, y, x0, x1) == grid.row(old, (y as isize + dy) as usize, x0, x1)
    })
}

/// BGR de cada rectángulo, fila por fila: lo nuevo tal cual, o XOR contra lo que el visor ya
/// tiene.
fn gather(old: &[u8], new: &[u8], w: usize, rects: &[TileRect], xor: bool) -> Vec<u8> {
    let total: usize = rects.iter().map(|r| r.w as usize * r.h as usize * 3).sum();
    let mut data = Vec::with_capacity(total);
    for r in rects {
        for y in r.y as usize..r.y as usize + r.h as usize {
            let start = (y * w + r.x as usize) * 4;
            let end = start + r.w as usize * 4;
            if xor {
                for (o, n) in old[start..end].chunks_exact(4).zip(new[start..end].chunks_exact(4)) {
                    data.extend_from_slice(&[o[0] ^ n[0], o[1] ^ n[1], o[2] ^ n[2]]);
                }
            } else {
                for n in new[start..end].chunks_exact(4) {
                    data.extend_from_slice(&n[..3]);
                }
            }
        }
    }
    data
}

/// La imagen que ve el visor, en RGBA (el formato de las texturas de egui).
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl Canvas {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            rgba: Vec::new(),
        }
    }

    /// Aplica una actualización. Cualquier incoherencia (un delta sin frame completo antes, otro
    /// tamaño, un bloque fuera de la imagen, datos de menos) es un error y la imagen no se toca
    /// a medias: se revisa todo antes de escribir.
    pub fn apply(&mut self, update: &FrameUpdate) -> Result<(), &'static str> {
        let (w, h) = (update.width as usize, update.height as usize);
        if update.key {
            if update.xor {
                return Err("un frame completo no puede ser un delta");
            }
        } else if self.rgba.is_empty() || update.width != self.width || update.height != self.height
        {
            return Err("llegó un delta que no corresponde a la imagen actual");
        }
        let mut needed = 0usize;
        for r in &update.rects {
            let (x, y, rw, rh) = (r.x as usize, r.y as usize, r.w as usize, r.h as usize);
            if rw == 0 || rh == 0 || x + rw > w || y + rh > h {
                return Err("un bloque cae fuera de la imagen");
            }
            needed += rw * rh * 3;
        }
        if needed != update.data.len() {
            return Err("los datos del frame no coinciden con sus bloques");
        }
        if update.key && !update.moves.is_empty() {
            return Err("un frame completo no lleva copias");
        }
        for m in &update.moves {
            let (mw, mh) = (m.w as usize, m.h as usize);
            if mw == 0
                || mh == 0
                || m.x as usize + mw > w
                || m.y as usize + mh > h
                || m.sx as usize + mw > w
                || m.sy as usize + mh > h
            {
                return Err("una copia cae fuera de la imagen");
            }
        }
        if update.key {
            let pixels = w.checked_mul(h).ok_or("tamaño inválido")?;
            self.rgba = vec![0u8; pixels * 4];
            for px in self.rgba.chunks_exact_mut(4) {
                px[3] = 255;
            }
            self.width = update.width;
            self.height = update.height;
        }
        if !update.moves.is_empty() {
            // Las copias leen la imagen como estaba ANTES de esta actualización.
            let before = self.rgba.clone();
            for m in &update.moves {
                for row in 0..m.h as usize {
                    let src = ((m.sy as usize + row) * w + m.sx as usize) * 4;
                    let dst = ((m.y as usize + row) * w + m.x as usize) * 4;
                    let len = m.w as usize * 4;
                    self.rgba[dst..dst + len].copy_from_slice(&before[src..src + len]);
                }
            }
        }
        let mut data = update.data.chunks_exact(3);
        for r in &update.rects {
            for y in r.y as usize..r.y as usize + r.h as usize {
                let start = (y * w + r.x as usize) * 4;
                let end = start + r.w as usize * 4;
                for px in self.rgba[start..end].chunks_exact_mut(4) {
                    let d = data.next().ok_or("faltan datos")?;
                    if update.xor {
                        px[0] ^= d[2];
                        px[1] ^= d[1];
                        px[2] ^= d[0];
                    } else {
                        px[0] = d[2];
                        px[1] = d[1];
                        px[2] = d[0];
                    }
                }
            }
        }
        Ok(())
    }

    /// Copia en RGBA del rectángulo pedido (para subir solo ese trozo a la textura).
    pub fn region(&self, r: &TileRect) -> Vec<u8> {
        let w = self.width as usize;
        let mut out = Vec::with_capacity(r.w as usize * r.h as usize * 4);
        for y in r.y as usize..r.y as usize + r.h as usize {
            let start = (y * w + r.x as usize) * 4;
            out.extend_from_slice(&self.rgba[start..start + r.w as usize * 4]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{read_msg, write_msg, Message};
    use std::io::Cursor;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn frame(w: u32, h: u32, fill: impl Fn(usize, usize) -> [u8; 3]) -> DesktopFrame {
        let mut pixels = Vec::with_capacity(w as usize * h as usize * 4);
        for y in 0..h as usize {
            for x in 0..w as usize {
                let [b, g, r] = fill(x, y);
                pixels.extend_from_slice(&[b, g, r, 255]);
            }
        }
        DesktopFrame {
            width: w,
            height: h,
            pixels,
        }
    }

    /// Lo que el visor debería ver: BGRA → RGBA.
    fn as_rgba(frame: &DesktopFrame) -> Vec<u8> {
        frame
            .pixels
            .chunks_exact(4)
            .flat_map(|p| [p[2], p[1], p[0], 255])
            .collect()
    }

    /// Pasa por el protocolo de verdad (codificar, comprimir, descomprimir, validar).
    fn through_wire(update: FrameUpdate) -> (FrameUpdate, usize) {
        let mut buf = Vec::new();
        write_msg(&mut buf, &Message::Frame(update)).unwrap();
        let len = buf.len();
        match read_msg(&mut Cursor::new(buf)).unwrap() {
            Message::Frame(update) => (update, len),
            other => panic!("esperaba un frame, llegó {other:?}"),
        }
    }

    fn paint(frame: &mut DesktopFrame, x0: usize, y0: usize, w: usize, h: usize, bgr: [u8; 3]) {
        let width = frame.width as usize;
        for y in y0..y0 + h {
            for x in x0..x0 + w {
                let i = (y * width + x) * 4;
                frame.pixels[i..i + 3].copy_from_slice(&bgr);
            }
        }
    }

    #[test]
    fn deltas_rebuild_the_exact_image() {
        let mut rng = Rng(0x1234_5678);
        let mut current = frame(333, 197, |x, y| [(x * 3) as u8, (y * 5) as u8, 90]);
        let mut encoder = Encoder::new();
        let mut canvas = Canvas::new();
        let (first, _) = through_wire(encoder.encode(current.clone(), false).unwrap());
        assert!(first.key, "lo primero debe ser un frame completo");
        canvas.apply(&first).unwrap();
        assert_eq!(canvas.rgba, as_rgba(&current));
        for _ in 0..60 {
            for _ in 0..1 + rng.next() % 5 {
                let x = (rng.next() % 320) as usize;
                let y = (rng.next() % 190) as usize;
                let color = [rng.next() as u8, rng.next() as u8, rng.next() as u8];
                paint(&mut current, x, y, 1 + (rng.next() % 13) as usize, 1 + (rng.next() % 7) as usize, color);
            }
            if let Some(update) = encoder.encode(current.clone(), false) {
                let (update, _) = through_wire(update);
                assert!(!update.key);
                canvas.apply(&update).unwrap();
            }
            assert_eq!(canvas.rgba, as_rgba(&current));
        }
        // Sin cambios no se envía nada.
        assert!(encoder.encode(current.clone(), false).is_none());
    }

    /// La trampa del `Slot`: si el escritor va lento, capturas intermedias nunca salen. El
    /// delta se calcula contra lo último ENVIADO, así que el visor no pierde ningún cambio.
    #[test]
    fn dropped_captures_do_not_lose_changes() {
        let mut encoder = Encoder::new();
        let mut canvas = Canvas::new();
        let f1 = frame(256, 128, |_, _| [200, 200, 200]);
        canvas.apply(&encoder.encode(f1.clone(), false).unwrap()).unwrap();
        // f2 cambia el bloque A; el Slot lo descarta porque llega f3 antes de poder enviarlo.
        let mut f2 = f1.clone();
        paint(&mut f2, 5, 5, 10, 10, [0, 0, 255]);
        // f3 = f2 + un cambio en el bloque B (y el bloque A sigue cambiado).
        let mut f3 = f2.clone();
        paint(&mut f3, 200, 70, 10, 10, [0, 255, 0]);
        let _ = f2; // nunca se codifica: es la captura que se perdió
        canvas.apply(&encoder.encode(f3.clone(), false).unwrap()).unwrap();
        assert_eq!(canvas.rgba, as_rgba(&f3), "el visor perdió el cambio de la captura descartada");
        // Y si la pantalla vuelve a ser como f1 (se cerró el menú), también se envía.
        canvas.apply(&encoder.encode(f1.clone(), false).unwrap()).unwrap();
        assert_eq!(canvas.rgba, as_rgba(&f1));
    }

    /// Un scroll viaja como copias y el visor reconstruye exactamente la imagen nueva.
    #[test]
    fn scroll_travels_as_copies_and_rebuilds_exactly() {
        let mut encoder = Encoder::new();
        let mut canvas = Canvas::new();
        let a = office_screen(5, 0);
        canvas.apply(&through_wire(encoder.encode(a, false).unwrap()).0).unwrap();
        for lines in [2, 5, 1] {
            let b = office_screen(5, lines);
            let (update, _) = through_wire(encoder.encode(b.clone(), false).unwrap());
            assert!(!update.moves.is_empty(), "no detectó el scroll de {lines} líneas");
            canvas.apply(&update).unwrap();
            assert_eq!(canvas.rgba, as_rgba(&b));
        }
        // Scroll hacia abajo (volver arriba).
        let back = office_screen(5, 0);
        let (update, _) = through_wire(encoder.encode(back.clone(), false).unwrap());
        assert!(!update.moves.is_empty());
        canvas.apply(&update).unwrap();
        assert_eq!(canvas.rgba, as_rgba(&back));
    }

    #[test]
    fn size_change_or_request_gives_a_full_frame() {
        let mut encoder = Encoder::new();
        let a = frame(100, 50, |_, _| [1, 2, 3]);
        assert!(encoder.encode(a.clone(), false).unwrap().key);
        let mut b = a.clone();
        paint(&mut b, 0, 0, 1, 1, [9, 9, 9]);
        assert!(!encoder.encode(b.clone(), false).unwrap().key);
        assert!(encoder.encode(b.clone(), true).unwrap().key, "cambio de monitor: completo");
        let c = frame(120, 50, |_, _| [1, 2, 3]);
        assert!(encoder.encode(c, false).unwrap().key, "otro tamaño: completo");
    }

    #[test]
    fn canvas_rejects_inconsistent_updates_without_panicking() {
        let mut canvas = Canvas::new();
        let delta = FrameUpdate {
            width: 64,
            height: 64,
            key: false,
            xor: true,
            rects: vec![TileRect { x: 0, y: 0, w: 1, h: 1 }],
            moves: vec![],
            data: vec![0; 3],
        };
        assert!(canvas.apply(&delta).is_err(), "delta sin frame completo antes");
        let key = FrameUpdate {
            width: 64,
            height: 64,
            key: true,
            xor: false,
            rects: vec![TileRect { x: 0, y: 0, w: 64, h: 64 }],
            moves: vec![],
            data: vec![7; 64 * 64 * 3],
        };
        canvas.apply(&key).unwrap();
        let before = canvas.rgba.clone();
        let outside = FrameUpdate {
            rects: vec![TileRect { x: 60, y: 0, w: 8, h: 1 }],
            data: vec![1; 8 * 3],
            ..delta.clone()
        };
        assert!(canvas.apply(&outside).is_err());
        let short = FrameUpdate {
            rects: vec![TileRect { x: 0, y: 0, w: 2, h: 2 }],
            data: vec![1; 5],
            ..delta.clone()
        };
        assert!(canvas.apply(&short).is_err());
        let other_size = FrameUpdate {
            width: 32,
            ..delta.clone()
        };
        assert!(canvas.apply(&other_size).is_err());
        let bad_copy = FrameUpdate {
            rects: vec![],
            data: vec![],
            moves: vec![MoveRect { x: 0, y: 0, w: 10, h: 10, sx: 0, sy: 60 }],
            ..delta.clone()
        };
        assert!(canvas.apply(&bad_copy).is_err());
        assert_eq!(canvas.rgba, before, "un error no debe dejar la imagen a medias");
    }

    // ───────── medición: bytes por frame en escenarios de oficina ─────────

    /// Escritorio sintético 1920x1080: fondo degradado, ventana blanca con "texto" (celdas de
    /// 8x16 con trazos), barra de título y barra de tareas.
    fn office_screen(seed: u64, scroll_lines: usize) -> DesktopFrame {
        let (w, h) = (1920usize, 1080usize);
        let mut f = frame(w as u32, h as u32, |x, y| {
            [(140 + y / 20) as u8, (60 + y / 12) as u8, (20 + x / 20) as u8]
        });
        paint(&mut f, 0, 1032, w, 48, [40, 32, 32]); // barra de tareas
        paint(&mut f, 160, 60, 1600, 900, [250, 250, 250]); // ventana
        paint(&mut f, 160, 60, 1600, 36, [60, 50, 45]); // título
        // Texto: líneas de 16 px en la zona 180..1740 x 110..940. Cada línea depende solo de
        // su número (más `seed`), así un scroll mueve las mismas líneas hacia arriba.
        for row in 0..52 {
            let line = row + scroll_lines;
            let mut rng = Rng(0x9E37_79B9 ^ (line as u64 + 1) * 0x1000_0001 ^ seed);
            let y = 110 + row * 16;
            let len = 40 + (rng.next() % 150) as usize;
            for col in 0..len.min(195) {
                let glyph = rng.next();
                if glyph % 7 == 0 {
                    continue; // espacio
                }
                for gy in 3..14 {
                    for gx in 1..7 {
                        if (glyph >> ((gy * 6 + gx) % 60)) & 1 == 1 {
                            let x = 180 + col * 8 + gx;
                            let i = ((y + gy) * w + x) * 4;
                            f.pixels[i..i + 3].copy_from_slice(&[30, 30, 30]);
                        }
                    }
                }
            }
        }
        f
    }

    fn old_format_bytes(frame: &DesktopFrame) -> usize {
        // Formato anterior: [largo u32][tipo][ancho][alto][flags][largo u32][LZ4 de BGRA completo].
        4 + 14 + lz4_flex::compress_prepend_size(&frame.pixels).len()
    }

    fn delta_bytes(encoder: &mut Encoder, frame: &DesktopFrame) -> usize {
        let started = std::time::Instant::now();
        let update = encoder.encode(frame.clone(), false);
        let mut wire = Vec::new();
        if let Some(update) = &update {
            write_msg(&mut wire, &Message::Frame(update.clone())).unwrap();
        }
        eprintln!(
            "    (codificar y comprimir: {:.1} ms)",
            started.elapsed().as_secs_f64() * 1000.0
        );
        match update {
            Some(update) => through_wire(update).1,
            None => 0,
        }
    }

    #[test]
    fn bytes_per_frame_in_office_scenarios() {
        let base = office_screen(0, 0);
        let old = old_format_bytes(&base);

        let mut encoder = Encoder::new();
        let key = delta_bytes(&mut encoder, &base);

        // 1. Cursor de texto que aparece (2x18 px).
        let mut blink = base.clone();
        paint(&mut blink, 700, 400, 2, 18, [0, 0, 0]);
        let blink_bytes = delta_bytes(&mut encoder, &blink);
        let blink_off = delta_bytes(&mut encoder, &base);

        // 1b. Escribir una palabra: 6 letras nuevas (8x16 cada una) al final de una línea.
        let mut typed = base.clone();
        for (k, glyph) in [0x5a5au64, 0x3c3c, 0x7e81, 0x1818, 0x6666, 0x4242].iter().enumerate() {
            for gy in 3..14 {
                for gx in 1..7 {
                    if (glyph >> ((gy * 6 + gx) % 16)) & 1 == 1 {
                        paint(&mut typed, 1500 + k * 8 + gx, 430 + gy, 1, 1, [30, 30, 30]);
                    }
                }
            }
        }
        let typed_bytes = delta_bytes(&mut encoder, &typed);
        let _ = delta_bytes(&mut encoder, &base);

        // 2. Un menú abierto (260x320 con opciones).
        let mut menu = base.clone();
        paint(&mut menu, 200, 100, 260, 320, [242, 242, 242]);
        for item in 0..12 {
            paint(&mut menu, 220, 110 + item * 26, 120 + (item * 37) % 100, 10, [40, 40, 40]);
        }
        let menu_bytes = delta_bytes(&mut encoder, &menu);
        let _ = delta_bytes(&mut encoder, &base);

        // 3. Scroll: el texto de la ventana (1560x830, más de media pantalla) sube 3 líneas.
        let scrolled = office_screen(0, 3);
        let scroll_bytes = delta_bytes(&mut encoder, &scrolled);
        let raw_scroll = {
            // Lo mismo sin detectar el scroll, para comparar.
            let grid = Grid::new(1920, 1080);
            let dirty = dirty_tiles(&base.pixels, &scrolled.pixels, &grid);
            let rects = merge_runs(&grid, &dirty);
            let data = gather(&base.pixels, &scrolled.pixels, 1920, &rects, false);
            through_wire(FrameUpdate {
                width: 1920,
                height: 1080,
                key: false,
                xor: false,
                rects,
                moves: vec![],
                data,
            })
            .1
        };

        // 4. Pantalla completa nueva (otra ventana, otro texto).
        let mut other = office_screen(77, 0);
        paint(&mut other, 0, 0, 1920, 50, [10, 120, 200]);
        let full_new = delta_bytes(&mut encoder, &other);

        eprintln!("bytes por frame 1920x1080 (antes → ahora):");
        eprintln!("  frame inicial completo : {old:>8} → {key:>8}");
        eprintln!("  cursor que parpadea    : {old:>8} → {blink_bytes:>8} (y al apagarse {blink_off})");
        eprintln!("  escribir una palabra   : {old:>8} → {typed_bytes:>8}");
        eprintln!("  menú abierto           : {old:>8} → {menu_bytes:>8}");
        eprintln!("  scroll de la ventana   : {old:>8} → {scroll_bytes:>8} (sin detectar el scroll: {raw_scroll})");
        eprintln!("  pantalla completa nueva: {old:>8} → {full_new:>8}");

        assert!(blink_bytes < 1_000, "parpadeo: {blink_bytes} bytes");
        assert!(typed_bytes < 3_000, "escribir: {typed_bytes} bytes");
        assert!(menu_bytes < old / 10, "menú: {menu_bytes} vs {old}");
        assert!(scroll_bytes < old / 5, "scroll: {scroll_bytes} vs {old}");
        // Sin alfa, un frame completo no debe salir más caro que antes.
        assert!(key <= old, "frame completo: {key} vs {old}");
        assert!(full_new <= old * 11 / 10, "pantalla nueva: {full_new} vs {old}");
    }
}
