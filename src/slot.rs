use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// Guarda solo el valor más reciente. Si llega otro antes de consumirlo, el viejo se descarta.
pub struct Slot<T> {
    inner: Mutex<State<T>>,
    cv: Condvar,
}

struct State<T> {
    value: Option<T>,
    /// `poke` pendiente: quien espera vuelve enseguida (p. ej. para enviar un aviso).
    woken: bool,
}

impl<T> Slot<T> {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(State {
                value: None,
                woken: false,
            }),
            cv: Condvar::new(),
        }
    }

    pub fn set(&self, value: T) {
        let mut guard = lock(&self.inner);
        guard.value = Some(value);
        self.cv.notify_one();
    }

    /// Despierta a quien espera aunque no haya valor nuevo: devuelve `Timeout` (o `Stop`).
    pub fn poke(&self) {
        lock(&self.inner).woken = true;
        self.cv.notify_all();
    }

    /// Espera un valor como mucho `limit`.
    pub fn take_for(&self, stop: &std::sync::atomic::AtomicBool, limit: Duration) -> Taken<T> {
        use std::sync::atomic::Ordering;

        let deadline = std::time::Instant::now() + limit;
        let mut guard = lock(&self.inner);
        loop {
            if let Some(value) = guard.value.take() {
                return Taken::Value(value);
            }
            if stop.load(Ordering::Relaxed) {
                return Taken::Stop;
            }
            if guard.woken {
                guard.woken = false;
                return Taken::Timeout;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Taken::Timeout;
            }
            let (next, _) = self
                .cv
                .wait_timeout(guard, left.min(Duration::from_millis(200)))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

pub enum Taken<T> {
    Value(T),
    Timeout,
    Stop,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}
