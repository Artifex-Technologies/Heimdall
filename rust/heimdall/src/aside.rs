//! A question that may stay without an answer for as long as somebody likes (a drive that does not answer, a process that keeps
//! its memory to itself), asked on a thread of its own: the daemon's loop waits half a second for it, and asks no second one
//! while it is away (HEI-130).

use std::sync::mpsc;
use std::time::Duration;

const WAITS: Duration = Duration::from_millis(500);

pub struct Aside<T> {
    away: Option<mpsc::Receiver<T>>,
    /// One did not come back in time: for the log.
    pub late: bool,
}

impl<T> Default for Aside<T> {
    fn default() -> Aside<T> {
        Aside { away: None, late: false }
    }
}

impl<T: Send + Default + 'static> Aside<T> {
    /// The answer. None: it has not come in time (`back` has it later), another is still away, or there is no thread to be had.
    pub fn ask(&mut self, thread: &str, question: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        if self.away.is_some() {
            return None;
        }
        let (tell, told) = mpsc::channel();
        let ask = move || drop(tell.send(question()));
        std::thread::Builder::new().name(thread.into()).stack_size(128 << 10).spawn(ask).ok()?;
        match told.recv_timeout(WAITS) {
            Ok(answer) => Some(answer),
            Err(mpsc::RecvTimeoutError::Disconnected) => Some(T::default()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                (self.away, self.late) = (Some(told), true);
                None
            }
        }
    }

    pub fn is_away(&self) -> bool {
        self.away.is_some()
    }

    /// The answer that was late, once it is there.
    pub fn back(&mut self) -> Option<T> {
        let answer = match self.away.as_ref()?.try_recv() {
            Ok(answer) => answer,
            Err(mpsc::TryRecvError::Disconnected) => T::default(),
            Err(mpsc::TryRecvError::Empty) => return None,
        };
        self.away = None;
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_question_without_an_answer_is_waited_for_once() {
        let mut a = Aside::<u32>::default();
        assert_eq!((a.ask("test", || 1), a.late, a.is_away()), (Some(1), false, false));
        let (answer, held) = mpsc::channel();
        let since = Instant::now();
        assert_eq!((a.ask("test", move || held.recv().unwrap()), a.late, a.is_away()), (None, true, true));
        assert!(since.elapsed() < Duration::from_secs(20), "{:?}", since.elapsed());
        assert_eq!((a.ask("test", || 3), a.back()), (None, None), "nobody else is asked meanwhile");
        answer.send(2).unwrap();
        let back = std::iter::repeat_with(|| (std::thread::sleep(Duration::from_millis(5)), a.back()).1).take(4000).find_map(|b| b);
        assert_eq!((back, a.is_away()), (Some(2), false));
        assert_eq!(a.ask("test", || 4), Some(4));
    }
}
