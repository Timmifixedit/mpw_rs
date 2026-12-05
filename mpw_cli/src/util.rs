use crate::util::detail::State;
use std::cmp::min;
use std::sync::mpsc;
use std::thread;
use mpw_core::vault::TmpFileHandle;

#[macro_export]
macro_rules! print_if_error {
    ($expr:expr) => {
        print_if_error!($expr, "");
    };
    ($expr:expr, $msg:expr) => {
        let run = || -> Result<_, _> { $expr };
        if let Err(e) = run() {
            println!("{}{e}", $msg);
        }
    };
}

mod detail {
    pub enum State {
        Empty,
        InWord,
        InOpt,
    }
}

pub fn current_arg_idx(pos: usize, line: &str) -> usize {
    let trimmed = line[..min(pos, line.len())].trim_start();
    let mut res = 0usize;
    let mut state = State::Empty;
    for c in trimmed.chars() {
        match state {
            State::Empty => {
                if c.is_alphanumeric() {
                    state = State::InWord
                } else if c == '-' {
                    state = State::InOpt
                }
            }
            State::InWord => {
                if c.is_whitespace() {
                    state = State::Empty;
                    res += 1;
                }
            }
            State::InOpt => {
                if c.is_whitespace() {
                    state = State::Empty;
                }
            }
        }
    }

    res
}

/// Background worker that receives `TmpFileHandle`s and finalizes them sequentially.
/// This allows filesystem sync/rename/delete operations to run in parallel with vault crypto operations.
/// All sender clones must be dropped before the worker, so its thread can finish.
pub struct FinalizerWorker {
    tx: Option<mpsc::Sender<TmpFileHandle>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FinalizerWorker {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<TmpFileHandle>();
        let handle = thread::spawn(move || {
            while let Ok(file_handle) = rx.recv() {
                if let Err(e) = file_handle.finalize() {
                    eprintln!("Failed to finalize file: {}", e);
                }
            }
        });
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }

    pub fn sender(&self) -> mpsc::Sender<TmpFileHandle> {
        self.tx.as_ref().unwrap().clone()
    }
}

impl Drop for FinalizerWorker {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            eprintln!("Finalizer worker thread panicked");
        }
        
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::time::Duration;

    #[test]
    fn finalizer_drop_closes_channel_and_joins() {
        let worker = FinalizerWorker::new();
        let (done_tx, done_rx) = mpsc::channel();
        thread::spawn(move || {
            drop(worker);
            done_tx.send(()).unwrap();
        });
        assert!(done_rx.recv_timeout(Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn finalizer_drop_waits_for_worker() {
        let (tx, _rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = FinalizerWorker {
            tx: Some(tx),
            handle: Some(thread::spawn(move || release_rx.recv().unwrap())),
        };
        thread::spawn(move || {
            drop(worker);
            done_tx.send(()).unwrap();
        });
        let returned_early = done_rx.recv_timeout(Duration::from_millis(100)).is_ok();
        release_tx.send(()).unwrap();
        assert!(!returned_early, "drop returned before the worker finished");
        assert!(done_rx.recv_timeout(Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn test_get_arg_index() {
        assert_eq!(current_arg_idx(7, " test one two"), 1);
        assert_eq!(current_arg_idx(3, " test one two"), 0);
        assert_eq!(current_arg_idx(14, " bla -s 3 --blabla 15"), 2);
        assert_eq!(current_arg_idx(100, " bla -s 30 move --blabla 15"), 3);
        assert_eq!(current_arg_idx(100, ""), 0);
        assert_eq!(current_arg_idx(4, " -t 4"), 0);
        assert_eq!(current_arg_idx(10, "abc -t def "), 1);
        assert_eq!(current_arg_idx(11, "abc -t def  "), 2);
    }
}
