use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread::{self, Builder};

pub(crate) const MAX_WORKERS: usize = 64;

pub(crate) fn run<State, Output: Send>(
    threads: usize,
    prepare: impl Fn(usize) -> io::Result<State> + Sync,
    measure: impl Fn(State) -> Output + Sync,
) -> io::Result<Vec<Output>> {
    run_with_builder(threads, |_| Ok(Builder::new()), prepare, measure)
}

fn run_with_builder<State, Output: Send>(
    threads: usize,
    builder: impl Fn(usize) -> io::Result<Builder>,
    prepare: impl Fn(usize) -> io::Result<State> + Sync,
    measure: impl Fn(State) -> Output + Sync,
) -> io::Result<Vec<Output>> {
    if !(1..=MAX_WORKERS).contains(&threads) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("worker count must be in 1..={MAX_WORKERS}"),
        ));
    }
    let start = Mutex::new(false);
    let warmed = Barrier::new(threads);
    let failed = AtomicBool::new(false);
    let (start, warmed, failed, prepare, measure) = (&start, &warmed, &failed, &prepare, &measure);
    thread::scope(|scope| {
        let mut launch = start.lock().expect("fresh start gate");
        let workers = (0..threads)
            .map(|index| {
                builder(index)?.spawn_scoped(scope, move || {
                    if !start.lock().is_ok_and(|started| *started) {
                        return Ok(None);
                    }
                    let prepared = catch_unwind(AssertUnwindSafe(|| prepare(index)));
                    if !matches!(&prepared, Ok(Ok(_))) {
                        failed.store(true, Ordering::Relaxed);
                    }
                    warmed.wait();
                    let state = prepared
                        .map_err(|_| io::Error::other("benchmark preparation panicked"))??;
                    Ok((!failed.load(Ordering::Relaxed)).then(|| measure(state)))
                })
            })
            .collect::<io::Result<Vec<_>>>();
        *launch = workers.is_ok();
        drop(launch);

        let workers = workers?;
        let mut outputs = Vec::with_capacity(threads);
        let mut failure = None;
        for worker in workers {
            match worker.join() {
                Ok(Ok(Some(output))) => outputs.push(output),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    failure.get_or_insert(error);
                }
                Err(_) => {
                    failure
                        .get_or_insert_with(|| io::Error::other("benchmark measurement panicked"));
                }
            }
        }
        failure.map_or(Ok(outputs), Err)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_start_releases_workers_before_preparation() {
        let result = run_with_builder(
            3,
            |index| {
                if index == 2 {
                    Err(io::Error::other("simulated spawn failure"))
                } else {
                    Ok(Builder::new())
                }
            },
            |_| panic!("a partial set of workers must not prepare"),
            |()| panic!("a partial set of workers must not measure"),
        );
        assert_eq!(result.unwrap_err().to_string(), "simulated spawn failure");
    }

    #[test]
    fn a_failed_warmup_closes_the_round_without_measuring() {
        let result = run(
            3,
            |index| {
                assert_ne!(index, 1, "simulated warm-up panic");
                Ok(())
            },
            |()| panic!("no worker may measure an incomplete round"),
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "benchmark preparation panicked"
        );
    }

    #[test]
    fn a_measurement_panic_still_joins_every_worker() {
        let completed = std::sync::atomic::AtomicUsize::new(0);
        let result = run(3, Ok, |index| {
            assert_ne!(index, 1, "simulated measurement panic");
            completed.fetch_add(1, Ordering::Relaxed);
        });
        assert_eq!(
            result.unwrap_err().to_string(),
            "benchmark measurement panicked"
        );
        assert_eq!(completed.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn worker_count_is_checked_before_work() {
        for threads in [0, MAX_WORKERS + 1] {
            let result = run(threads, |_| panic!("invalid worker count"), |()| ());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}
