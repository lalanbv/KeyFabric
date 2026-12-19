//! Minimal `--name value` parsing shared by the measurement examples.

pub struct Args {
    args: Vec<String>,
}

impl Args {
    pub fn from_env() -> Self {
        Self::new(std::env::args().skip(1))
    }

    pub fn new(args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            args: args.into_iter().map(Into::into).collect(),
        }
    }

    pub fn flag(&self, name: &str) -> bool {
        self.args.iter().any(|arg| arg == name)
    }

    /// The positive integer after `name`, or `default` when absent. Call
    /// [`Self::check`] first: it makes sure that `name` occurs only once.
    pub fn count(&self, name: &str, default: usize) -> Result<usize, String> {
        match self.args.iter().position(|arg| arg == name) {
            Some(position) => positive(name, self.args.get(position + 1)),
            None => Ok(default),
        }
    }

    pub fn threads(&self, default: usize) -> Result<usize, String> {
        let threads = self.count("--threads", default)?;
        if threads > crate::contention::MAX_WORKERS {
            return Err(format!(
                "--threads 不得超过 {}",
                crate::contention::MAX_WORKERS
            ));
        }
        Ok(threads)
    }

    /// Accepts only the listed flags, and the listed options with a positive
    /// integer each. Nothing may be given twice, so what was typed is what is
    /// measured.
    pub fn check(&self, flags: &[&str], options: &[&str]) -> Result<(), String> {
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = self.args.iter();
        while let Some(arg) = rest.next() {
            let takes_value = options.contains(&arg.as_str());
            if !takes_value && !flags.contains(&arg.as_str()) {
                return Err(format!("未知参数：{arg}"));
            }
            if seen.contains(&arg.as_str()) {
                return Err(format!("参数重复：{arg}"));
            }
            seen.push(arg);
            if takes_value {
                positive(arg, rest.next())?;
            }
        }
        Ok(())
    }
}

fn positive(name: &str, value: Option<&String>) -> Result<usize, String> {
    let value = value.ok_or_else(|| format!("{name} 缺少取值"))?;
    match value.parse::<usize>() {
        Ok(count) if count > 0 => Ok(count),
        _ => Err(format!("{name} 须为正整数：{value}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(args: &[&str]) -> Result<(), String> {
        Args::new(args.iter().copied()).check(&["--quick"], &["--ops", "--threads"])
    }

    #[test]
    fn every_argument_is_known_complete_and_given_once() {
        for args in [
            &[][..],
            &["--quick"],
            &["--ops", "1"],
            &["--threads", "2", "--quick", "--ops", "3"],
        ] {
            assert_eq!(check(args), Ok(()), "{args:?}");
        }
        for (args, message) in [
            (
                &["--threads", "2", "--threads", "0"][..],
                "参数重复：--threads",
            ),
            (&["--ops", "1", "--ops", "1"], "参数重复：--ops"),
            (&["--quick", "--quick"], "参数重复：--quick"),
            (&["--quick", "--ops"], "--ops 缺少取值"),
            (&["--ops", "--quick"], "--ops 须为正整数：--quick"),
            (&["--ops", "0"], "--ops 须为正整数：0"),
            (&["--ops", "-1"], "--ops 须为正整数：-1"),
            (&["--ops", ""], "--ops 须为正整数："),
            (&["--ops", "1", "2"], "未知参数：2"),
            (&["--ops=1"], "未知参数：--ops=1"),
            (&["-q"], "未知参数：-q"),
        ] {
            assert_eq!(check(args), Err(message.to_owned()), "{args:?}");
        }
        let too_big = format!("{}0", usize::MAX);
        assert!(check(&["--ops", &too_big]).is_err());
    }
}
