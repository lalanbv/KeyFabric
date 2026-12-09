//! Minimal `--name value` parsing shared by the measurement examples.

pub struct Args {
    args: Vec<String>,
}

impl Args {
    pub fn from_env() -> Self {
        Self {
            args: std::env::args().skip(1).collect(),
        }
    }

    pub fn flag(&self, name: &str) -> bool {
        self.args.iter().any(|arg| arg == name)
    }

    /// The positive integer after `name`, or `default` when absent.
    pub fn count(&self, name: &str, default: usize) -> Result<usize, String> {
        let Some(position) = self.args.iter().position(|arg| arg == name) else {
            return Ok(default);
        };
        let value = self
            .args
            .get(position + 1)
            .ok_or_else(|| format!("{name} 缺少取值"))?;
        match value.parse::<usize>() {
            Ok(count) if count > 0 => Ok(count),
            _ => Err(format!("{name} 须为正整数：{value}")),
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

    /// Rejects anything other than the listed flags and options with values.
    pub fn check_known(&self, flags: &[&str], options: &[&str]) -> Result<(), String> {
        let mut rest = self.args.iter();
        while let Some(arg) = rest.next() {
            if options.contains(&arg.as_str()) {
                rest.next();
            } else if !flags.contains(&arg.as_str()) {
                return Err(format!("未知参数：{arg}"));
            }
        }
        Ok(())
    }
}
