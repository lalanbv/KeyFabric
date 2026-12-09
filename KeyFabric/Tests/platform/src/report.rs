//! 统一的结果输出：每行一个判定，便于复制到 Issue / PR。

#[derive(Default)]
pub struct Report {
    failures: usize,
}

impl Report {
    pub fn section(&self, title: &str) {
        println!("\n== {title}");
    }

    pub fn pass(&mut self, id: &str, detail: impl AsRef<str>) {
        println!("PASS    {id:<28} {}", detail.as_ref());
    }

    pub fn fail(&mut self, id: &str, detail: impl AsRef<str>) {
        self.failures += 1;
        println!("FAIL    {id:<28} {}", detail.as_ref());
    }

    pub fn check(&mut self, id: &str, ok: bool, detail: impl AsRef<str>) {
        if ok {
            self.pass(id, detail)
        } else {
            self.fail(id, detail)
        }
    }

    pub fn info(&mut self, id: &str, detail: impl AsRef<str>) {
        println!("INFO    {id:<28} {}", detail.as_ref());
    }

    pub fn manual(&mut self, id: &str, detail: impl AsRef<str>) {
        println!("MANUAL  {id:<28} {}", detail.as_ref());
    }

    pub fn failures(&self) -> usize {
        self.failures
    }
}
