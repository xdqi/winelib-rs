//! Control the Wine application test entry. Never dispatch Windows work on
//! libtest threads: explicit parallelism gets a new prefix per case.
use crate::Result;
use std::process::{Command, Stdio};

#[derive(Default)]
pub struct Options {
    pub filter: Option<String>,
    pub mode: Option<String>,
    pub exact: bool,
    pub list: bool,
    pub skip: Vec<String>,
    pub isolate: bool,
    pub jobs: Option<usize>,
    pub timeout: Option<usize>,
}

pub fn number(flag: &str, value: &str, limit: usize) -> Result<usize> {
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=limit).contains(n))
        .ok_or_else(|| format!("{flag} expects an integer in 1..={limit}").into())
}

impl Options {
    pub fn run(&self, mut runner: Command, backends: &[&str]) -> Result<()> {
        let jobs = self.jobs.unwrap_or(1);
        let mut failed = Vec::new();
        for backend in backends {
            eprintln!("Winelib test backend: {backend}");
            runner
                .env("WINELIB_TEST_BACKEND", backend)
                .env(
                    "WINELIB_TEST_FILTER",
                    self.filter.as_deref().unwrap_or_default(),
                )
                .env(
                    "WINELIB_TEST_MODE",
                    self.mode.as_deref().unwrap_or_default(),
                )
                .env("WINELIB_TEST_EXACT", if self.exact { "1" } else { "0" })
                .env("WINELIB_TEST_SKIP", self.skip.join("\n"))
                .env("WINELIB_TEST_LIST", if self.list { "1" } else { "0" });
            if let Some(seconds) = self.timeout {
                runner.env("WINELIB_TEST_TIMEOUT", seconds.to_string());
            }
            if self.list || (!self.isolate && jobs == 1) {
                let status = runner.status()?;
                if !status.success() {
                    failed.push(format!("{backend}: {status}"));
                }
                continue;
            }

            // Discovery is run once per backend. Ignore sandbox and Wine logs.
            let output = runner
                .env("WINELIB_TEST_LIST", "discover")
                // A previous backend may have inherited stdout for its cases.
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .output()?;
            if !output.status.success() {
                failed.push(format!("{backend}: discovery failed ({})", output.status));
                continue;
            }
            let listing = String::from_utf8(output.stdout)?;
            let names = listing
                .lines()
                .filter_map(|line| line.strip_prefix("winelib-case: "))
                .collect::<Vec<_>>();
            if !listing
                .lines()
                .any(|line| line == "winelib-discovery-complete")
            {
                return Err(
                    "missing Wine test discovery response; check the runtime version".into(),
                );
            }
            runner
                .env("WINELIB_TEST_LIST", "0")
                .env("WINELIB_TEST_EXACT", "1")
                .env("WINELIB_TEST_SKIP", "")
                .stdout(Stdio::inherit());
            eprintln!("Running {} isolated cases on {backend}", names.len());
            for batch in names.chunks(jobs) {
                let mut children = Vec::new();
                for name in batch {
                    match runner.env("WINELIB_TEST_FILTER", name).spawn() {
                        Ok(child) => children.push((name, child)),
                        Err(err) => failed.push(format!("{backend}/{name}: {err}")),
                    }
                }
                for (name, mut child) in children {
                    match child.wait() {
                        Ok(status) if status.success() => (),
                        Ok(status) => failed.push(format!("{backend}/{name}: {status}")),
                        Err(err) => failed.push(format!("{backend}/{name}: {err}")),
                    }
                }
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join(", ").into())
        }
    }
}
