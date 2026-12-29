use super::super::{
    build_graph::UnitBin,
    inventory,
    process::{Result, checked, run_parallel},
};
use crate::domain::{
    cli::Options,
    job_budget::{Allocation, JobBudget},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

pub struct SuiteJob {
    pub package: String,
    pub target: String,
    pub filter: Option<&'static str>,
    pub exe: PathBuf,
    pub pkg_dir: PathBuf,
    pub priority: u8,
}

pub struct SuiteOutcome {
    pub package: String,
    pub target: String,
    pub label: String,
    pub result: Result<Value>,
}

fn configure_test_env(
    cmd: &mut Command,
    pkg_dir: &Path,
    repo: &Path,
    pkg: &str,
    opts: &Options,
    mode: &str,
    test_threads: usize,
) {
    cmd.current_dir(pkg_dir)
        .env("RUST_TEST_THREADS", test_threads.to_string())
        .env("CARGO_MANIFEST_DIR", pkg_dir)
        .env("CARGO_PKG_NAME", pkg)
        .env("CARGO_TERM_COLOR", "never")
        .env("BROXY_GATE_SOURCE_REPO", repo)
        .env_remove("PROPTEST_CASES");
    if mode == "gate_cases" {
        cmd.env("PROPTEST_CASES", opts.cases.to_string());
    }
    cmd.env("BROXY_GATE_CASES", opts.cases.to_string())
        .env("PROPTEST_RNG_SEED", opts.seed.to_string())
        .env("BROXY_DST_SEED", opts.seed.to_string());
}

pub fn parse_libtest(stdout: &[u8], minimum: usize) -> Result<(usize, BTreeSet<String>)> {
    let mut total_passed = 0usize;
    let mut total_ignored = 0usize;
    let mut ignored_names = BTreeSet::new();
    for line in std::str::from_utf8(stdout)?.lines() {
        let trimmed = line.trim_start();
        if let Some(summary) = trimmed.strip_prefix("test result: ok. ") {
            let (count, rest) = summary
                .split_once(" passed;")
                .ok_or("malformed libtest result")?;
            total_passed += count.parse::<usize>()?;
            if let Some((_, after_failed)) = rest.split_once(" failed; ")
                && let Some((ign_str, _)) = after_failed.split_once(" ignored")
            {
                total_ignored += ign_str.trim().parse::<usize>()?;
            }
        } else if let Some(rest) = trimmed.strip_prefix("test ")
            && let Some((name, status)) = rest.split_once(" ... ")
            && status.starts_with("ignored")
        {
            ignored_names.insert(name.trim().to_owned());
        }
    }
    if total_passed < minimum {
        return Err(format!("libtest passed {total_passed}, required {minimum}").into());
    }
    if ignored_names.len() != total_ignored {
        return Err(format!(
            "libtest ignored summary mismatch: header={total_ignored}, listed={}",
            ignored_names.len()
        )
        .into());
    }
    Ok((total_passed, ignored_names))
}

pub fn passed_only(stdout: &[u8], minimum: usize) -> Result<usize> {
    let mut total = 0usize;
    for line in std::str::from_utf8(stdout)?.lines() {
        if let Some(summary) = line.trim_start().strip_prefix("test result: ok. ") {
            let (count, _) = summary
                .split_once(" passed;")
                .ok_or("malformed libtest result")?;
            total += count.parse::<usize>()?;
        }
    }
    if total < minimum {
        return Err(format!("libtest passed {total}, required {minimum}").into());
    }
    Ok(total)
}

fn check_ignored(pkg: &str, target: &str, observed: &BTreeSet<String>) -> Result<Vec<String>> {
    let expected: BTreeSet<String> = inventory::expected_ignored(pkg, target)
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if observed != &expected {
        return Err(format!(
            "{pkg}/{target} ignored set mismatch: expected {expected:?}, observed {observed:?}"
        )
        .into());
    }
    Ok(observed.iter().cloned().collect())
}

fn run_direct_binary(
    job: &SuiteJob,
    opts: &Options,
    repo: &Path,
    test_threads: usize,
) -> Result<Value> {
    let started = std::time::Instant::now();
    let mode = inventory::budget(&job.target);
    let mut cmd = Command::new(&job.exe);
    configure_test_env(
        &mut cmd,
        &job.pkg_dir,
        repo,
        &job.package,
        opts,
        mode,
        test_threads,
    );
    if let Some(test) = job.filter {
        cmd.args([test, "--exact"]);
    }
    let out = checked(&mut cmd)?;
    let (count, ignored) = parse_libtest(&out.stdout, 1)?;
    let explicit_ignored = if job.filter.is_none() {
        check_ignored(&job.package, &job.target, &ignored)?
    } else {
        Vec::new()
    };
    let mut detail = json!({
        "package": job.package,
        "target": job.target,
        "filter": job.filter,
        "passed": count,
        "test_threads": test_threads,
        "budget_mode": mode,
        "elapsed_ms": started.elapsed().as_millis(),
    });
    if !explicit_ignored.is_empty()
        && let Some(obj) = detail.as_object_mut()
    {
        obj.insert("ignored_explicit".into(), json!(explicit_ignored));
    }
    Ok(detail)
}

// Some tests create their own process pool outside libtest. Give them the entire
// gate budget without running other suites or sibling tests at the same time.
fn partition_jobs(jobs: Vec<SuiteJob>) -> (Vec<SuiteJob>, Vec<SuiteJob>) {
    jobs.into_iter()
        .partition(|job| job.package == "broxy-cli" && job.target == "storage_contention")
}

pub fn run_jobs(
    jobs: Vec<SuiteJob>,
    opts: &Options,
    repo: &Path,
    allocation: Allocation,
) -> Result<Vec<SuiteOutcome>> {
    let (exclusive, shared) = partition_jobs(jobs);
    let run = |job: &SuiteJob, threads| {
        let label = job
            .filter
            .map_or_else(|| format!("{}/{}", job.package, job.target), str::to_owned);
        let result = run_direct_binary(job, opts, repo, threads);
        SuiteOutcome {
            package: job.package.clone(),
            target: job.target.clone(),
            label,
            result,
        }
    };
    let mut done: Vec<_> = exclusive.iter().map(|job| run(job, 1)).collect();
    done.extend(run_parallel(shared, allocation.workers, |job| {
        run(job, allocation.per_worker)
    })?);
    Ok(done)
}

pub fn run_unit_bins(
    bins: &[UnitBin],
    opts: &Options,
    scope: Option<&BTreeSet<String>>,
    repo: &Path,
    budget: JobBudget,
) -> Result<Value> {
    let selected: Vec<UnitBin> = bins
        .iter()
        .filter(|b| scope.is_none_or(|s| s.contains(&b.package)))
        .cloned()
        .collect();
    if selected.is_empty() && scope.is_some() {
        return Ok(json!({"passed": 0, "binaries": 0, "budget_mode": "gate_cases"}));
    }
    let bin_count = selected.len();
    let allocation = budget.split(bin_count.min(8));
    let results = run_parallel(selected, allocation.workers, |bin| -> Result<usize> {
        let mut cmd = Command::new(&bin.exe);
        configure_test_env(
            &mut cmd,
            &bin.pkg_dir,
            repo,
            &bin.package,
            opts,
            "gate_cases",
            allocation.per_worker,
        );
        let out = checked(&mut cmd)?;
        let (n, ignored) = parse_libtest(&out.stdout, 0)?;
        if !ignored.is_empty() {
            return Err(format!(
                "unexpected ignored unit tests in {}/{}: {ignored:?}",
                bin.package, bin.target
            )
            .into());
        }
        Ok(n)
    })?;
    let mut total = 0usize;
    for item in results {
        total += item?;
    }
    if scope.is_none() && total < 1 {
        return Err("workspace unit tests passed 0".into());
    }
    Ok(
        json!({"passed": total, "binaries": bin_count, "workers": allocation.workers, "test_threads": allocation.per_worker, "budget_mode": "gate_cases"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_bins_require_tests_only_for_the_whole_workspace() -> Result<()> {
        use crate::domain::cli::{self, Action};

        let Action::Run(opts) = cli::parse(vec!["run".into()])?.action else {
            return Err("expected run options".into());
        };
        let budget = JobBudget::new(Some(1), 1, None)?;
        let run = |scope| run_unit_bins(&[], &opts, scope, Path::new("."), budget);
        let scope = BTreeSet::from(["integration-only".to_owned()]);
        let report = run(Some(&scope))?;
        assert_eq!(report["binaries"], 0);
        assert_eq!(report["passed"], 0);
        let Err(error) = run(None) else {
            return Err("empty workspace passed".into());
        };
        assert_eq!(error.to_string(), "workspace unit tests passed 0");
        Ok(())
    }

    #[test]
    fn self_parallelizing_burst_runs_alone_without_dropping_other_targets() {
        let job = |package: &str, target: &str| SuiteJob {
            package: package.into(),
            target: target.into(),
            filter: None,
            exe: PathBuf::new(),
            pkg_dir: PathBuf::new(),
            priority: 0,
        };
        let (exclusive, shared) = partition_jobs(vec![
            job("broxy-cli", "cli_e2e"),
            job("broxy-cli", "storage_contention"),
            job("other", "storage_contention"),
        ]);
        assert_eq!(exclusive.len(), 1);
        assert_eq!(exclusive[0].package, "broxy-cli");
        assert_eq!(exclusive[0].target, "storage_contention");
        assert_eq!(shared.len(), 2);
        assert_eq!(shared[0].target, "cli_e2e");
        assert_eq!(shared[1].package, "other");
        let (exclusive, shared) = partition_jobs(Vec::new());
        assert!(exclusive.is_empty() && shared.is_empty());
    }
}
