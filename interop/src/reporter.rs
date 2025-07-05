//! Test result reporting

use crate::tests::TestResult;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};

/// Report results to console with colored output
pub fn report_console(results: &[TestResult]) {
    println!();
    println!(
        "{}",
        "═══════════════════════════════════════════════════".bold()
    );
    println!(
        "{}",
        "  MULTIPATH QUIC INTEROPERABILITY TEST RESULTS"
            .bold()
            .cyan()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════".bold()
    );
    println!();

    // Separate core and optional tests
    let core_results: Vec<_> = results.iter().filter(|r| r.feature.is_core()).collect();
    let optional_results: Vec<_> = results.iter().filter(|r| !r.feature.is_core()).collect();

    if !core_results.is_empty() {
        println!("{}", "Core Features (HVDC):".bold().yellow());
        println!();
        for result in core_results {
            print_result(result);
        }
        println!();
    }

    if !optional_results.is_empty() {
        println!("{}", "Optional Features (ISURAMPLB):".bold().yellow());
        println!();
        for result in optional_results {
            print_result(result);
        }
        println!();
    }

    // Summary
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = results.iter().filter(|r| !r.passed).count();
    let total = results.len();

    println!(
        "{}",
        "═══════════════════════════════════════════════════".bold()
    );
    println!("{}", "  SUMMARY".bold().cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════".bold()
    );
    println!();

    println!("  Total tests:  {}", total.to_string().bold());
    println!("  Passed:       {}", passed.to_string().green().bold());
    println!("  Failed:       {}", failed.to_string().red().bold());
    println!();

    // Feature string
    let feature_string: String = results
        .iter()
        .filter(|r| r.passed)
        .map(|r| r.feature.code())
        .collect();

    println!(
        "  {}: {}",
        "Supported Features".cyan(),
        feature_string.bold().green()
    );
    println!();

    if failed > 0 {
        println!(
            "{}",
            "  ⚠ Some tests failed - see details above".yellow().bold()
        );
    } else {
        println!("{}", "  ✓ All tests passed!".green().bold());
    }

    println!(
        "{}",
        "═══════════════════════════════════════════════════".bold()
    );
    println!();
}

fn print_result(result: &TestResult) {
    let status = if result.passed {
        "✓".green().bold()
    } else {
        "✗".red().bold()
    };

    let code = format!("[{}]", result.feature.code()).cyan().bold();
    let name = result.feature.name().bold();
    let duration = format!("({:.2}s)", result.duration.as_secs_f64()).dimmed();

    println!("  {} {} {} {}", status, code, name, duration);

    if result.passed {
        println!("      {}", result.details.dimmed());
    } else if let Some(ref error) = result.error {
        println!("      {}: {}", "Error".red(), error);
    }

    println!();
}

/// JSON output format
#[derive(Debug, Serialize, Deserialize)]
pub struct JsonReport {
    pub summary: Summary,
    pub results: Vec<JsonTestResult>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Summary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub feature_string: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonTestResult {
    pub feature_code: char,
    pub feature_name: String,
    pub is_core: bool,
    pub passed: bool,
    pub duration_secs: f64,
    pub details: String,
    pub error: Option<String>,
}

/// Report results as JSON
pub fn report_json(results: &[TestResult]) -> Result<()> {
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = results.iter().filter(|r| !r.passed).count();
    let total = results.len();

    let feature_string: String = results
        .iter()
        .filter(|r| r.passed)
        .map(|r| r.feature.code())
        .collect();

    let json_results: Vec<JsonTestResult> = results
        .iter()
        .map(|r| JsonTestResult {
            feature_code: r.feature.code(),
            feature_name: r.feature.name().to_string(),
            is_core: r.feature.is_core(),
            passed: r.passed,
            duration_secs: r.duration.as_secs_f64(),
            details: r.details.clone(),
            error: r.error.clone(),
        })
        .collect();

    let report = JsonReport {
        summary: Summary {
            total,
            passed,
            failed,
            feature_string,
        },
        results: json_results,
    };

    let json = serde_json::to_string_pretty(&report)?;
    println!("{}", json);

    Ok(())
}
