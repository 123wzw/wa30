use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use reqwest::Client;
use serde_json::{json, Value};
use tracing_subscriber::EnvFilter;

use netpolicy_common::{ComplexityReport, PolicyRuleSet};

#[derive(Parser)]
#[command(name = "netpolicy")]
#[command(about = "Network Policy Sandbox CLI", version)]
struct Cli {
    #[arg(long, default_value = "http://localhost:8080", env = "NETPOLICY_BACKEND")]
    backend: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Export {
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Yaml)]
        format: OutputFormat,

        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    Apply {
        #[arg(short, long)]
        file: PathBuf,
    },

    Status,

    Stats,

    Events {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },

    Policies,

    Topology,

    Reset,

    Complexity {
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    Attack {
        #[command(subcommand)]
        action: AttackCommands,
    },
}

#[derive(Subcommand)]
enum AttackCommands {
    Types,
    State,
    Stop,
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum OutputFormat {
    Json,
    Yaml,
    Text,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let client = Client::new();

    match cli.command {
        Commands::Export { format, output } => {
            export_ruleset(&client, &cli.backend, format, output).await?
        }
        Commands::Apply { file } => apply_ruleset(&client, &cli.backend, file).await?,
        Commands::Status => status(&client, &cli.backend).await?,
        Commands::Stats => stats(&client, &cli.backend).await?,
        Commands::Events { limit } => events(&client, &cli.backend, limit).await?,
        Commands::Policies => policies(&client, &cli.backend).await?,
        Commands::Topology => topology(&client, &cli.backend).await?,
        Commands::Reset => reset(&client, &cli.backend).await?,
        Commands::Complexity { format, output } => {
            complexity_report(&client, &cli.backend, format, output).await?
        }
        Commands::Attack { action } => match action {
            AttackCommands::Types => attack_types(&client, &cli.backend).await?,
            AttackCommands::State => attack_state(&client, &cli.backend).await?,
            AttackCommands::Stop => attack_stop(&client, &cli.backend).await?,
        },
    }

    Ok(())
}

async fn export_ruleset(
    client: &Client,
    backend: &str,
    format: OutputFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let url = format!("{}/api/ruleset", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to export ruleset: {} - {}", status, body);
    }

    let ruleset: PolicyRuleSet = response.json().await?;

    let content = match format {
        OutputFormat::Json | OutputFormat::Text => serde_json::to_string_pretty(&ruleset)?,
        OutputFormat::Yaml => serde_yaml::to_string(&ruleset)?,
    };

    match output {
        Some(path) => {
            fs::write(&path, content)?;
            println!("Ruleset exported to {}", path.display());
        }
        None => println!("{}", content),
    }

    Ok(())
}

async fn apply_ruleset(
    client: &Client,
    backend: &str,
    file: PathBuf,
) -> anyhow::Result<()> {
    let content = fs::read_to_string(&file)?;

    let ruleset: PolicyRuleSet = if file.extension().map_or(false, |e| e == "yaml" || e == "yml") {
        serde_yaml::from_str(&content)?
    } else {
        serde_json::from_str(&content)?
    };

    let request = json!({
        "topology": null,
        "policies": ruleset.policies
    });

    let url = format!("{}/api/policies", backend);
    let response = client.post(&url).json(&request["policies"]).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to apply ruleset: {} - {}", status, body);
    }

    println!("Ruleset applied successfully with {} policies", ruleset.policies.len());
    Ok(())
}

async fn status(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/health", backend);
    let response = client.get(&url).send().await?;

    if response.status().is_success() {
        println!("✅ Backend is running at {}", backend);
    } else {
        println!("❌ Backend is not reachable at {}", backend);
    }

    Ok(())
}

async fn stats(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/stats", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get stats: {} - {}", status, body);
    }

    let stats: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&stats)?);
    Ok(())
}

async fn events(client: &Client, backend: &str, limit: usize) -> anyhow::Result<()> {
    let url = format!("{}/api/events?limit={}", backend, limit);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get events: {} - {}", status, body);
    }

    let events: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&events)?);
    Ok(())
}

async fn policies(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/policies", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get policies: {} - {}", status, body);
    }

    let policies: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&policies)?);
    Ok(())
}

async fn topology(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/topology", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get topology: {} - {}", status, body);
    }

    let topology: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&topology)?);
    Ok(())
}

async fn reset(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/stats", backend);
    let response = client.post(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to reset stats: {} - {}", status, body);
    }

    println!("Stats reset successfully");
    Ok(())
}

async fn complexity_report(
    client: &Client,
    backend: &str,
    format: OutputFormat,
    output: Option<PathBuf>,
) -> anyhow::Result<()> {
    let url = format!("{}/api/complexity", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get complexity report: {} - {}", status, body);
    }

    let report: ComplexityReport = response.json().await?;

    let content = match format {
        OutputFormat::Json => serde_json::to_string_pretty(&report)?,
        OutputFormat::Yaml => serde_yaml::to_string(&report)?,
        OutputFormat::Text => format_complexity_report(&report),
    };

    match output {
        Some(path) => {
            fs::write(&path, &content)?;
            println!("Complexity report exported to {}", path.display());
        }
        None => println!("{}", content),
    }

    Ok(())
}

fn format_complexity_report(report: &ComplexityReport) -> String {
    let mut output = String::new();

    output.push_str(&format!("\n{}", "=".repeat(60)));
    output.push_str("\n          规则复杂度分析报告");
    output.push_str(&format!("\n{}", "=".repeat(60)));
    output.push_str(&format!("\n\n📊 规则统计:"));
    output.push_str(&format!("\n  总规则数:       {}", report.total_rules));
    output.push_str(&format!("\n  启用规则:       {} ({:.1}%)", report.enabled_rules,
        if report.total_rules > 0 { report.enabled_rules as f64 / report.total_rules as f64 * 100.0 } else { 0.0 }));
    output.push_str(&format!("\n  禁用规则:       {}", report.disabled_rules));
    output.push_str(&format!("\n  Allow 规则:     {}", report.allow_rules));
    output.push_str(&format!("\n  Deny 规则:      {}", report.deny_rules));

    output.push_str(&format!("\n\n⚡ 性能指标:"));
    output.push_str(&format!("\n  总复杂度分数:   {}", report.total_complexity_score));
    output.push_str(&format!("\n  平均复杂度:     {:.1}", report.average_complexity));
    output.push_str(&format!("\n  最坏情况查找:   {} 次", report.worst_case_lookups));
    output.push_str(&format!("\n  预估CPU周期:    {} 周期/包", report.estimated_cycles_per_packet));

    output.push_str(&format!("\n\n📈 规则详情:\n"));
    output.push_str(&format!("{}{}  {}  {}\n",
        "─".repeat(40), "─".repeat(10), "─".repeat(8), "─".repeat(16)));
    output.push_str(&format!("{:<40} {:>10}  {:>8}  {}\n",
        "规则名称", "复杂度", "CPU周期", "性能分类"));
    output.push_str(&format!("{}{}  {}  {}\n",
        "─".repeat(40), "─".repeat(10), "─".repeat(8), "─".repeat(16)));

    for rc in &report.rule_complexities {
        let category_color = match rc.performance_category {
            netpolicy_common::PerformanceCategory::Low => "✓",
            netpolicy_common::PerformanceCategory::Medium => "⚠",
            netpolicy_common::PerformanceCategory::High => "✗",
            netpolicy_common::PerformanceCategory::Critical => "✗✗",
        };
        output.push_str(&format!("{:<40} {:>10}  {:>8}  {} {}\n",
            truncate(&rc.rule_name, 38),
            rc.complexity_score,
            rc.estimated_cycles,
            category_color,
            rc.performance_category.display_name()));
        if !rc.factors.is_empty() {
            output.push_str(&format!("  匹配条件: {}\n", rc.factors.join(", ")));
        }
    }

    if !report.recommendations.is_empty() {
        output.push_str(&format!("\n💡 优化建议:\n"));
        for (i, rec) in report.recommendations.iter().enumerate() {
            output.push_str(&format!("  {}. {}\n", i + 1, rec));
        }
    }

    output.push_str(&format!("\n{}\n", "=".repeat(60)));

    output
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let mut result: String = s.chars().take(max_len - 3).collect();
        result.push_str("...");
        result
    }
}

async fn attack_types(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/attack/types", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get attack types: {} - {}", status, body);
    }

    let types: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&types)?);
    Ok(())
}

async fn attack_state(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/attack/state", backend);
    let response = client.get(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to get attack state: {} - {}", status, body);
    }

    let state: Value = response.json().await?;
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}

async fn attack_stop(client: &Client, backend: &str) -> anyhow::Result<()> {
    let url = format!("{}/api/attack/stop", backend);
    let response = client.post(&url).send().await?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await?;
        anyhow::bail!("Failed to stop attack: {} - {}", status, body);
    }

    let state: Value = response.json().await?;
    println!("Attack stopped. Current state:");
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}
