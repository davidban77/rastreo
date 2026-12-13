use anyhow::Context;
use clap::Parser;
use tracing_subscriber::filter::LevelFilter;

mod cli;
mod otlp;

pub use cli::LogFormat;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let parsed = cli::Cli::parse();
    let otlp_config =
        otlp::config_from_env(&rastreo_core::SystemEnv).context("failed to load OTLP config")?;
    init_tracing(
        parsed.verbose,
        parsed.quiet,
        parsed.log_format,
        otlp_config.as_ref(),
    )?;
    // Guard must outlive the discover run so pending OTLP exports flush before we exit.
    let _otlp_guard = init_otlp_metrics(otlp_config.as_ref())?;

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);

    let signal_tx = cancel_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    cli::run(parsed, cancel_rx).await
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let sigint = tokio::signal::ctrl_c();
    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(?e, "could not install SIGTERM handler; SIGINT only");
            sigint.await.ok();
            tracing::warn!("SIGINT received, draining and flushing sink");
            return;
        }
    };

    tokio::select! {
        _ = sigint => tracing::warn!("SIGINT received, draining and flushing sink"),
        _ = sigterm.recv() => tracing::warn!("SIGTERM received, draining and flushing sink"),
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_ok() {
        tracing::warn!("SIGINT received, draining and flushing sink");
    }
}

#[cfg(feature = "otlp")]
fn init_tracing(
    verbose: u8,
    quiet: bool,
    log_format: LogFormat,
    otlp_config: Option<&otlp::OtlpConfig>,
) -> anyhow::Result<()> {
    let rust_log = std::env::var("RUST_LOG").ok();
    let (stderr_cap, cap_handle) = tracing_subscriber::reload::Layer::new(None::<LevelFilter>);
    rastreo_core::observability::otlp::init_tracing(
        &filter_directive(verbose, quiet, rust_log.as_deref()),
        stderr_cap,
        matches!(log_format, LogFormat::Json),
        cli::stderr_supports_colour(),
        otlp_config,
    )?;
    install_the_stderr_cap_unless_logs_were_asked_for(
        cap_handle,
        verbose,
        quiet,
        rust_log.as_deref(),
    );
    Ok(())
}

#[cfg(not(feature = "otlp"))]
fn init_tracing(
    verbose: u8,
    quiet: bool,
    log_format: LogFormat,
    _otlp_config: Option<&otlp::OtlpConfig>,
) -> anyhow::Result<()> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, Layer};

    let rust_log = std::env::var("RUST_LOG").ok();
    let filter = EnvFilter::new(filter_directive(verbose, quiet, rust_log.as_deref()));
    let (stderr_cap, cap_handle) = tracing_subscriber::reload::Layer::new(None::<LevelFilter>);
    let fmt_layer: Box<dyn Layer<_> + Send + Sync> = match log_format {
        LogFormat::Text => Box::new(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(cli::stderr_supports_colour()),
        ),
        LogFormat::Json => Box::new(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .json(),
        ),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(fmt_layer.with_filter(stderr_cap))
        .init();
    install_the_stderr_cap_unless_logs_were_asked_for(
        cap_handle,
        verbose,
        quiet,
        rust_log.as_deref(),
    );
    Ok(())
}

fn install_the_stderr_cap_unless_logs_were_asked_for<S: 'static>(
    cap_handle: tracing_subscriber::reload::Handle<Option<LevelFilter>, S>,
    verbose: u8,
    quiet: bool,
    rust_log: Option<&str>,
) {
    if logs_asked_for_by_name(verbose, quiet, rust_log) {
        return;
    }
    cli::install_stderr_log_cap(move |mute| {
        let _ = cap_handle.modify(|cap| *cap = mute.then_some(LevelFilter::ERROR));
    });
}

/// A `-q` / `-v` typed on this invocation is more specific than ambient `RUST_LOG`, so it wins.
/// The result always parses, so every subscriber can build its filter without a fallback of its own.
fn filter_directive(verbose: u8, quiet: bool, rust_log: Option<&str>) -> String {
    applied_rust_log(verbose, quiet, rust_log)
        .map_or_else(|| default_level(verbose, quiet).to_string(), str::to_string)
}

fn applied_rust_log(verbose: u8, quiet: bool, rust_log: Option<&str>) -> Option<&str> {
    rust_log
        .filter(|directive| !quiet && verbose == 0 && !directive.is_empty() && parses(directive))
}

fn logs_asked_for_by_name(verbose: u8, quiet: bool, rust_log: Option<&str>) -> bool {
    !quiet && (verbose > 0 || applied_rust_log(verbose, quiet, rust_log).is_some())
}

fn parses(directive: &str) -> bool {
    tracing_subscriber::EnvFilter::builder()
        .parse(directive)
        .is_ok()
}

fn default_level(verbose: u8, quiet: bool) -> &'static str {
    if quiet {
        "error"
    } else {
        match verbose {
            0 => "info",
            1 => "debug",
            _ => "trace",
        }
    }
}

#[cfg(feature = "otlp")]
fn init_otlp_metrics(config: Option<&otlp::OtlpConfig>) -> anyhow::Result<Option<otlp::OtlpGuard>> {
    if config.is_none() {
        return Ok(None);
    }
    let mut guard = otlp::OtlpGuard::empty();
    if let Some(provider) = otlp::stashed_logger_provider() {
        otlp::attach_logger(&mut guard, provider);
    }
    if let Some(provider) = otlp::stashed_tracer_provider() {
        otlp::attach_tracer(&mut guard, provider);
    }
    Ok(Some(guard))
}

#[cfg(not(feature = "otlp"))]
fn init_otlp_metrics(_config: Option<&otlp::OtlpConfig>) -> anyhow::Result<Option<()>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    fn parse_cli<I, S>(argv: I) -> std::result::Result<cli::Cli, clap::Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString> + Clone,
    {
        cli::parse_without_env(argv)
    }

    #[test]
    fn log_format_default_is_text() {
        assert_eq!(LogFormat::default(), LogFormat::Text);
    }

    #[test]
    fn log_format_parses_from_str_text_and_json() {
        assert_eq!(
            LogFormat::from_str("text", true).expect("text parses"),
            LogFormat::Text,
        );
        assert_eq!(
            LogFormat::from_str("json", true).expect("json parses"),
            LogFormat::Json,
        );
    }

    #[test]
    fn log_format_rejects_unknown_value() {
        assert!(LogFormat::from_str("yaml", true).is_err());
    }

    #[test]
    fn cli_defaults_log_format_to_text() {
        let cli = parse_cli(["rastreo", "discover", "--target", "127.0.0.1", "-p", "22"])
            .expect("default parse");
        assert_eq!(cli.log_format, LogFormat::Text);
    }

    #[test]
    fn cli_accepts_log_format_json() {
        let cli = parse_cli([
            "rastreo",
            "--log-format",
            "json",
            "discover",
            "--target",
            "127.0.0.1",
            "-p",
            "22",
        ])
        .expect("explicit parse");
        assert_eq!(cli.log_format, LogFormat::Json);
    }

    #[test]
    fn default_level_walks_the_verbosity_ladder() {
        assert_eq!(default_level(0, false), "info");
        assert_eq!(default_level(1, false), "debug");
        assert_eq!(default_level(2, false), "trace");
        assert_eq!(default_level(9, false), "trace");
        assert_eq!(default_level(3, true), "error");
    }

    #[test]
    fn rust_log_wins_when_no_verbosity_flag_was_given() {
        assert_eq!(
            filter_directive(0, false, Some("rastreo_core=debug")),
            "rastreo_core=debug"
        );
    }

    #[test]
    fn quiet_beats_rust_log() {
        assert_eq!(filter_directive(0, true, Some("debug")), "error");
    }

    #[test]
    fn verbose_beats_rust_log() {
        assert_eq!(filter_directive(1, false, Some("error")), "debug");
        assert_eq!(filter_directive(2, false, Some("error")), "trace");
    }

    #[test]
    fn an_empty_rust_log_falls_back_to_the_flag_derived_level() {
        assert_eq!(filter_directive(0, false, Some("")), "info");
    }

    #[test]
    fn a_malformed_rust_log_falls_back_to_the_flag_derived_level() {
        assert_eq!(filter_directive(0, false, Some("rastreo=shout")), "info");
        assert_eq!(filter_directive(0, true, Some("rastreo=shout")), "error");
    }

    #[test]
    fn every_directive_handed_to_a_subscriber_parses() {
        for (verbose, quiet, rust_log) in [
            (0, false, None),
            (0, false, Some("rastreo_core=debug")),
            (0, false, Some("rastreo=shout")),
            (1, false, Some("error")),
            (0, true, Some("debug")),
            (9, false, None),
        ] {
            let directive = filter_directive(verbose, quiet, rust_log);
            assert!(parses(&directive), "unparseable directive: {directive}");
        }
    }

    #[test]
    fn verbose_asks_for_logs_by_name() {
        assert!(logs_asked_for_by_name(1, false, None));
        assert!(logs_asked_for_by_name(2, false, Some("error")));
    }

    #[test]
    fn a_rust_log_that_takes_effect_asks_for_logs_by_name() {
        assert!(logs_asked_for_by_name(0, false, Some("warn")));
    }

    #[test]
    fn an_empty_or_malformed_rust_log_does_not_ask_for_logs() {
        assert!(!logs_asked_for_by_name(0, false, Some("")));
        assert!(!logs_asked_for_by_name(0, false, Some("rastreo=shout")));
    }

    #[test]
    fn quiet_does_not_ask_for_logs() {
        assert!(!logs_asked_for_by_name(0, true, Some("debug")));
        assert!(!logs_asked_for_by_name(2, true, None));
    }

    #[test]
    fn no_flag_and_no_rust_log_does_not_ask_for_logs() {
        assert!(!logs_asked_for_by_name(0, false, None));
    }

    #[test]
    fn an_unset_rust_log_falls_back_to_the_flag_derived_level() {
        assert_eq!(filter_directive(0, false, None), "info");
        assert_eq!(filter_directive(0, true, None), "error");
    }

    #[test]
    fn cli_rejects_unknown_log_format() {
        let result = parse_cli([
            "rastreo",
            "--log-format",
            "yaml",
            "discover",
            "--target",
            "127.0.0.1",
            "-p",
            "22",
        ]);
        assert!(result.is_err(), "unknown log format must be rejected");
    }
}
