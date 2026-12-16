//! Structured logging: JSON lines to a daily-rotated file, plus human-readable
//! stderr when running in the foreground.

use crate::config::LogConfig;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, Layer, fmt, layer::SubscriberExt, util::SubscriberInitExt};

pub fn init(
    cfg: &LogConfig,
    foreground: bool,
    to_file: bool,
) -> anyhow::Result<Option<WorkerGuard>> {
    let filter = || EnvFilter::try_new(&cfg.level).unwrap_or_else(|_| EnvFilter::new("info"));
    let mut guard = None;
    let file_layer = if to_file {
        std::fs::create_dir_all(&cfg.dir)?;
        let appender = tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("netsecd")
            .filename_suffix("log")
            .max_log_files(cfg.keep_days)
            .build(&cfg.dir)?;
        let (writer, g) = tracing_appender::non_blocking(appender);
        guard = Some(g);
        Some(
            fmt::layer()
                .json()
                .with_writer(writer)
                .with_filter(filter()),
        )
    } else {
        None
    };
    let stderr_layer = foreground.then(|| {
        fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(filter())
    });
    tracing_subscriber::registry()
        .with(file_layer)
        .with(stderr_layer)
        .try_init()?;
    Ok(guard)
}
