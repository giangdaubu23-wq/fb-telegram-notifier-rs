use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use fb_telegram_notifier::config::{ServerBindConfig, SystemEnv};
use fb_telegram_notifier::server::{create_app_with_state, AppConfig};

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Enforce fail-closed bind guard (FB-C1) BEFORE creating sockets or starting background services
    let bind_cfg = match ServerBindConfig::from_env(&SystemEnv) {
        Ok(cfg) => cfg,
        Err(err) => {
            tracing::error!("{err}");
            eprintln!("❌ {err}");
            std::process::exit(1);
        }
    };

    let data_dir = PathBuf::from("data");
    let public_dir = PathBuf::from("public");

    let (ctx, app_state) = match create_app_with_state(AppConfig {
        data_dir,
        public_dir,
        host: bind_cfg.host.clone(),
        api_token: bind_cfg.api_token.clone(),
        env: Arc::new(SystemEnv),
        monitor_deps: None,
        spawn_login_fn: None,
    }) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::error!("Khởi tạo ứng dụng thất bại: {err}");
            eprintln!("❌ Không thể khởi tạo ứng dụng: {err}");
            std::process::exit(1);
        }
    };

    let bind_host = bind_cfg
        .host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(bind_cfg.host.trim());

    let listener = match TcpListener::bind((bind_host, bind_cfg.port)).await {
        Ok(l) => l,
        Err(err) => {
            tracing::error!(
                host = %bind_cfg.host,
                port = bind_cfg.port,
                error = %err,
                "Không thể lắng nghe cổng HTTP"
            );
            eprintln!(
                "❌ Không thể khởi động máy chủ tại {}:{}: {}",
                bind_cfg.host, bind_cfg.port, err
            );
            std::process::exit(1);
        }
    };

    let display_host = if bind_host == "127.0.0.1" {
        "localhost"
    } else {
        bind_host
    };
    println!(
        "\n🚀 Facebook → Telegram Notifier đang chạy tại: http://{}:{} (bind {})",
        display_host, bind_cfg.port, bind_cfg.host
    );
    println!(
        "📋 Mở trình duyệt và truy cập http://{}:{} để cấu hình và chọn trang theo dõi.\n",
        display_host, bind_cfg.port
    );

    ctx.monitor.start_scheduler();
    ctx.telegram.start_polling();

    let serve_res = axum::serve(listener, ctx.router)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    if let Err(err) = serve_res {
        tracing::error!("Lỗi máy chủ HTTP: {err}");
    }

    tracing::info!("Đang dừng dịch vụ một cách an toàn...");
    let shutdown_cleanup = async {
        ctx.telegram.stop_polling();
        app_state.cancel_login_process();
        ctx.monitor.stop_scheduler(true).await;
    };

    if tokio::time::timeout(Duration::from_secs(5), shutdown_cleanup)
        .await
        .is_err()
    {
        tracing::warn!("Hết thời gian chờ dừng dịch vụ (5s), thoát tiến trình.");
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!("Không thể lắng nghe tín hiệu Ctrl+C: {err}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                tracing::error!("Không thể lắng nghe tín hiệu SIGTERM: {err}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Nhận tín hiệu Ctrl+C — bắt đầu tắt máy chủ.");
        }
        _ = terminate => {
            tracing::info!("Nhận tín hiệu SIGTERM — bắt đầu tắt máy chủ.");
        }
    }
}
