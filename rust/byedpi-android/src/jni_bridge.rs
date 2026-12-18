//! JNI adapter for Android's VpnService socket-protection API.
//!
//! The VPN service owns the TUN descriptor and invokes the native run method
//! on a worker thread. This bridge passes only the fd and a Java service
//! reference into Rust; all networking and DPI processing remain in Rust.

use crate::site_checker::{check_sites, SiteCheckConfig};
use crate::tunnel::{run_tunnel_fd, SocketProtector, TunnelConfig};
use byedpi_core::socks::{serve_socks5_server, DpiSettings, Socks5Config};
use jni::{
    objects::{GlobalRef, JObject, JObjectArray, JString, JValue},
    sys::{jint, jlong},
    JNIEnv, JavaVM,
};
use std::{
    io,
    os::fd::RawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

static ACTIVE_TUNNEL: OnceLock<Mutex<Option<CancellationToken>>> = OnceLock::new();
static ACTIVE_PROXY: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
static ACTIVE_SITE_CHECK: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

fn active_proxy() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    ACTIVE_PROXY.get_or_init(|| Mutex::new(None))
}

fn active_tunnel() -> &'static Mutex<Option<CancellationToken>> {
    ACTIVE_TUNNEL.get_or_init(|| Mutex::new(None))
}
fn active_site_check() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    ACTIVE_SITE_CHECK.get_or_init(|| Mutex::new(None))
}


struct AndroidSocketProtector {
    vm: Arc<JavaVM>,
    service: GlobalRef,
}

impl SocketProtector for AndroidSocketProtector {
    fn protect(&self, fd: RawFd) -> io::Result<()> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|error| io::Error::other(format!("attach Java thread: {error}")))?;

        let result = env
            .call_method(self.service.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)])
            .and_then(|value| value.z())
            .map_err(|error| {
                io::Error::other(format!("VpnService.protect({fd}) failed: {error}"))
            })?;

        if result {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("VpnService refused to protect socket fd {fd}"),
            ))
        }
    }
}

/// Starts the Rust TUN stack. This JNI call blocks until stop() is invoked.
///
/// Kotlin declaration:
/// external fun run(service: VpnService, tunFd: Int, args: Array<String>)
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustTunnelBridge_run(
    mut env: JNIEnv,
    _bridge: JObject,
    service: JObject,
    tun_fd: jint,
    args: JObjectArray<'_>,
) -> jint {
    if tun_fd < 0 {
        log::error!("RustTunnelBridge received an invalid TUN fd: {tun_fd}");
        return -1;
    }

    let cancel = CancellationToken::new();
    {
        let Ok(mut active) = active_tunnel().lock() else {
            log::error!("Rust tunnel state mutex poisoned");
            return -1;
        };
        if active.is_some() {
            log::warn!("Rust TUN stack is already running");
            return -1;
        }
        *active = Some(cancel.clone());
    }

    let result = (|| -> Result<(), String> {
        let vm = Arc::new(env.get_java_vm().map_err(|error| error.to_string())?);
        let service = env
            .new_global_ref(service)
            .map_err(|error| error.to_string())?;
        let protector = Arc::new(AndroidSocketProtector { vm, service });

        let length = env
            .get_array_length(&args)
            .map_err(|error| error.to_string())?;
        let mut arguments = Vec::with_capacity(length as usize);
        for index in 0..length {
            let value = env
                .get_object_array_element(&args, index)
                .map_err(|error| error.to_string())?;
            let value: String = env
                .get_string((&value).into())
                .map_err(|error| error.to_string())?
                .into();
            arguments.push(value);
        }
        let tunnel_config =
            TunnelConfig::from_args(&arguments).map_err(|error| error.to_string())?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;

        runtime
            .block_on(run_tunnel_fd(
                tun_fd as RawFd,
                tunnel_config,
                protector,
                cancel.clone(),
            ))
            .map_err(|error| error.to_string())
    })();

    let exit_code = match result {
        Ok(()) => 0,
        Err(error) => {
            log::error!("Rust TUN stack stopped with error: {error}");
            -1
        }
    };

    if let Ok(mut active) = active_tunnel().lock() {
        *active = None;
    }
    exit_code
}

/// Cancels the Rust TUN stack.
///
/// Kotlin declaration:
/// external fun stop()
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustTunnelBridge_stop(
    _env: JNIEnv,
    _bridge: JObject,
) {
    if let Ok(active) = active_tunnel().lock() {
        if let Some(cancel) = active.as_ref() {
            cancel.cancel();
        }
    }
}

/// Runs the pure-Rust local SOCKS5 proxy until stop() is called.
///
/// Kotlin declaration:
/// external fun run(args: Array<String>): Int
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustProxyBridge_run(
    mut env: JNIEnv,
    _bridge: JObject,
    args: JObjectArray<'_>,
) -> jint {
    let parse_result = (|| -> Result<Vec<String>, String> {
        let length = env
            .get_array_length(&args)
            .map_err(|error| error.to_string())?;
        let mut arguments = Vec::with_capacity(length as usize);
        for index in 0..length {
            let value = env
                .get_object_array_element(&args, index)
                .map_err(|error| error.to_string())?;
            let value: String = env
                .get_string((&value).into())
                .map_err(|error| error.to_string())?
                .into();
            arguments.push(value);
        }
        Ok(arguments)
    })();

    let arguments = match parse_result {
        Ok(arguments) => arguments,
        Err(error) => {
            log::error!("Failed to read RustProxyBridge arguments: {error}");
            return -1;
        }
    };
    let dpi = match DpiSettings::from_args(&arguments) {
        Ok(settings) => settings,
        Err(error) => {
            log::error!("Invalid ByeDPI command line: {error}");
            return -1;
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    {
        let Ok(mut active) = active_proxy().lock() else {
            log::error!("Rust SOCKS proxy state mutex poisoned");
            return -1;
        };
        if active.is_some() {
            log::warn!("Rust SOCKS proxy is already running");
            return -1;
        }
        *active = Some(Arc::clone(&stop));
    }

    let config = Socks5Config {
        bind: dpi.bind,
        connect_timeout: Duration::from_secs(8),
        dpi,
    };
    let result = serve_socks5_server(config, Arc::clone(&stop));
    if let Err(error) = &result {
        log::error!("Rust SOCKS5 server stopped with error: {error}");
    }

    if let Ok(mut active) = active_proxy().lock() {
        *active = None;
    }

    if result.is_ok() {
        0
    } else {
        -1
    }
}

/// Stops the Rust local SOCKS5 proxy.
///
/// Kotlin declaration:
/// external fun stop()
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustProxyBridge_stop(
    _env: JNIEnv,
    _bridge: JObject,
) {
    if let Ok(active) = active_proxy().lock() {
        if let Some(stop) = active.as_ref() {
            stop.store(true, Ordering::Release);
        }
    }
}

/// Runs concurrent HTTP checks through the local Rust SOCKS5 proxy.
///
/// Kotlin declaration:
/// external fun checkSites(
///     proxyHost: String,
///     proxyPort: Int,
///     sites: Array<String>,
///     requestsCount: Int,
///     requestTimeoutSeconds: Long,
///     concurrentRequests: Int,
///     callback: Callback
/// ): Int
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustSiteCheckBridge_checkSites(
    mut env: JNIEnv,
    _bridge: JObject,
    proxy_host: JString,
    proxy_port: jint,
    sites: JObjectArray<'_>,
    requests_count: jint,
    timeout_seconds: jlong,
    concurrency: jint,
    callback: JObject,
) -> jint {
    if proxy_port <= 0
        || proxy_port > u16::MAX as jint
        || requests_count <= 0
        || timeout_seconds <= 0
        || concurrency <= 0
    {
        return -1;
    }

    let inputs = (|| -> Result<(String, Vec<String>, Arc<JavaVM>, GlobalRef), String> {
        let proxy_host: String = env
            .get_string(&proxy_host)
            .map_err(|error| error.to_string())?
            .into();

        let length = env
            .get_array_length(&sites)
            .map_err(|error| error.to_string())?;
        let mut site_values = Vec::with_capacity(length as usize);
        for index in 0..length {
            let value = env
                .get_object_array_element(&sites, index)
                .map_err(|error| error.to_string())?;
            let value: String = env
                .get_string((&value).into())
                .map_err(|error| error.to_string())?
                .into();
            site_values.push(value);
        }

        let vm = Arc::new(env.get_java_vm().map_err(|error| error.to_string())?);
        let callback = env
            .new_global_ref(callback)
            .map_err(|error| error.to_string())?;
        Ok((proxy_host, site_values, vm, callback))
    })();

    let (proxy_host, site_values, vm, callback) = match inputs {
        Ok(values) => values,
        Err(error) => {
            log::error!("Failed to read Rust site-check parameters: {error}");
            return -1;
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    {
        let Ok(mut active) = active_site_check().lock() else {
            log::error!("Rust site-check state mutex poisoned");
            return -1;
        };
        if active.is_some() {
            log::warn!("Rust site checker is already running");
            return -1;
        }
        *active = Some(Arc::clone(&stop));
    }

    let config = SiteCheckConfig {
        proxy_host,
        proxy_port: proxy_port as u16,
        requests_count: requests_count as u32,
        request_timeout_seconds: timeout_seconds as u64,
        concurrent_requests: concurrency as usize,
    };

    let result = (|| -> Result<(), String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;

        runtime.block_on(async {
            let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
            let check_stop = Arc::clone(&stop);
            let worker =
                tokio::spawn(
                    async move { check_sites(config, site_values, check_stop, sender).await },
                );

            while let Some(site_result) = receiver.recv().await {
                let json =
                    serde_json::to_string(&site_result).map_err(|error| error.to_string())?;
                let mut callback_env = vm
                    .attach_current_thread()
                    .map_err(|error| error.to_string())?;
                let value = callback_env
                    .new_string(json)
                    .map_err(|error| error.to_string())?;
                let object: JObject = value.into();
                callback_env
                    .call_method(
                        callback.as_obj(),
                        "onSiteChecked",
                        "(Ljava/lang/String;)V",
                        &[JValue::Object(&object)],
                    )
                    .map_err(|error| error.to_string())?;
            }

            worker
                .await
                .map_err(|error| format!("site-check task failed: {error}"))?
                .map_err(|error| error.to_string())?;
            Ok::<(), String>(())
        })
    })();

    if let Err(error) = &result {
        log::error!("Rust site checker failed: {error}");
    }
    if let Ok(mut active) = active_site_check().lock() {
        *active = None;
    }
    if result.is_ok() {
        0
    } else {
        -1
    }
}

/// Cancels all active site-check requests.
///
/// Kotlin declaration:
/// external fun stop()
#[no_mangle]
pub extern "system" fn Java_io_github_romanvht_byedpi_services_RustSiteCheckBridge_stop(
    _env: JNIEnv,
    _bridge: JObject,
) {
    if let Ok(active) = active_site_check().lock() {
        if let Some(stop) = active.as_ref() {
            stop.store(true, Ordering::Release);
        }
    }
}
