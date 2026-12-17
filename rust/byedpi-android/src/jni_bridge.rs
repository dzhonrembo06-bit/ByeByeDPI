//! JNI adapter for Android's VpnService socket-protection API.
//!
//! The VPN service owns the TUN descriptor and invokes the native run method
//! on a worker thread. This bridge passes only the fd and a Java service
//! reference into Rust; all networking and DPI processing remain in Rust.

use crate::tunnel::{run_tunnel_fd, SocketProtector, TunnelConfig};
use jni::{
    objects::{GlobalRef, JObject, JObjectArray, JValue},
    sys::jint,
    JNIEnv, JavaVM,
};
use std::{
    io,
    os::fd::RawFd,
    sync::{Arc, Mutex, OnceLock},
};
use tokio_util::sync::CancellationToken;

static ACTIVE_TUNNEL: OnceLock<Mutex<Option<CancellationToken>>> = OnceLock::new();

fn active_tunnel() -> &'static Mutex<Option<CancellationToken>> {
    ACTIVE_TUNNEL.get_or_init(|| Mutex::new(None))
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
