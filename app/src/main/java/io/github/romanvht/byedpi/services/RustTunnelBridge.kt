package io.github.romanvht.byedpi.services

import android.net.VpnService

/**
 * Minimal Android system adapter. The VPN permission, TUN interface and
 * socket-protection callbacks are owned by VpnService; packet processing,
 * TCP/IP stack and DPI logic run in the Rust native library.
 */
internal class RustTunnelBridge {
    companion object {
        init {
            System.loadLibrary("byedpi_android")
        }
    }

    external fun run(service: VpnService, tunFd: Int, args: Array<String>): Int

    external fun stop()
}
