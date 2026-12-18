package io.github.romanvht.byedpi.services

/**
 * Local SOCKS5 proxy and DPI service. Its listener, protocol handling and
 * packet processing are implemented in Rust.
 */
internal class RustProxyBridge {
    companion object {
        init {
            System.loadLibrary("byedpi_android")
        }
    }

    external fun run(args: Array<String>): Int

    external fun stop()
}
