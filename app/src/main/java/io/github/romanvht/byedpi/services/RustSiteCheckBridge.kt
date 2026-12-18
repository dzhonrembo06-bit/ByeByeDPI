package io.github.romanvht.byedpi.services

/**
 * Runs HTTP reachability checks in Rust through the local SOCKS5 DPI proxy.
 */
internal class RustSiteCheckBridge {
    fun interface Callback {
        fun onSiteChecked(json: String)
    }

    companion object {
        init {
            System.loadLibrary("byedpi_android")
        }
    }

    external fun checkSites(
        proxyHost: String,
        proxyPort: Int,
        sites: Array<String>,
        requestsCount: Int,
        requestTimeoutSeconds: Long,
        concurrentRequests: Int,
        callback: Callback,
    ): Int

    external fun stop()
}
