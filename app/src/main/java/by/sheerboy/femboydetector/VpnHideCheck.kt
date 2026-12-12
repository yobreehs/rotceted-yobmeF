// Hidden VPN detection.

package by.sheerboy.femboydetector

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import by.sheerboy.femboydetector.model.CheckResult
import kotlinx.coroutines.delay
import java.io.File
import java.net.NetworkInterface
import java.util.Locale

internal data class VpnIface(val name: String, val kind: String, val mtu: Int)

object VpnHideCheck {

    private val PREFIXES = listOf(
        "tun", "tap", "wg", "ppp", "ipsec", "xfrm", "utun", "l2tp", "tailscale", "zt", "gre"
    )
    private val KERNEL_BUILTINS = setOf(
        "tunl0", "sit0", "ip6tnl0", "ip6gre0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0"
    )
    private val IF_N = Regex("^if\\d+$")

    fun isVpnIfaceName(name: String): Boolean {
        val n = name.lowercase(Locale.ROOT)
        if (n in KERNEL_BUILTINS) return false
        return n.contains("vpn") || PREFIXES.any { n.startsWith(it) } || IF_N.matches(n)
    }

    suspend fun check(context: Context): CheckResult {
        val id = "vpn_hide_detection"
        val cm = context.getSystemService(ConnectivityManager::class.java)
            ?: return CheckResult(id, "SKIP", "ConnectivityManager unavailable")

        var sample = sample(cm)
        if (sample.kernel.isNotEmpty() && sample.cmVpnNames.isEmpty() && !sample.cmVpnTransport) {
            delay(250)
            sample = sample(cm)
        }

        val cmVpn = sample.cmVpnTransport
        val cmNames = sample.cmVpnNames
        val libcNames = sample.libcNames
        val kernelNames = sample.kernel.map { it.name }.distinct().sorted()
        val tunLike = sample.kernel.filter {
            it.kind == "tun" || it.name.startsWith("tun") || it.name.startsWith("tap") ||
                it.name.startsWith("ppp")
        }
        val other = sample.kernel - tunLike
        val nativeOk = sample.nativeOk

        if (!sample.cmOk) {
            return CheckResult(id, "SKIP", "ACCESS_NETWORK_STATE unavailable — framework lens cannot run")
        }

        val items = buildList {
            add("ConnectivityManager VPN=${if (cmVpn) "yes" else "no"}${cmNames.takeIf { it.isNotEmpty() }?.let { " $it" } ?: ""}")
            add("NetworkInterface=${libcNames.ifEmpty { "-" }}")
            add("kernel=${kernelNames.ifEmpty { "-" }}")
            if (!nativeOk) add("raw netlink lens unavailable")
        }

        return when {
            kernelNames.isEmpty() && !cmVpn && libcNames.isEmpty() ->
                CheckResult(id, "PASS", "No VPN interface visible", items)

            cmVpn ->
                CheckResult(id, "PASS", "VPN is visible to ConnectivityManager${cmNames.takeIf { it.isNotEmpty() }?.let { " ($it)" } ?: ""}", items)

            libcNames.isNotEmpty() ->
                CheckResult(id, "WARN", "Tunnel interface $libcNames is up via libc but ConnectivityManager reports no VPN transport", items)

            !nativeOk ->
                CheckResult(id, "WARN", "Tunnel(s) $kernelNames visible only via procfs; raw netlink lens unavailable", items)

            tunLike.isNotEmpty() ->
                CheckResult(id, "FAIL", "VPN is active at kernel level but hidden from ConnectivityManager: ${tunLike.joinToString { it.name }}", items)

            other.isNotEmpty() ->
                CheckResult(id, "WARN", "Out-of-framework kernel tunnel (${other.joinToString { "${it.name}/${it.kind}" }}) — kernel WireGuard/IPsec or hidden VpnService", items)

            else -> CheckResult(id, "PASS", "No VPN interface", items)
        }
    }

    private data class Sample(
        val cmOk: Boolean,
        val cmVpnTransport: Boolean,
        val cmVpnNames: List<String>,
        val libcNames: List<String>,
        val kernel: List<VpnIface>,
        val nativeOk: Boolean,
    )

    @Suppress("DEPRECATION")
    private fun sample(cm: ConnectivityManager): Sample {
        var transport = false
        var cmOk = true
        val names = mutableListOf<String>()
        runCatching {
            for (n in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    transport = true
                    cm.getLinkProperties(n)?.interfaceName?.takeIf { it.isNotBlank() }?.let(names::add)
                }
            }
            if (cm.getNetworkInfo(ConnectivityManager.TYPE_VPN)?.isConnected == true) transport = true
        }.onFailure {
            if (it is SecurityException) cmOk = false
        }

        val libc = runCatching {
            NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { it.isUp && isVpnIfaceName(it.name) }
                .map { it.name }
        }.getOrDefault(emptyList())

        val native = VpnKernelLens.read()
        val proc = runCatching {
            File("/proc/self/net/dev").readLines().drop(1)
                .map { it.substringBefore(':').trim() }
                .filter { it.isNotEmpty() && isVpnIfaceName(it) }
        }.getOrDefault(emptyList())
        val route = runCatching {
            File("/proc/self/net/route").readLines().drop(1)
                .mapNotNull { it.trim().split(Regex("\\s+")).firstOrNull() }
                .filter { it.isNotEmpty() && isVpnIfaceName(it) }
        }.getOrDefault(emptyList())

        val kernel = when {
            native != null -> native
            else -> (proc + route).distinct().map { VpnIface(it, "procfs", 0) }
        }
        return Sample(cmOk, transport, names.distinct(), libc.distinct(), kernel, native != null)
    }
}

internal object VpnKernelLens {
    fun read(): List<VpnIface>? = runCatching {
        val raw = DetectorEngine.vpnKernelIfaces()
        if (raw == "!ERR") return@runCatching null
        if (raw.isBlank()) return@runCatching emptyList<VpnIface>()
        raw.lineSequence().filter { it.isNotBlank() }.map { line ->
            val p = line.split('|')
            VpnIface(
                name = p.getOrElse(0) { "" },
                kind = p.getOrElse(1) { "" },
                mtu = p.getOrElse(2) { "0" }.toIntOrNull() ?: 0,
            )
        }.toList()
    }.getOrNull()
}
