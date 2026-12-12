// Google CRL keybox check.

package by.sheerboy.femboydetector

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import by.sheerboy.femboydetector.model.CheckResult
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import kotlin.math.abs

object CrlCheck {

    private const val TAG = "CrlCheck"
    private const val KEY_ALIAS = "femboy_root_detector_attest_tmp"
    private const val CRL_URL = "https://android.googleapis.com/attestation/status"
    private const val ROOT_CERTS_URL = "https://android.googleapis.com/attestation/root"

    fun checkKeyboxCrl(requireInternet: Boolean): CheckResult {
        return try {
            val chain = generateAttestationChain() ?: return CheckResult(
                "crl_keybox", "SKIP", "Attestation not supported on this device"
            )

            val oversize = checkOversizedChallenge()
            val chainIssues = analyzeChainStructure(chain)
            val lifecycleIssues = analyzeCertificateLifecycle(chain)
            val cloneScore = detectKeyboxClone(chain)

            val crlResult = if (requireInternet) queryCrl(chain) else null

            cleanup()

            val issues = mutableListOf<String>()
            if (chainIssues.isNotEmpty()) issues.addAll(chainIssues)
            if (lifecycleIssues.isNotEmpty()) issues.addAll(lifecycleIssues)
            if (cloneScore > 0) issues.add("clone_score=$cloneScore")
            if (oversize) issues.add("oversized_challenge")

            when {
                crlResult == CrlStatus.REVOKED ->
                    CheckResult("crl_keybox", "FAIL",
                        "Keybox revoked in Google CRL" +
                        if (issues.isNotEmpty()) " + ${issues.joinToString(", ")}" else "")

                crlResult == CrlStatus.MASS_ABUSE ->
                    CheckResult("crl_keybox", "FAIL",
                        "Keybox mass abuse in Google CRL")

                cloneScore >= 3 ->
                    CheckResult("crl_keybox", "FAIL",
                        "Keybox clone indicators: ${issues.joinToString(", ")}")

                oversize && chainIssues.isNotEmpty() ->
                    CheckResult("crl_keybox", "FAIL",
                        issues.joinToString(", "))

                issues.isNotEmpty() ->
                    CheckResult("crl_keybox", "WARN",
                        issues.joinToString(", "))

                crlResult == CrlStatus.OK ->
                    CheckResult("crl_keybox", "PASS",
                        "Chain verified, not in CRL")

                else ->
                    CheckResult("crl_keybox", "PASS",
                        "Chain local-verified")
            }
        } catch (e: Exception) {
            cleanup()
            CheckResult("crl_keybox", "SKIP", e.message ?: "error")
        }
    }

    private fun generateAttestationChain(): List<X509Certificate>? {
        return try {
            cleanup()
            val kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            val challenge = ByteArray(32) { it.toByte() }
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .build()

            kpg.initialize(spec)
            kpg.generateKeyPair()

            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val rawChain = ks.getCertificateChain(KEY_ALIAS)
            if (rawChain == null) {
                cleanup()
                return null
            }
            rawChain.filterIsInstance<X509Certificate>()
        } catch (_: Exception) {
            cleanup()
            null
        }
    }

    private fun checkOversizedChallenge(): Boolean {
        return try {
            cleanup()
            val kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            val oversizedChallenge = ByteArray(512) { it.toByte() }
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(oversizedChallenge)
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
            cleanup()
            true
        } catch (_: Exception) {
            cleanup()
            false
        }
    }

    @Volatile
    private var cachedRootCerts: Set<String>? = null
    @Volatile
    private var lastFetchTime: Long = 0
    private val CACHE_TTL_MS = TimeUnit.HOURS.toMillis(24)

    private fun fetchGoogleRootCertificates(): Set<String>? {
        val now = System.currentTimeMillis()
        val cached = cachedRootCerts
        if (cached != null && (now - lastFetchTime) < CACHE_TTL_MS) {
            return cached
        }

        return try {
            val conn = URL(ROOT_CERTS_URL).openConnection() as HttpsURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("User-Agent", "Android")
            conn.connect()

            if (conn.responseCode != 200) {
                Log.w(TAG, "Failed to fetch root certs: HTTP ${conn.responseCode}")
                conn.disconnect()
                return null
            }

            val body = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()

            val cf = CertificateFactory.getInstance("X.509")
            val fingerprints = mutableSetOf<String>()
            val pemPattern = Regex("""-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----""")

            pemPattern.findAll(body).forEach { match ->
                try {
                    val pem = "-----BEGIN CERTIFICATE-----${match.groupValues[1]}-----END CERTIFICATE-----"
                    val cert = cf.generateCertificate(pem.byteInputStream()) as X509Certificate
                    val digest = java.security.MessageDigest.getInstance("SHA-256")
                    val fp = digest.digest(cert.publicKey.encoded)
                        .joinToString(":") { "%02X".format(it) }
                    fingerprints.add(fp)

                    val keyHash = digest.digest(cert.publicKey.encoded)
                        .joinToString("") { "%02x".format(it) }
                    fingerprints.add("key:$keyHash")
                } catch (e: Exception) {
                    Log.d(TAG, "Failed to parse cert: ${e.message}")
                }
            }

            if (fingerprints.isNotEmpty()) {
                cachedRootCerts = fingerprints
                lastFetchTime = now
                Log.i(TAG, "Fetched ${fingerprints.size / 2} root certificates")
                fingerprints
            } else {
                Log.w(TAG, "No valid certificates found in response")
                null
            }
        } catch (e: Exception) {
            Log.d(TAG, "Cannot fetch root certs (offline?): ${e.message}")
            null
        }
    }

    private fun isGoogleAttestationRoot(rootCert: X509Certificate): Boolean? {
        val rootCerts = fetchGoogleRootCertificates() ?: return null

        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val fp = digest.digest(rootCert.publicKey.encoded)
            .joinToString(":") { "%02X".format(it) }
        if (fp in rootCerts) return true

        val keyHash = digest.digest(rootCert.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }
        if ("key:$keyHash" in rootCerts) return true

        return false
    }

    private enum class CrlStatus { OK, REVOKED, MASS_ABUSE, UNKNOWN }

    private fun queryCrl(chain: List<X509Certificate>): CrlStatus {
        var conn: HttpsURLConnection? = null
        return try {
            val leaf = chain.firstOrNull() ?: return CrlStatus.UNKNOWN
            val serial = leaf.serialNumber ?: return CrlStatus.UNKNOWN
            val serialHex = serial.toString(16).lowercase().trimStart('0').ifBlank { "0" }
            val serialDec = serial.toString().trimStart('0').ifBlank { "0" }

            conn = URL(CRL_URL).openConnection() as HttpsURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("User-Agent", "Android")
            conn.connect()

            when (conn.responseCode) {
                304 -> CrlStatus.OK
                200 -> {
                    val body = conn.inputStream.bufferedReader().use { it.readText() }
                    val entries = runCatching {
                        org.json.JSONObject(body).optJSONObject("entries")
                    }.getOrNull() ?: return CrlStatus.UNKNOWN

                    val keys = entries.keys()
                    while (keys.hasNext()) {
                        val rawKey = keys.next()
                        val normalized = rawKey.lowercase().trimStart('0').ifBlank { "0" }
                        if (normalized != serialHex && normalized != serialDec) continue

                        val entry = entries.optJSONObject(rawKey)
                        val status = entry?.optString("status")?.uppercase() ?: continue
                        when {
                            status.contains("MASS") -> return CrlStatus.MASS_ABUSE
                            status == "REVOKED" || status == "SUSPENDED" ->
                                return CrlStatus.REVOKED
                        }
                    }
                    CrlStatus.OK
                }
                else -> CrlStatus.UNKNOWN
            }
        } catch (_: Exception) {
            CrlStatus.UNKNOWN
        } finally {
            conn?.disconnect()
        }
    }

    private fun analyzeChainStructure(chain: List<X509Certificate>): List<String> {
        val issues = mutableListOf<String>()
        if (chain.size <= 1) {
            issues.add("chain_length=${chain.size} (leaf-only)")
            return issues
        }
        for (i in 0 until chain.size - 1) {
            val cert = chain[i]
            val issuer = chain[i + 1]
            val issuerName = cert.issuerDN?.name ?: ""
            val subjectName = issuer.subjectDN?.name ?: ""
            if (issuerName != subjectName) {
                issues.add("issuer_mismatch@${i}")
            }
            val sigAlg = cert.sigAlgName ?: ""
            if (sigAlg.isNotEmpty() && !sigAlg.contains("SHA256") && !sigAlg.contains("SHA384")
                && !sigAlg.contains("SHA512")) {
                issues.add("weak_sigalg=$sigAlg@${i}")
            }
        }
        val root = chain.last()
        if (root.issuerDN == root.subjectDN) {
            val isKnownRoot = isGoogleAttestationRoot(root)
            when (isKnownRoot) {
                false -> issues.add("unknown_root")
                null -> Log.d(TAG, "Skipping unknown_root check (offline)")
                else -> {}
            }
        }
        return issues
    }

    private fun analyzeCertificateLifecycle(chain: List<X509Certificate>): List<String> {
        val issues = mutableListOf<String>()
        val now = Date()
        for ((i, cert) in chain.withIndex()) {
            val notBefore = cert.notBefore
            val notAfter = cert.notAfter
            if (notBefore != null && now.before(notBefore)) {
                issues.add("not_yet_valid@${i}")
            }
            if (notAfter != null && now.after(notAfter)) {
                issues.add("expired@${i}")
            }
            val serial = cert.serialNumber?.toByteArray() ?: byteArrayOf()
            if (serial.size > 0) {
                val allZeros = serial.all { it == 0.toByte() }
                val allFF = serial.all { it == 0xFF.toByte() }
                if (allZeros || allFF) issues.add("abnormal_serial@${i}")
                if (serial.size < 8 && i != 0) issues.add("short_serial@${i}(${serial.size}B)")
            }
        }
        return issues
    }

    private fun detectKeyboxClone(chain: List<X509Certificate>): Int {
        var score = 0
        if (chain.size <= 1) score += 1
        val root = chain.lastOrNull() ?: return score
        val isKnownRoot = isGoogleAttestationRoot(root)
        if (isKnownRoot == false) {
            score += 1
        }
        val leaf = chain.firstOrNull() ?: return score
        val sigAlg = leaf.sigAlgName ?: ""
        if (sigAlg.contains("SHA1") || sigAlg.contains("MD5")) score += 1
        return score
    }

    private fun cleanup() {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {}
    }
}
