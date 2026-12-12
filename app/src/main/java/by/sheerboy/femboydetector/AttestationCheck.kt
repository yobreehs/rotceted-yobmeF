// AndroidKeyStore attestation checks.

package by.sheerboy.femboydetector

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import by.sheerboy.femboydetector.model.CheckResult
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.SecureRandom
import java.security.cert.X509Certificate

object AttestationCheck {

    private const val KEY_ALIAS = "femboy_attestation_probe"
    private const val KEY_ALIAS_IDENTITY = "femboy_attest_identity"
    private const val KM_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val RKP_PROVISIONING_OID = "1.3.6.1.4.1.11129.2.1.30"
    private const val SECURITY_LEVEL_SOFTWARE = 0
    private const val TAG_INTEGER = 0x02
    private const val TAG_OCTET_STRING = 0x04
    private const val TAG_ENUMERATED = 0x0A
    private const val TAG_SEQUENCE = 0x10
    private const val TAG_OS_PATCH_LEVEL = 706
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_ATTESTATION_ID_BRAND = 710
    private const val TAG_ATTESTATION_ID_DEVICE = 711
    private const val TAG_ATTESTATION_ID_PRODUCT = 712
    private const val TAG_ATTESTATION_ID_MANUFACTURER = 716
    private const val TAG_ATTESTATION_ID_MODEL = 717
    private const val TAG_BOOLEAN = 0x01

    private val snapshotLock = Any()
    private var scanActive = false
    private var cachedSnapshot: AttestationSnapshot? = null

    private class AttestationSnapshot(
        val challenge: ByteArray,
        val chain: List<X509Certificate>,
        val leaf: X509Certificate?,
        val extension: ByteArray?,
        val parsed: KeyDescription?,
        val error: Exception?,
    )

    fun beginScan() {
        synchronized(snapshotLock) {
            scanActive = true
            cachedSnapshot = null
        }
    }

    fun endScan() {
        synchronized(snapshotLock) {
            scanActive = false
            cachedSnapshot = null
        }
    }

    private fun generateSnapshot(): AttestationSnapshot {
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        try {
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            generator.initialize(
                KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build()
            )
            generator.generateKeyPair()

            keyStore.load(null)
            val chain = keyStore.getCertificateChain(KEY_ALIAS)
                ?.mapNotNull { it as? X509Certificate }.orEmpty()
            val leaf = chain.firstOrNull()
            val extension = leaf?.getExtensionValue(KM_ATTESTATION_OID)
            val parsed = extension?.let { parseKeyDescription(it) }
            return AttestationSnapshot(challenge, chain, leaf, extension, parsed, null)
        } catch (e: Exception) {
            return AttestationSnapshot(challenge, emptyList(), null, null, null, e)
        } finally {
            runCatching { keyStore.load(null); keyStore.deleteEntry(KEY_ALIAS) }
        }
    }

    private fun snapshot(): AttestationSnapshot = synchronized(snapshotLock) {
        cachedSnapshot?.let { return it }
        val fresh = generateSnapshot()
        if (scanActive) cachedSnapshot = fresh
        fresh
    }

    private fun unavailable(id: String, e: Exception): CheckResult? {
        val message = (e.message ?: "").lowercase()
        val unsupported = e is ProviderException || e is KeyStoreException ||
            "failed to construct key object" in message ||
            "not supported" in message ||
            "unimplemented" in message
        return if (unsupported) {
            CheckResult(id, "SKIP", "Hardware key attestation unavailable on this device")
        } else null
    }

    fun check(): CheckResult {
        val id = "attestation"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "WARN", "Key attestation requires API 24+")
        }

        val fails = mutableListOf<String>()
        val warns = mutableListOf<String>()
        var securityLevel: Int? = null

        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "WARN", error.message ?: "attestation error")
        }

        val leaf = snap.leaf
        if (leaf == null) {
            fails.add("No attestation certificate returned")
        } else {
            val extension = snap.extension
            if (extension == null) {
                fails.add("No key attestation extension — key is software-backed or attestation stripped")
            } else {
                val parsed = snap.parsed ?: parseKeyDescription(extension)
                securityLevel = parsed.securityLevel
                if (parsed.securityLevel != null && parsed.securityLevel == SECURITY_LEVEL_SOFTWARE) {
                    warns.add("BASIC level — key is software-backed (no TEE/StrongBox)")
                }
                when {
                    parsed.challenge == null ->
                        fails.add("Attestation challenge missing from extension")
                    !parsed.challenge.contentEquals(snap.challenge) ->
                        fails.add("Attestation challenge mismatch — keystore/attestation tampered")
                }
                val rot = parsed.rootOfTrust
                if (rot != null) {
                    val stateName = when (rot.verifiedBootState) {
                        0 -> "green"
                        1 -> "yellow"
                        2 -> "orange"
                        3 -> "red"
                        else -> "unknown"
                    }
                    if (rot.deviceLocked == false ||
                        (rot.verifiedBootState != null && rot.verifiedBootState != 0)
                    ) {
                        warns.add(
                            "Attested boot state: unlocked/unverified " +
                                "(TEE locked=${rot.deviceLocked}, state=$stateName)"
                        )
                    }
                    val propLocked = DetectorEngine.getProp("ro.boot.flash.locked")
                    if (rot.deviceLocked != null && propLocked.isNotEmpty() &&
                        rot.deviceLocked != (propLocked == "1")
                    ) {
                        fails.add(
                            "Boot state spoofed: TEE deviceLocked=${rot.deviceLocked} " +
                                "but ro.boot.flash.locked=$propLocked"
                        )
                    }
                    val propState = DetectorEngine.getProp("ro.boot.verifiedbootstate").lowercase()
                    val propStateNum = when (propState) {
                        "green" -> 0; "yellow" -> 1; "orange" -> 2; "red" -> 3; else -> null
                    }
                    if (rot.verifiedBootState != null && propStateNum != null &&
                        rot.verifiedBootState != propStateNum
                    ) {
                        fails.add(
                            "Boot state spoofed: TEE verifiedBootState=$stateName " +
                                "but ro.boot.verifiedbootstate=$propState"
                        )
                    }
                }
            }
        }

        return when {
            fails.isNotEmpty() -> CheckResult(id, "FAIL", fails.joinToString("; "), fails)
            warns.isNotEmpty() -> CheckResult(id, "WARN", warns.joinToString("; "), warns)
            else -> {
                val tier = when (securityLevel) {
                    2 -> "STRONG (StrongBox)"
                    1 -> "DEVICE (TEE)"
                    else -> "DEVICE (TEE)"
                }
                CheckResult(id, "PASS", "Key attestation passed — $tier, challenge bound")
            }
        }
    }

    fun checkBootHash(): CheckResult {
        val id = "boot_hash"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "WARN", "Key attestation requires API 24+")
        }
        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "WARN", error.message ?: "boot hash check error")
        }
        val leaf = snap.leaf
            ?: return CheckResult(id, "WARN", "No attestation certificate returned")
        val extension = snap.extension
            ?: return CheckResult(id, "WARN", "No key attestation extension")
        val hash = (snap.parsed ?: parseKeyDescription(extension)).rootOfTrust?.verifiedBootHashHex
            ?: return CheckResult(id, "PASS", "No attested boot hash on this keymaster — not applicable")

        val vbmeta = DetectorEngine.getProp("ro.boot.vbmeta.digest").trim().lowercase()
        if (vbmeta.isEmpty() || vbmeta.all { it == '0' }) {
            return CheckResult(
                id, "PASS",
                "TEE boot hash attested (${hash.take(12)}…) but ro.boot.vbmeta.digest empty — cannot compare"
            )
        }
        return if (vbmeta == hash || vbmeta.removePrefix("0x") == hash) {
            CheckResult(id, "PASS", "TEE boot hash matches ro.boot.vbmeta.digest ($hash)")
        } else {
            CheckResult(
                id, "FAIL",
                "Boot hash mismatch: TEE=$hash vs ro.boot.vbmeta.digest=$vbmeta",
                listOf("TEE boot hash=$hash", "ro.boot.vbmeta.digest=$vbmeta")
            )
        }
    }

    fun checkChain(): CheckResult {
        val id = "attest_chain"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "WARN", "Key attestation requires API 24+")
        }
        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "WARN", error.message ?: "attestation chain error")
        }
        val certs = snap.chain
        if (certs.isEmpty()) return CheckResult(id, "WARN", "No attestation chain returned")

        val root = certs.last()
        var linked = true
        for (i in 0 until certs.size - 1) {
            if (certs[i].issuerX500Principal != certs[i + 1].subjectX500Principal) {
                linked = false
                break
            }
        }
        val selfSigned = root.subjectX500Principal == root.issuerX500Principal

        val issues = mutableListOf<String>()
        if (!linked) issues.add("Attestation chain linkage broken")
        if (!selfSigned) issues.add("Attestation root not self-signed")

        return if (issues.isEmpty()) {
            CheckResult(id, "PASS", "Attestation chain OK (${certs.size} certs, self-signed root)")
        } else {
            CheckResult(id, "WARN", issues.joinToString(" "), issues)
        }
    }

    fun checkSecurityPatch(): CheckResult {
        val id = "security_patch"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "WARN", "Key attestation requires API 24+")
        }

        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "WARN", error.message ?: "security patch check error")
        }
        val extension = snap.extension
            ?: return CheckResult(id, "WARN", "No key attestation extension")
        val attested = (snap.parsed ?: parseKeyDescription(extension)).patchLevel
            ?: return CheckResult(id, "WARN", "Attestation record has no osPatchLevel")
        val osPatch = DetectorEngine.getProp("ro.build.version.security_patch")
        val osLevel = parseYearMonth(osPatch)
            ?: return CheckResult(id, "WARN", "ro.build.version.security_patch unavailable")

        return if (attested == osLevel) {
            CheckResult(id, "PASS", "TEE osPatchLevel matches ro.build.version.security_patch ($osPatch)")
        } else {
            CheckResult(
                id, "FAIL",
                "Security patch divergence: TEE osPatchLevel=$attested vs ro.build.version.security_patch=$osPatch",
                listOf("TEE osPatchLevel=$attested", "ro.build.version.security_patch=$osPatch")
            )
        }
    }

    fun checkRkpManufacturer(): CheckResult {
        val id = "rkp_manufacturer_mismatch"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "SKIP", "Key attestation requires API 24+")
        }
        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "SKIP", "Attestation unavailable: ${error.message}")
        }
        val chain = snap.chain
        if (chain.isEmpty()) return CheckResult(id, "SKIP", "No attestation chain returned")

        val rkpManufacturer = chain.asReversed().firstNotNullOfOrNull { cert ->
            cert.getExtensionValue(RKP_PROVISIONING_OID)
                ?.let(::parseRkpManufacturer)
                ?.takeIf { v -> v.any(Char::isLetter) }
        }
        val attestedIdManufacturer = chain.first()
            .getExtensionValue(KM_ATTESTATION_OID)
            ?.let { parseKeyDescription(it).attestedManufacturer }
            ?.takeIf { v -> v.any(Char::isLetter) }

        val claimed = Build.MANUFACTURER.trim()
        val sources = listOfNotNull(
            rkpManufacturer?.takeIf { it.isNotBlank() }?.let { "RKP(.30)=$it" },
            attestedIdManufacturer?.takeIf { it.isNotBlank() }?.let { "attestedId=$it" },
        )
        if (sources.isEmpty()) {
            return CheckResult(
                id, "SKIP",
                "No RKP provisioning info and no attested device-properties on this device"
            )
        }

        val mismatches = mutableListOf<String>()
        for (value in listOfNotNull(rkpManufacturer, attestedIdManufacturer)) {
            if (value.isNotBlank() && !manufacturerEquals(value, claimed)) {
                mismatches.add("attestation='$value' vs Build.MANUFACTURER='$claimed'")
            }
        }
        if (rkpManufacturer != null && attestedIdManufacturer != null &&
            rkpManufacturer.isNotBlank() && attestedIdManufacturer.isNotBlank() &&
            !manufacturerEquals(rkpManufacturer, attestedIdManufacturer)
        ) {
            mismatches.add("RKP='$rkpManufacturer' vs attestedId='$attestedIdManufacturer'")
        }

        return when {
            claimed.isEmpty() -> CheckResult(id, "WARN", "Build.MANUFACTURER is empty")
            mismatches.isNotEmpty() -> CheckResult(
                id, "FAIL",
                "Device manufacturer is spoofed: ${mismatches.joinToString("; ")}",
                sources + "Build.MANUFACTURER=$claimed"
            )
            else -> CheckResult(
                id, "PASS",
                "Attested manufacturer matches Build.MANUFACTURER ($claimed)",
                sources
            )
        }
    }

    fun checkAttestedDeviceIdentity(context: Context): CheckResult {
        val id = "attested_device_identity"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return CheckResult(id, "SKIP", "device-properties attestation requires API 31+")
        }
        val hasIds = runCatching {
            context.packageManager.hasSystemFeature("android.software.device_id_attestation")
        }.getOrDefault(false)
        if (!hasIds) {
            return CheckResult(id, "SKIP", "FEATURE_DEVICE_ID_ATTESTATION is not supported")
        }

        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        try {
            val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
            val builder = KeyGenParameterSpec.Builder(
                KEY_ALIAS_IDENTITY,
                KeyProperties.PURPOSE_SIGN
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
                .setDevicePropertiesAttestationIncluded(true)

            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            generator.initialize(builder.build())
            generator.generateKeyPair()

            keyStore.load(null)
            val leaf = keyStore.getCertificateChain(KEY_ALIAS_IDENTITY)
                ?.firstOrNull() as? X509Certificate
                ?: return CheckResult(id, "WARN", "No attestation certificate returned")
            val extension = leaf.getExtensionValue(KM_ATTESTATION_OID)
                ?: return CheckResult(id, "WARN", "No key-attestation extension")
            val parsed = parseKeyDescription(extension)

            if (parsed.challenge == null || !parsed.challenge.contentEquals(challenge)) {
                return CheckResult(
                    id, "FAIL",
                    "Attestation challenge mismatch — keystore/attestation tampered"
                )
            }

            val pairs = listOf(
                Triple("brand", Build.BRAND, parsed.attestedBrand),
                Triple("device", Build.DEVICE, parsed.attestedDevice),
                Triple("product", Build.PRODUCT, parsed.attestedProduct),
                Triple("manufacturer", Build.MANUFACTURER, parsed.attestedManufacturer),
                Triple("model", Build.MODEL, parsed.attestedModel),
            )

            val spoofs = mutableListOf<String>()
            val warns = mutableListOf<String>()
            var compared = 0

            for ((key, buildValue, attested) in pairs) {
                val attestedValue = attested ?: continue
                if (buildValue.isBlank() || attestedValue.isBlank() ||
                    attestedValue.equals("unknown", ignoreCase = true)
                ) {
                    continue
                }
                compared++
                val productBetaMatch = key == "product" &&
                    (buildValue.removeSuffix("_beta").equals(attestedValue, ignoreCase = true) ||
                        buildValue.equals("${attestedValue}_beta", ignoreCase = true))
                if (productBetaMatch || buildValue.equals(attestedValue, ignoreCase = true)) continue

                val vendor = DetectorEngine.getProp("ro.product.vendor.$key")
                val forAttestation =
                    DetectorEngine.getProp("ro.product.${key}_for_attestation")
                val matchesVendor =
                    (vendor.isNotBlank() && attestedValue.equals(vendor, ignoreCase = true)) ||
                    (forAttestation.isNotBlank() &&
                        attestedValue.equals(forAttestation, ignoreCase = true))

                if (matchesVendor) {
                    spoofs += "$key: Build=$buildValue TEE=$attestedValue " +
                        "vendor=${vendor.ifBlank { forAttestation }}"
                } else {
                    warns += "$key: Build=$buildValue TEE=$attestedValue"
                }
            }

            if (compared == 0) {
                return CheckResult(
                    id, "PASS",
                    "TEE did not include device properties (not applicable)"
                )
            }
            if (parsed.securityLevel == SECURITY_LEVEL_SOFTWARE) {
                warns += "attestation is software-backed"
            }

            return when {
                spoofs.isNotEmpty() -> CheckResult(
                    id, "FAIL",
                    "Build identity differs from TEE/vendor identity: ${spoofs.first()}",
                    (spoofs + warns).take(10)
                )
                warns.isNotEmpty() -> CheckResult(id, "WARN", warns.first(), warns)
                else -> CheckResult(
                    id, "PASS",
                    "TEE identity matches Build ($compared properties)"
                )
            }
        } catch (e: Exception) {
            unavailable(id, e)?.let { return it }
            return CheckResult(
                id, "WARN",
                "device-properties attestation failed: ${e.message}"
            )
        } finally {
            runCatching {
                keyStore.load(null)
                keyStore.deleteEntry(KEY_ALIAS_IDENTITY)
            }
        }
    }

    fun checkExtensionTopology(): CheckResult {
        val id = "attest_ext_topology"
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) {
            return CheckResult(id, "SKIP", "Key attestation requires API 24+")
        }
        val snap = snapshot()
        val error = snap.error
        if (error != null) {
            unavailable(id, error)?.let { return it }
            return CheckResult(id, "SKIP", "Attestation unavailable: ${error.message}")
        }
        val chain = snap.chain
        if (chain.isEmpty()) return CheckResult(id, "SKIP", "No attestation chain returned")

        val withAttestation = chain.count { it.getExtensionValue(KM_ATTESTATION_OID) != null }
        if (withAttestation == 0) {
            return CheckResult(id, "SKIP", "No key-attestation extension in the chain")
        }
        val leaf = chain.first()
        val leafOids = (leaf.criticalExtensionOIDs.orEmpty() + leaf.nonCriticalExtensionOIDs.orEmpty())
        val foreign = leafOids.filterNot {
            it.startsWith("2.5.29.") || it.startsWith("1.3.6.1.4.1.11129.") || it == "1.3.6.1.5.5.7.1.1"
        }.sorted()

        return when {
            withAttestation > 1 -> CheckResult(
                id, "FAIL",
                "Attestation extension present on $withAttestation certificates (injected intermediate/root)",
                listOf("attestation-extension certs=$withAttestation")
            )
            foreign.isNotEmpty() -> CheckResult(
                id, "WARN",
                "Leaf carries non-standard X.509 extension(s): ${foreign.joinToString()}",
                foreign
            )
            else -> CheckResult(id, "PASS", "Attestation extension topology is standard (1 cert, standard OIDs)")
        }
    }

    private fun parseYearMonth(value: String): Int? {
        if (value.length < 7) return null
        val year = value.substring(0, 4).toIntOrNull() ?: return null
        val month = value.substring(5, 7).toIntOrNull() ?: return null
        if (year < 2000 || year > 2100 || month !in 1..12) return null
        return year * 100 + month
    }

    private class RootOfTrust(
        val deviceLocked: Boolean?,
        val verifiedBootState: Int?,
        val verifiedBootKeyHex: String?,
        val verifiedBootHashHex: String?,
    )

    private class KeyDescription(
        val securityLevel: Int?,
        val challenge: ByteArray?,
        val patchLevel: Int?,
        val rootOfTrust: RootOfTrust?,
        val attestedManufacturer: String? = null,
        val attestedBrand: String? = null,
        val attestedDevice: String? = null,
        val attestedProduct: String? = null,
        val attestedModel: String? = null,
    )

    private fun parseKeyDescription(extension: ByteArray): KeyDescription {
        val empty = KeyDescription(null, null, null, null)
        val wrapper = readTlv(extension, 0) ?: return empty
        val descriptionStart = if (wrapper.tag == TAG_OCTET_STRING) wrapper.valueStart else 0
        val sequence = readTlv(extension, descriptionStart) ?: return empty
        if (sequence.tag != TAG_SEQUENCE) return empty

        var pos = sequence.valueStart
        val version = readTlv(extension, pos) ?: return empty
        pos = version.next
        val securityLevelTlv = readTlv(extension, pos) ?: return empty
        pos = securityLevelTlv.next
        val keymasterVersion = readTlv(extension, pos) ?: return empty
        pos = keymasterVersion.next
        val keymasterSecurityLevel = readTlv(extension, pos) ?: return empty
        pos = keymasterSecurityLevel.next
        val challengeTlv = readTlv(extension, pos) ?: return empty
        pos = challengeTlv.next
        val uniqueId = readTlv(extension, pos) ?: return empty
        pos = uniqueId.next
        val softwareEnforced = readTlv(extension, pos) ?: return empty
        pos = softwareEnforced.next
        val teeEnforced = readTlv(extension, pos) ?: return empty

        val securityLevel =
            if (securityLevelTlv.tag == TAG_ENUMERATED && securityLevelTlv.valueEnd > securityLevelTlv.valueStart) {
                extension[securityLevelTlv.valueStart].toInt() and 0xFF
            } else null
        val challenge = if (challengeTlv.tag == TAG_OCTET_STRING) {
            extension.copyOfRange(challengeTlv.valueStart, challengeTlv.valueEnd)
        } else null
        val patchLevel = extractTaggedInt(extension, teeEnforced)
            ?: extractTaggedInt(extension, softwareEnforced)
        val rootOfTrust = extractRootOfTrust(extension, teeEnforced)
            ?: extractRootOfTrust(extension, softwareEnforced)
        val attestedManufacturer = extractTaggedString(extension, teeEnforced, TAG_ATTESTATION_ID_MANUFACTURER)
            ?: extractTaggedString(extension, softwareEnforced, TAG_ATTESTATION_ID_MANUFACTURER)
        val attestedBrand = extractTaggedString(extension, teeEnforced, TAG_ATTESTATION_ID_BRAND)
            ?: extractTaggedString(extension, softwareEnforced, TAG_ATTESTATION_ID_BRAND)
        val attestedDevice = extractTaggedString(extension, teeEnforced, TAG_ATTESTATION_ID_DEVICE)
            ?: extractTaggedString(extension, softwareEnforced, TAG_ATTESTATION_ID_DEVICE)
        val attestedProduct = extractTaggedString(extension, teeEnforced, TAG_ATTESTATION_ID_PRODUCT)
            ?: extractTaggedString(extension, softwareEnforced, TAG_ATTESTATION_ID_PRODUCT)
        val attestedModel = extractTaggedString(extension, teeEnforced, TAG_ATTESTATION_ID_MODEL)
            ?: extractTaggedString(extension, softwareEnforced, TAG_ATTESTATION_ID_MODEL)
        return KeyDescription(
            securityLevel, challenge, patchLevel, rootOfTrust,
            attestedManufacturer, attestedBrand, attestedDevice,
            attestedProduct, attestedModel
        )
    }

    private fun extractTaggedString(bytes: ByteArray, authList: Tlv, tagNo: Int): String? {
        var pos = authList.valueStart
        while (pos < authList.valueEnd) {
            val tlv = readTlv(bytes, pos) ?: return null
            if (tlv.tag == tagNo) {
                val inner = readTlv(bytes, tlv.valueStart) ?: return null
                if (inner.tag != TAG_OCTET_STRING) return null
                return runCatching {
                    String(bytes, inner.valueStart, inner.valueEnd - inner.valueStart, Charsets.UTF_8)
                }.getOrNull()
            }
            pos = tlv.next
        }
        return null
    }

    private fun extractTaggedInt(bytes: ByteArray, authList: Tlv): Int? {
        var pos = authList.valueStart
        while (pos < authList.valueEnd) {
            val tlv = readTlv(bytes, pos) ?: return null
            if (tlv.tag == TAG_OS_PATCH_LEVEL) {
                val inner = readTlv(bytes, tlv.valueStart) ?: return null
                if (inner.tag == TAG_INTEGER) {
                    var value = 0
                    var i = inner.valueStart
                    while (i < inner.valueEnd) {
                        value = (value shl 8) or (bytes[i].toInt() and 0xFF)
                        i++
                    }
                    return value
                }
            }
            pos = tlv.next
        }
        return null
    }

    private fun extractRootOfTrust(bytes: ByteArray, authList: Tlv): RootOfTrust? {
        var pos = authList.valueStart
        while (pos < authList.valueEnd) {
            val tlv = readTlv(bytes, pos) ?: return null
            if (tlv.tag == TAG_ROOT_OF_TRUST) {
                val sequence = readTlv(bytes, tlv.valueStart) ?: return null
                if (sequence.tag != TAG_SEQUENCE) return null
                var p = sequence.valueStart
                val verifiedBootKey = readTlv(bytes, p) ?: return null
                p = verifiedBootKey.next
                val locked = readTlv(bytes, p) ?: return null
                p = locked.next
                val state = readTlv(bytes, p) ?: return null
                p = state.next
                val hash = readTlv(bytes, p)
                val deviceLocked = if (locked.tag == TAG_BOOLEAN && locked.valueEnd > locked.valueStart) {
                    (bytes[locked.valueStart].toInt() and 0xFF) != 0
                } else null
                val verifiedBootState =
                    if (state.tag == TAG_ENUMERATED && state.valueEnd > state.valueStart) {
                        bytes[state.valueStart].toInt() and 0xFF
                    } else null
                val verifiedBootKeyHex = if (verifiedBootKey.tag == TAG_OCTET_STRING &&
                    verifiedBootKey.valueEnd > verifiedBootKey.valueStart
                ) {
                    bytes.copyOfRange(verifiedBootKey.valueStart, verifiedBootKey.valueEnd)
                        .joinToString("") { "%02x".format(it) }
                } else null
                val verifiedBootHashHex = if (hash != null && hash.tag == TAG_OCTET_STRING &&
                    hash.valueEnd > hash.valueStart
                ) {
                    bytes.copyOfRange(hash.valueStart, hash.valueEnd)
                        .joinToString("") { "%02x".format(it) }
                } else null
                return RootOfTrust(deviceLocked, verifiedBootState, verifiedBootKeyHex, verifiedBootHashHex)
            }
            pos = tlv.next
        }
        return null
    }
}

private fun parseRkpManufacturer(extension: ByteArray): String? {
    val outer = readTlv(extension, 0) ?: return null
    if (outer.tag != 0x04) return null
    var payload = extension.copyOfRange(outer.valueStart, outer.valueEnd)
    val inner = readTlv(payload, 0)
    if (inner != null && inner.tag == 0x04 && inner.next == payload.size) {
        payload = payload.copyOfRange(inner.valueStart, inner.valueEnd)
    }
    return CborReader(payload).readMap()?.get(3L) as? String
}

private class CborReader(private val b: ByteArray) {
    private var i = 0
    private fun byte(): Int? = if (i < b.size) (b[i++].toInt() and 0xFF) else null

    private fun length(ai: Int): Int? {
        return when {
            ai < 24 -> ai
            ai == 24 -> byte()
            ai == 25 -> ((byte() ?: return null) shl 8) or (byte() ?: return null)
            ai == 26 -> { var v = 0; repeat(4) { v = (v shl 8) or (byte() ?: return null) }; v }
            ai == 27 -> { var v = 0L; repeat(8) { v = (v shl 8) or ((byte() ?: return null).toLong()) }; v.toInt() }
            else -> null
        }
    }

    fun readValue(): Any? {
        val ib = byte() ?: return null
        val mt = ib ushr 5
        val ai = ib and 0x1F
        if (ai == 31) return null
        val n = length(ai) ?: return null
        return when (mt) {
            0 -> n.toLong()
            1 -> -1L - n
            2 -> { if (i + n > b.size) return null; b.copyOfRange(i, i + n).also { i += n } }
            3 -> { if (i + n > b.size) return null; String(b, i, n, Charsets.UTF_8).also { i += n } }
            4 -> (0 until n).map { readValue() }
            5 -> LinkedHashMap<Long, Any?>().also { m ->
                repeat(n) {
                    val k = readValue() as? Long ?: return null
                    m[k] = readValue()
                }
            }
            7 -> when (ai) { 20 -> false; 21 -> true; 22 -> null; else -> null }
            else -> null
        }
    }

    fun readMap(): Map<Long, Any?>? {
        val ib = byte() ?: return null
        if (ib ushr 5 != 5) return null
        val n = length(ib and 0x1F) ?: return null
        val out = LinkedHashMap<Long, Any?>()
        repeat(n) {
            val k = readValue() as? Long ?: return null
            out[k] = readValue()
        }
        return out
    }
}

private class Tlv(val tag: Int, val valueStart: Int, val valueEnd: Int, val next: Int)

private fun readTlv(bytes: ByteArray, start: Int): Tlv? {
    if (start + 2 > bytes.size) return null
    var pos = start
    val first = bytes[pos].toInt() and 0xFF
    var tag = first and 0x1F
    pos++
    if (tag == 0x1F) {
        tag = 0
        var count = 0
        while (pos < bytes.size) {
            val b = bytes[pos].toInt() and 0xFF
            pos++
            tag = (tag shl 7) or (b and 0x7F)
            count++
            if (b and 0x80 == 0 || count >= 4) break
        }
    }
    if (pos >= bytes.size) return null
    var length = bytes[pos].toInt() and 0xFF
    pos++
    if (length and 0x80 != 0) {
        val n = length and 0x7F
        if (n < 1 || n > 4 || pos + n > bytes.size) return null
        length = 0
        repeat(n) {
            length = (length shl 8) or (bytes[pos].toInt() and 0xFF)
            pos++
        }
    }
    val valueStart = pos
    val valueEnd = pos + length
    if (valueEnd < valueStart || valueEnd > bytes.size) return null
    return Tlv(tag, valueStart, valueEnd, valueEnd)
}

private fun idToken(s: String?): String =
    s.orEmpty().lowercase(java.util.Locale.ROOT).replace(Regex("[^a-z0-9]"), "")

private fun manufacturerEquals(a: String, b: String): Boolean {
    val ta = idToken(a)
    val tb = idToken(b)
    if (ta.isEmpty() || tb.isEmpty()) return true
    val aa = OEM_ALIASES[ta] ?: ta
    val bb = OEM_ALIASES[tb] ?: tb
    return ta == tb || ta.contains(tb) || tb.contains(ta) ||
        aa == bb || aa.contains(bb) || bb.contains(aa)
}

private val OEM_ALIASES = mapOf(
    "tecno" to "transsion", "infinix" to "transsion", "itel" to "transsion",
    "cat" to "caterpillar", "nokia" to "hmd", "poco" to "xiaomi", "redmi" to "xiaomi",
    "iqoo" to "vivo", "cmf" to "nothing", "pixel" to "google",
)
