// Scan orchestration view model.

package by.sheerboy.femboydetector.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import by.sheerboy.femboydetector.CrlCheck
import by.sheerboy.femboydetector.DangerousApps
import by.sheerboy.femboydetector.AttestationCheck
import by.sheerboy.femboydetector.AppHidingCheck
import by.sheerboy.femboydetector.ConsistencyChecks
import by.sheerboy.femboydetector.CheatArtifactsCheck
import by.sheerboy.femboydetector.DynamicEnvChecks
import by.sheerboy.femboydetector.MockLocationApps
import by.sheerboy.femboydetector.VirtualizationApps
import by.sheerboy.femboydetector.AutomationTools
import by.sheerboy.femboydetector.ThirdPartyGapps
import by.sheerboy.femboydetector.DetectorEngine
import by.sheerboy.femboydetector.JavaChecks
import by.sheerboy.femboydetector.SettingsRepository
import by.sheerboy.femboydetector.VpnHideCheck
import by.sheerboy.femboydetector.AvcLogcat
import by.sheerboy.femboydetector.NewLibChecks
import by.sheerboy.femboydetector.model.ALL_CHECKS
import by.sheerboy.femboydetector.model.CheckResult
import by.sheerboy.femboydetector.model.CheckState
import by.sheerboy.femboydetector.model.NOT_IMPLEMENTED_IDS
import by.sheerboy.femboydetector.model.ScanResultState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

class DetectorViewModel(app: Application) : AndroidViewModel(app) {
    private val _uiState = MutableStateFlow(ScanResultState())
    val uiState = _uiState.asStateFlow()
    private val repository = SettingsRepository(app)
    private var scanJob: Job? = null

    val dynamicColorInsteadOfGreen = repository.dynamicColorInsteadOfGreen
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), false)

    fun toggleDynamicColor(enabled: Boolean) {
        viewModelScope.launch {
            repository.setDynamicColorInsteadOfGreen(enabled)
        }
    }

    fun runAll(customRom: Boolean, crlEnabled: Boolean, ignoreWarn: Boolean) {
        scanJob?.cancel()
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            val filteredMeta = ALL_CHECKS.filter { meta ->
                when (meta.id) {
                    "crl_keybox" -> crlEnabled
                    "custom_rom" -> customRom
                    else -> true
                }
            }

            _uiState.update { it.copy(
                isScanning = true, isDone = false, progress = 0f, error = null,
                checks = filteredMeta.map { m -> CheckState(m) },
                ignoreWarnMode = ignoreWarn
            )}

            val startTime = System.currentTimeMillis()
            val currentChecks = filteredMeta.map { CheckState(it) }.toMutableList()

            val activeChecks = filteredMeta.filter { it.id !in NOT_IMPLEMENTED_IDS }
            val totalActive = activeChecks.size.coerceAtLeast(1)
            var completedActiveCount = 0

            val semaphore = Semaphore(6)
            val stateMutex = Mutex()

            AttestationCheck.beginScan()
            try {
                coroutineScope {
                    filteredMeta.mapIndexed { index, meta ->
                        async(Dispatchers.IO) {
                            val isImplemented = meta.id !in NOT_IMPLEMENTED_IDS

                            val result = if (isImplemented) {
                                semaphore.withPermit {
                                    try {
                                        executeCheck(meta.id, customRom, crlEnabled)
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        CheckResult(meta.id, "SKIP", e.message ?: "error")
                                    }
                                }
                            } else {
                                CheckResult(meta.id, "SKIP", "Not implemented yet")
                            }

                            stateMutex.withLock {
                                currentChecks[index] = CheckState(meta, result, false)
                                if (isImplemented) completedActiveCount++
                                val snapshot = currentChecks.toList()
                                val progress = completedActiveCount.toFloat() / totalActive
                                _uiState.update { state ->
                                    state.copy(
                                        checks = snapshot,
                                        progress = if (isImplemented) progress else state.progress
                                    )
                                }
                            }
                        }
                    }.awaitAll()
                }
            } finally {
                AttestationCheck.endScan()
            }

            val endTime = System.currentTimeMillis()

            _uiState.update { it.copy(
                isScanning = false,
                isDone = true,
                durationMillis = endTime - startTime,
                checks = currentChecks.toList()
            )}
        }
    }

    private suspend fun executeCheck(
        id: String,
        customRom: Boolean,
        crlEnabled: Boolean,
    ): CheckResult {
        return when (id) {
            "kernel_uname_check" -> ConsistencyChecks.checkKernelUname()
            "dangerous_apps"  -> DangerousApps.check(getApplication())
            "mock_location_apps" -> MockLocationApps.check(getApplication())
            "virtualization_apps" -> VirtualizationApps.check(getApplication())
            "automation_tools" -> AutomationTools.check(getApplication())
            "third_party_gapps" -> ThirdPartyGapps.check(getApplication())
            "pkg_hiding"      -> AppHidingCheck.check(getApplication())
            "uid_coherence"   -> ConsistencyChecks.checkUidCoherence(getApplication())
            "prop_variants"   -> ConsistencyChecks.checkPropVariants()
            "cheat_artifacts" -> CheatArtifactsCheck.check(getApplication())
            "gpu_emulator" -> DynamicEnvChecks.checkGpuEmulator(getApplication())
            "work_profile" -> DynamicEnvChecks.checkWorkProfile(getApplication())
            "bootloader_state"-> JavaChecks.checkBootloaderState()
            "su_path_env"     -> JavaChecks.checkSuInPath()
            "build_tags"      -> JavaChecks.checkBuildTags(customRom)
            "futile_hide"     -> JavaChecks.checkFutileHide()
            "trickystore" -> {
                try {
                    val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore")
                    keyStore.load(null)
                    keyStore.aliases()
                } catch (_: Exception) { }
                DetectorEngine.runSingle("trickystore")
            }
            "tee_timing"  -> DetectorEngine.runSingle("tee_timing")
            "attestation" -> AttestationCheck.check()
            "boot_hash" -> AttestationCheck.checkBootHash()
            "attest_chain" -> AttestationCheck.checkChain()
            "security_patch" -> AttestationCheck.checkSecurityPatch()
            "rkp_manufacturer_mismatch" -> AttestationCheck.checkRkpManufacturer()
            "attested_device_identity" ->
                AttestationCheck.checkAttestedDeviceIdentity(getApplication())
            "attest_ext_topology" -> AttestationCheck.checkExtensionTopology()
            "platform_signer_identity" -> ConsistencyChecks.checkPlatformSignerIdentity(getApplication())
            "settings_pkg_visibility" ->
                AppHidingCheck.checkSettingsReferencedPackages(getApplication())
            "lspatch_patched_apk" ->
                ConsistencyChecks.checkLspatch(getApplication())
            "xposed_module_apks" ->
                ConsistencyChecks.checkXposedModules(getApplication())
            "api_level_consistency" -> ConsistencyChecks.checkApiLevelConsistency()
            "vpn_hide_detection" -> VpnHideCheck.check(getApplication())
            "crl_keybox"  -> CrlCheck.checkKeyboxCrl(requireInternet = crlEnabled)
            "custom_rom" -> DetectorEngine.runSingle("custom_rom")
            "avc_logcat"       -> AvcLogcat.check()
            "property_contexts" -> NewLibChecks.checkPropertyContexts()
            "boot_errors"      -> DetectorEngine.runSingle("boot_errors")
            "system_integrity"   -> NewLibChecks.checkSystemIntegrity()
            "applist_xposed"     -> NewLibChecks.checkApplistXposed()
            "applist_file"       -> NewLibChecks.checkApplistFile()
            "nullptr_zygote"     -> NewLibChecks.checkNullptrZygote()
            "native_scan"        -> NewLibChecks.checkNativeScan()
            "root_paths"         -> DetectorEngine.runSingle("root_paths")
            "selinux_status"     -> DetectorEngine.runSingle("selinux_status")
            "hook_libraries"     -> DetectorEngine.runSingle("hook_libraries")
            "uid_namespace"      -> DetectorEngine.runSingle("uid_namespace")
            "selinux_xattr"      -> DetectorEngine.runSingle("selinux_xattr")
            "property_scan"      -> DetectorEngine.runSingle("property_scan")
            "kallsyms_scan"       -> DetectorEngine.runSingle("kallsyms_scan")
            "frida_port"          -> DetectorEngine.runSingle("frida_port")
            "pty_fd"              -> DetectorEngine.runSingle("pty_fd")
            "high_fd"             -> DetectorEngine.runSingle("high_fd")
            "interactive_terminal"-> DetectorEngine.runSingle("interactive_terminal")
            "proc1_maps"          -> DetectorEngine.runSingle("proc1_maps")
            "kernel_cmdline"      -> DetectorEngine.runSingle("kernel_cmdline")
            "syscall_timing"      -> DetectorEngine.runSingle("syscall_timing")
            "process_vm_readv"    -> DetectorEngine.runSingle("process_vm_readv")
            "user_ca_certs"       -> DetectorEngine.runSingle("user_ca_certs")
            "ld_library_path"     -> DetectorEngine.runSingle("ld_library_path")
            "ksu_kill_magic"      -> DetectorEngine.runSingle("ksu_kill_magic")
            "ksu_prctl"           -> DetectorEngine.runSingle("ksu_prctl")
            "ksu_socket"          -> DetectorEngine.runSingle("ksu_socket")
            "build_prop_mismatch" -> DetectorEngine.runSingle("build_prop_mismatch")
            "native_bridge"       -> DetectorEngine.runSingle("native_bridge")
            "data_dir_markers"    -> DetectorEngine.runSingle("data_dir_markers")
            else -> DetectorEngine.runSingle(id)
        }
    }
}
