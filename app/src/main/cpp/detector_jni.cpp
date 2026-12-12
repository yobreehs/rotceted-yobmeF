// JNI bridge: dispatches native checks and property helpers.

#include <jni.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cerrno>
#include <android/log.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <sys/resource.h>
#include "include/detector_types.h"

#define LOG_TAG "FemboyDetector"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

extern CheckResult check_ksu_supercall();
extern CheckResult check_mount_namespace();
extern CheckResult check_system_bind_mounts();
extern CheckResult check_env_hooking();
extern CheckResult check_setresuid_child();
extern CheckResult check_build_tags();
extern CheckResult check_tee_timing();
extern CheckResult check_tricky_store();
extern CheckResult check_kernel_version_native();
extern CheckResult check_custom_rom();
extern CheckResult check_tracer_pid();
extern CheckResult check_overlayfs();
extern CheckResult check_hooking_detection();
extern CheckResult check_proc_scan();
extern CheckResult check_emulator();
extern CheckResult check_uid_namespace();
extern CheckResult check_selinux_xattr();
extern CheckResult check_property_scan();
extern CheckResult check_kallsyms_scan();
extern CheckResult check_frida_port();
extern CheckResult check_pty_fd();
extern CheckResult check_high_fd_count();
extern CheckResult check_interactive_terminal();
extern CheckResult check_proc1_maps();
extern CheckResult check_kernel_cmdline();
extern CheckResult check_syscall_timing();
extern CheckResult check_process_vm_readv();
extern CheckResult check_user_ca_certs();
extern CheckResult check_ld_library_path();
extern CheckResult check_ksu_kill_magic();
extern CheckResult check_ksu_prctl();
extern CheckResult check_ksu_socket();
extern CheckResult check_build_prop_mismatch();
extern CheckResult check_native_bridge();
extern CheckResult check_boot_errors();
extern CheckResult check_linker_integrity();
extern CheckResult check_cgroup_scan();
extern CheckResult check_art_method_hooking();
extern CheckResult check_sandbox_detection();
extern CheckResult check_getauxval();
extern CheckResult check_dl_iterate();
extern CheckResult check_root_paths();
extern CheckResult check_selinux_status();
extern CheckResult check_hook_libraries();
extern CheckResult check_data_dir_markers();
extern CheckResult check_prop_holes();
extern CheckResult check_prop_area_holes();
extern CheckResult check_sysprop_ctx_holes();
extern CheckResult check_loop_mounts();
extern CheckResult check_inmemory_dex();
extern CheckResult check_hosts_tamper();
extern CheckResult check_mountinfo_superopts();
extern CheckResult check_stat_lens_consistency();
extern CheckResult check_memfd_elf_module();
extern CheckResult check_kernel_module_scan();
extern CheckResult check_kernel_taint();
extern CheckResult check_ksu_driver_fd();
extern CheckResult check_anon_elf_module();
extern CheckResult check_anon_dex_image();
extern CheckResult check_nomount_attr_leak();
extern CheckResult check_inline_hook_integrity();

std::string vpn_kernel_ifaces_snapshot();

static const char* status_str(CheckStatus s) {
    switch (s) {
        case CheckStatus::PASS: return "PASS";
        case CheckStatus::FAIL: return "FAIL";
        case CheckStatus::WARN: return "WARN";
        default:                return "SKIP";
    }
}

static jobject build_jni_result(JNIEnv* env, jclass cls, jmethodID ctor,
                                const CheckResult& r) {
    if (cls == nullptr || ctor == nullptr) return nullptr;

    jclass array_list_cls = env->FindClass("java/util/ArrayList");
    if (array_list_cls == nullptr) return nullptr;
    jmethodID array_list_init = env->GetMethodID(array_list_cls, "<init>", "(I)V");
    jmethodID array_list_add = env->GetMethodID(array_list_cls, "add", "(Ljava/lang/Object;)Z");
    if (array_list_init == nullptr || array_list_add == nullptr) {
        env->DeleteLocalRef(array_list_cls);
        return nullptr;
    }

    jstring id     = env->NewStringUTF(r.id.c_str());
    jstring status = env->NewStringUTF(status_str(r.status));
    jstring detail = env->NewStringUTF(r.detail.c_str());
    jobject list   = env->NewObject(array_list_cls, array_list_init,
                                    (jint)r.found_items.size());
    if (id == nullptr || status == nullptr || detail == nullptr || list == nullptr) {
        if (id != nullptr)     env->DeleteLocalRef(id);
        if (status != nullptr) env->DeleteLocalRef(status);
        if (detail != nullptr) env->DeleteLocalRef(detail);
        if (list != nullptr)   env->DeleteLocalRef(list);
        env->DeleteLocalRef(array_list_cls);
        return nullptr;
    }

    jobject obj = env->NewObject(cls, ctor, id, status, detail, list);
    env->DeleteLocalRef(id);
    env->DeleteLocalRef(status);
    env->DeleteLocalRef(detail);

    if (!r.found_items.empty()) {
        for (const auto& item : r.found_items) {
            jstring jitem = env->NewStringUTF(item.c_str());
            if (jitem == nullptr) continue;
            env->CallBooleanMethod(list, array_list_add, jitem);
            env->DeleteLocalRef(jitem);
        }
    }

    env->DeleteLocalRef(list);
    env->DeleteLocalRef(array_list_cls);
    return obj;
}

extern "C" JNIEXPORT jobjectArray JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeRunAllChecks(
        JNIEnv* env, jobject) {

    using Runner = CheckResult(*)();
    static const Runner runners[] = {
        check_ksu_supercall,
        check_mount_namespace,
        check_system_bind_mounts,
        check_env_hooking,
        check_setresuid_child,
        check_build_tags,
        check_tee_timing,
        check_tricky_store,
        check_kernel_version_native,
        check_custom_rom,
        check_tracer_pid,
        check_overlayfs,
        check_hooking_detection,
        check_proc_scan,
        check_emulator,
        check_uid_namespace,
        check_selinux_xattr,
        check_property_scan,
        check_kallsyms_scan,
        check_frida_port,
        check_pty_fd,
        check_high_fd_count,
        check_interactive_terminal,
        check_proc1_maps,
        check_kernel_cmdline,
        check_syscall_timing,
        check_process_vm_readv,
        check_user_ca_certs,
        check_ld_library_path,
        check_ksu_kill_magic,
        check_ksu_prctl,
        check_ksu_socket,
        check_build_prop_mismatch,
        check_native_bridge,
        check_boot_errors,
        check_linker_integrity,
        check_cgroup_scan,
        check_art_method_hooking,
        check_sandbox_detection,
        check_getauxval,
        check_dl_iterate,
        check_root_paths,
        check_selinux_status,
        check_hook_libraries,
        check_data_dir_markers,
        check_prop_holes,
        check_prop_area_holes,
        check_sysprop_ctx_holes,
        check_loop_mounts,
        check_inmemory_dex,
        check_hosts_tamper,
        check_mountinfo_superopts,
        check_stat_lens_consistency,
        check_memfd_elf_module,
        check_kernel_module_scan,
        check_kernel_taint,
        check_ksu_driver_fd,
        check_anon_elf_module,
        check_anon_dex_image,
        check_nomount_attr_leak,
        check_inline_hook_integrity,
    };
    constexpr int N = sizeof(runners) / sizeof(runners[0]);

    std::vector<CheckResult> results;
    results.reserve(N);
    for (auto fn : runners) {
        results.push_back(fn());
        LOGI("%s -> %s", results.back().id.c_str(), status_str(results.back().status));
    }

    jclass    cls  = env->FindClass("by/sheerboy/femboydetector/model/CheckResult");
    if (cls == nullptr) return nullptr;
    jmethodID ctor = env->GetMethodID(cls, "<init>",
                         "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/util/List;)V");
    if (ctor == nullptr) {
        env->DeleteLocalRef(cls);
        return nullptr;
    }
    jobjectArray arr = env->NewObjectArray((jsize)results.size(), cls, nullptr);
    if (arr == nullptr) {
        env->DeleteLocalRef(cls);
        return nullptr;
    }

    for (int i = 0; i < (int)results.size(); i++) {
        jobject obj = build_jni_result(env, cls, ctor, results[i]);
        if (obj == nullptr) continue;
        env->SetObjectArrayElement(arr, i, obj);
        env->DeleteLocalRef(obj);
    }
    env->DeleteLocalRef(cls);
    return arr;
}

extern "C" JNIEXPORT jobject JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeRunSingleCheck(
        JNIEnv* env, jobject, jstring jid) {

    const char* id = env->GetStringUTFChars(jid, nullptr);
    if (id == nullptr) return nullptr;
    CheckResult r;

    if      (strcmp(id, "ksu_supercall")  == 0) r = check_ksu_supercall();
    else if (strcmp(id, "mount_namespace")== 0) r = check_mount_namespace();
    else if (strcmp(id, "bind_mount_system")==0) r = check_system_bind_mounts();
    else if (strcmp(id, "env_hooking")    == 0) r = check_env_hooking();
    else if (strcmp(id, "setresuid_child")== 0) r = check_setresuid_child();
    else if (strcmp(id, "build_tags")     == 0) r = check_build_tags();
    else if (strcmp(id, "tee_timing")    == 0) r = check_tee_timing();
    else if (strcmp(id, "trickystore")   == 0) r = check_tricky_store();
    else if (strcmp(id, "kernel_version")== 0) r = check_kernel_version_native();
    else if (strcmp(id, "kernel_uname_check")== 0) r = check_kernel_version_native();
    else if (strcmp(id, "kernel_release")== 0) r = check_kernel_version_native();
    else if (strcmp(id, "custom_rom")    == 0) r = check_custom_rom();
    else if (strcmp(id, "overlayfs")     == 0) r = check_overlayfs();
    else if (strcmp(id, "tracer_pid")    == 0) r = check_tracer_pid();
    else if (strcmp(id, "hooking_detection")==0) r = check_hooking_detection();
    else if (strcmp(id, "proc_scan")     == 0) r = check_proc_scan();
    else if (strcmp(id, "emulator_check")== 0) r = check_emulator();
    else if (strcmp(id, "uid_namespace") == 0) r = check_uid_namespace();
    else if (strcmp(id, "selinux_xattr") == 0) r = check_selinux_xattr();
    else if (strcmp(id, "property_scan") == 0) r = check_property_scan();
    else if (strcmp(id, "kallsyms_scan") == 0) r = check_kallsyms_scan();
    else if (strcmp(id, "frida_port") == 0) r = check_frida_port();
    else if (strcmp(id, "pty_fd") == 0) r = check_pty_fd();
    else if (strcmp(id, "high_fd") == 0) r = check_high_fd_count();
    else if (strcmp(id, "interactive_terminal") == 0) r = check_interactive_terminal();
    else if (strcmp(id, "proc1_maps") == 0) r = check_proc1_maps();
    else if (strcmp(id, "kernel_cmdline") == 0) r = check_kernel_cmdline();
    else if (strcmp(id, "syscall_timing") == 0) r = check_syscall_timing();
    else if (strcmp(id, "process_vm_readv") == 0) r = check_process_vm_readv();
    else if (strcmp(id, "user_ca_certs") == 0) r = check_user_ca_certs();
    else if (strcmp(id, "ld_library_path") == 0) r = check_ld_library_path();
    else if (strcmp(id, "ksu_kill_magic") == 0) r = check_ksu_kill_magic();
    else if (strcmp(id, "ksu_prctl") == 0) r = check_ksu_prctl();
    else if (strcmp(id, "ksu_socket") == 0) r = check_ksu_socket();
    else if (strcmp(id, "build_prop_mismatch") == 0) r = check_build_prop_mismatch();
    else if (strcmp(id, "native_bridge") == 0) r = check_native_bridge();
    else if (strcmp(id, "boot_errors") == 0) r = check_boot_errors();
    else if (strcmp(id, "linker_integrity") == 0) r = check_linker_integrity();
    else if (strcmp(id, "cgroup_scan") == 0) r = check_cgroup_scan();
    else if (strcmp(id, "art_hooking") == 0) r = check_art_method_hooking();
    else if (strcmp(id, "sandbox") == 0) r = check_sandbox_detection();
    else if (strcmp(id, "getauxval") == 0) r = check_getauxval();
    else if (strcmp(id, "dl_iterate") == 0) r = check_dl_iterate();
    else if (strcmp(id, "root_paths") == 0) r = check_root_paths();
    else if (strcmp(id, "selinux_status") == 0) r = check_selinux_status();
    else if (strcmp(id, "hook_libraries") == 0) r = check_hook_libraries();
    else if (strcmp(id, "data_dir_markers") == 0) r = check_data_dir_markers();
    else if (strcmp(id, "prop_holes") == 0) r = check_prop_holes();
    else if (strcmp(id, "prop_area_holes") == 0) r = check_prop_area_holes();
    else if (strcmp(id, "sysprop_ctx_holes") == 0) r = check_sysprop_ctx_holes();
    else if (strcmp(id, "loop_mounts") == 0) r = check_loop_mounts();
    else if (strcmp(id, "inmemory_dex") == 0) r = check_inmemory_dex();
    else if (strcmp(id, "hosts_tamper") == 0) r = check_hosts_tamper();
    else if (strcmp(id, "mountinfo_superopts") == 0) r = check_mountinfo_superopts();
    else if (strcmp(id, "stat_lens_consistency") == 0) r = check_stat_lens_consistency();
    else if (strcmp(id, "memfd_elf_module") == 0) r = check_memfd_elf_module();
    else if (strcmp(id, "kernel_module_scan") == 0) r = check_kernel_module_scan();
    else if (strcmp(id, "kernel_taint") == 0) r = check_kernel_taint();
    else if (strcmp(id, "ksu_driver_fd") == 0) r = check_ksu_driver_fd();
    else if (strcmp(id, "anon_elf_module") == 0) r = check_anon_elf_module();
    else if (strcmp(id, "anon_dex_image") == 0) r = check_anon_dex_image();
    else if (strcmp(id, "nomount_attr_leak") == 0) r = check_nomount_attr_leak();
    else if (strcmp(id, "inline_hook_integrity") == 0) r = check_inline_hook_integrity();
    else    { r.id = id; r.status = CheckStatus::SKIP; r.detail = "unknown id"; }

    env->ReleaseStringUTFChars(jid, id);

    jclass    cls  = env->FindClass("by/sheerboy/femboydetector/model/CheckResult");
    if (cls == nullptr) return nullptr;
    jmethodID ctor = env->GetMethodID(cls, "<init>",
                         "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/util/List;)V");
    if (ctor == nullptr) {
        env->DeleteLocalRef(cls);
        return nullptr;
    }
    jobject result = build_jni_result(env, cls, ctor, r);
    env->DeleteLocalRef(cls);
    return result;
}

extern "C" JNIEXPORT jstring JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeVpnKernelIfaces(JNIEnv* env, jobject) {
    return env->NewStringUTF(vpn_kernel_ifaces_snapshot().c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeGetProp(
        JNIEnv* env, jobject, jstring jname) {
    const char* name = env->GetStringUTFChars(jname, nullptr);
    if (name == nullptr) return nullptr;
    char value[PROP_VALUE_MAX] = {};
    __system_property_get(name, value);
    env->ReleaseStringUTFChars(jname, name);
    return env->NewStringUTF(value);
}

extern "C" JNIEXPORT jstring JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeUnameRelease(JNIEnv* env, jobject) {
    struct utsname uts{};
    if (uname(&uts) != 0) return env->NewStringUTF("");
    return env->NewStringUTF(uts.release);
}

extern "C" JNIEXPORT jintArray JNICALL
Java_by_sheerboy_femboydetector_DetectorEngine_nativeAliveUids(JNIEnv* env, jobject) {
    std::vector<jint> alive;
    alive.reserve(256);
    for (int uid = 10000; uid < 20000; ++uid) {
        errno = 0;
        int n = getpriority(PRIO_USER, static_cast<id_t>(uid));
        if (n != -1 || errno == 0) alive.push_back(static_cast<jint>(uid));
    }
    jsize count = static_cast<jsize>(alive.size());
    jintArray arr = env->NewIntArray(count);
    if (arr != nullptr && count > 0) {
        env->SetIntArrayRegion(arr, 0, count, alive.data());
    }
    return arr;
}
