// Check metadata, results and report model.

package by.sheerboy.femboydetector.model

import androidx.compose.foundation.text.selection.TextSelectionColors
import androidx.compose.ui.graphics.Color
import by.sheerboy.femboydetector.R
import by.sheerboy.femboydetector.model.CheckCategory.APPS
import by.sheerboy.femboydetector.model.CheckCategory.ENVIRONMENT
import by.sheerboy.femboydetector.model.CheckCategory.KERNEL
import by.sheerboy.femboydetector.model.CheckCategory.MOUNT
import by.sheerboy.femboydetector.model.CheckCategory.OTHER
import by.sheerboy.femboydetector.model.CheckCategory.PROCESS
import by.sheerboy.femboydetector.model.CheckCategory.ROOT
import by.sheerboy.femboydetector.model.CheckCategory.SYSTEM
import by.sheerboy.femboydetector.model.CheckCategory.TEE
import by.sheerboy.femboydetector.model.CheckCategory.ZYGISK

val emptyTextSelectionColors = TextSelectionColors(
    handleColor = Color.Transparent,
    backgroundColor = Color.Transparent
)

data class CheckMeta(
    val id: String,
    val titleEn: String, val titleRu: String,
    val methodEn: String, val methodRu: String,
    val detailEn: String, val detailRu: String,
    val category: CheckCategory,
)

val ALL_CHECKS = listOf(

    CheckMeta("bootloader_state","Bootloader State","Статус загрузчика",
        "ro.boot.flash.locked + ro.boot.verifiedbootstate scan","Проверка ro.boot.flash.locked + ro.boot.verifiedbootstate",
        "Checks if the device bootloader is locked and verified boot is active.",
        "Проверяет, заблокирован ли загрузчик и активен ли Verified Boot.", SYSTEM),
    CheckMeta("build_tags","Build Tags & ROM","Build Tags и прошивка",
        "ro.build.tags + Build.FINGERPRINT scan","Проверка ro.build.tags + Build.FINGERPRINT",
        "Checks for test-keys and non-release build configurations.",
        "Проверяет test-keys и нестандартные конфигурации сборки.", SYSTEM),
    CheckMeta("build_prop_mismatch","Build Prop Mismatch","Несоответствие build.prop",
        "build.prop files (system/vendor/product/ext/odm) vs runtime props compare","Сравнение файлов build.prop (system/vendor/product/ext/odm) с runtime-пропами",
        "Reads build.prop from every partition and compares ro.build.fingerprint, ro.build.version.security_patch, release, product model/device to the runtime values. A runtime value absent from all file copies was rewritten after boot (resetprop/spoof).",
        "Читает build.prop со всех разделов и сравнивает ro.build.fingerprint, ro.build.version.security_patch, release, model/device с runtime-значениями. Runtime-значение, отсутствующее во всех файлах, переписано после загрузки (resetprop/спуф).", SYSTEM),
    CheckMeta("prop_variants","Partition Prop Variants","Варианты свойств по разделам",
        "ro.product.{model,manufacturer,brand} across partitions","ro.product.{model,manufacturer,brand} по разделам",
        "The same identity must agree on the base prop and every partition copy. A rewritten top-level value while partition copies stay original is the classic resetprop split. Only model/manufacturer/brand are compared: device/fingerprint legitimately differ on OEM shared-system (SSI) builds.",
        "Одно и то же значение идентичности должно совпадать в базовом свойстве и во всех копиях по разделам. Переписанный верхний уровень при оригинальных копиях разделов — классический сплит от resetprop. Сравниваются только model/manufacturer/brand: device/fingerprint легально расходятся на SSI-сборках OEM.", SYSTEM),
    CheckMeta("platform_signer_identity","Platform Signer Identity","Личность подписи платформы",
        "android package signing cert O= vs Build.MANUFACTURER","O= сертификата пакета android vs Build.MANUFACTURER",
        "Reads the certificate that signs the framework package (android) and extracts its organization. On a stock device that organization belongs to the same OEM as Build.MANUFACTURER. PlayIntegrityFix-style prop spoofing rewrites Build.* to a Pixel fingerprint but cannot re-sign the framework, so the platform certificate still names the real OEM — a direct, hook-resistant contradiction. Only a claim of 'Google' backed by a known non-Google platform signer is a hard failure; unknown OEMs are reported as a warning.",
        "Читает сертификат, которым подписан пакет framework (android), и извлекает организацию. На стоковом устройстве она принадлежит тому же OEM, что и Build.MANUFACTURER. Спуфинг пропов в стиле PlayIntegrityFix переписывает Build.* на фингерпринт Pixel, но не может переподписать framework, поэтому сертификат платформы по-прежнему называет реального OEM — прямое противоречие, устойчивое к хукам. Жёсткий FAIL только когда заявлен «Google», а платформа подписана известным не-Google OEM; неизвестные OEM дают WARN.", SYSTEM),
    CheckMeta("vpn_hide_detection","Hidden VPN Detection","Обнаружение скрытого VPN",
        "ConnectivityManager + NetworkInterface vs raw netlink + /proc/self/net","ConnectivityManager + NetworkInterface vs сырой netlink + /proc/self/net",
        "Modern VPN-hiding modules hide a tunnel on two layers: LSPosed rewrites NetworkCapabilities/NetworkInfo/LinkProperties inside system_server, while Zygisk inline-hooks libc getifaddrs, ioctl(SIOCGIFCONF), openat(/proc/net/*) and netlink recv*. This check samples four independent lenses: the framework (ConnectivityManager), libc (NetworkInterface), procfs (/proc/self/net/dev, /proc/self/net/route) and a raw-syscall netlink RTM_GETLINK/RTM_GETADDR dump that never enters libc. A tunnel interface that is UP and has carrier/addresses while the framework reports no TRANSPORT_VPN means the VPN is being hidden. Kernel-level hiding (vpnhide-kmod/KPM) is out of reach for an unprivileged app and is reported as unavailable, not as PASS-on-trust.",
        "Современные модули скрытия VPN прячут туннель на двух уровнях: LSPosed переписывает NetworkCapabilities/NetworkInfo/LinkProperties внутри system_server, а Zygisk инлайн-хукает libc getifaddrs, ioctl(SIOCGIFCONF), openat(/proc/net/*) и netlink recv*. Проверка снимает четыре независимых «линзы»: framework (ConnectivityManager), libc (NetworkInterface), procfs (/proc/self/net/dev, /proc/self/net/route) и raw-syscall netlink-дамп RTM_GETLINK/RTM_GETADDR, который не заходит в libc. Туннельный интерфейс в состоянии UP с carrier/адресами при отсутствии TRANSPORT_VPN во framework означает, что VPN скрывают. Скрытие на уровне ядра (vpnhide-kmod/KPM) непривилегированному приложению недоступно и отражается как «линза недоступна», а не как доверенный PASS.", SYSTEM),
    CheckMeta("api_level_consistency","API Level Derivation","Производные API-уровни",
        "ro.vendor.api_level vs AOSP derivation + Pixel launch table","ro.vendor.api_level vs AOSP-вывод + таблица запуска Pixel",
        "Android init computes ro.vendor.api_level from ro.product.first_api_level, ro.board.first_api_level and ro.board.api_level. PIF/osm0sis resetprop changes ro.product.first_api_level (often to 25/32) after init and cannot recompute ro.vendor.api_level, so the equation breaks. The check replays the AOSP formula; it also verifies that a claimed Pixel codename has its real launch SDK. No file/table lookup on non-Pixel devices; 0 FP on stock.",
        "Android init вычисляет ro.vendor.api_level из ro.product.first_api_level, ro.board.first_api_level и ro.board.api_level. resetprop в PIF/osm0sis меняет ro.product.first_api_level (часто на 25/32) после init и не может пересчитать ro.vendor.api_level, поэтому уравнение ломается. Проверка повторяет формулу AOSP; дополнительно проверяется, что заявленный кодовый имя Pixel имеет реальный launch SDK. На не-Pixel устройствах таблица не применяется; 0 FP на стоке.", SYSTEM),
    CheckMeta("prop_area_holes","Property Area Holes","Дыры в property area",
        "scan /proc/self/maps for /dev/__properties__ regions; walk trie; count holes","скан /proc/self/maps на /dev/__properties__; обход trie; подсчёт дыр",
        "Walks each mapped property area (header magic PROP/0xfc6ed0ab), marks every live trie node and prop record, and counts aligned gaps. Clean areas are packed; holes appear when resetprop rewrites the area or leaves residue.",
        "Обходит каждый отмапленный property area (magic PROP/0xfc6ed0ab), помечает все живые узлы trie и записи свойств и считает выровненные пробелы. Чистые области упакованы; дыры появляются, когда resetprop переписывает область или оставляет остатки.", SYSTEM),
    CheckMeta("sysprop_ctx_holes","Undeclared Properties","Необъявленные свойства",
        "props enumerated via __system_property_foreach vs property_contexts coverage","перечисление пропов через __system_property_foreach vs покрытие property_contexts",
        "A property absent from all readable SELinux property_contexts files and carrying a tamper-tool signature (magisk/ksu/susfs/frida/...) was injected past SELinux. Benign system/digital defaults (ro.com.google.*, setupwizard.*, ...) are not reported.",
        "Свойство, отсутствующее во всех читаемых SELinux property_contexts и несущее сигнатуру тулзы (magisk/ksu/susfs/frida/...), внедрено в обход SELinux. Безобидные системные/цифровые дефолты (ro.com.google.*, setupwizard.*, ...) не выводятся.", SYSTEM),
    CheckMeta("boot_errors","Boot Errors","Ошибки загрузки",
        "__system_property_get verifiedbooterror + verifyerrorpart + bootreason","__system_property_get verifiedbooterror + verifyerrorpart + bootreason",
        "Boot verification failures indicate modified or tampered partitions.",
        "Ошибки верификации загрузки указывают на модифицированные разделы.", SYSTEM),
    CheckMeta("property_contexts","Property Contexts","Контексты свойств",
        "/sys/fs/selinux/enforce + ro.boot.selinux","/sys/fs/selinux/enforce + ro.boot.selinux",
        "Checks if SELinux is enforcing (disabled SELinux = tampering).",
        "Проверяет статус SELinux enforcing (отключённый SELinux = вмешательство).", SYSTEM),
    CheckMeta("property_scan","Broad System Property Scan","Сканирование всех свойств",
        "__system_property_foreach + root keyword matching","__system_property_foreach + поиск root ключевых слов",
        "Iterates ALL system properties via __system_property_foreach looking for pihooks, magisk, ksu, apatch, zygisk traces and anomalous ro.debuggable/ro.secure values.",
        "Перебирает ВСЕ системные свойства через __system_property_foreach в поисках pihooks, magisk, ksu, apatch, zygisk и аномальных ro.debuggable/ro.secure.", SYSTEM),
    CheckMeta("prop_holes","Anomalous Empty Properties","Аномально пустые системные свойства",
        "prop_info exists but value is blank","Узел свойства существует, но значение пусто",
        "Detects system properties that exist in the property area but have been blanked to an empty string — a signature of resetprop-based hiding (as opposed to spoofing a fake value).",
        "Обнаруживает системные свойства, узел которых существует, но значение стёрто в пустую строку — характерный признак сокрытия через resetprop.", SYSTEM),
    CheckMeta("system_integrity","System File Integrity","Целостность системы",
        "ctime/mtime anomaly scan on critical paths","Сканирование ctime/mtime критических путей",
        "Monitors modification times on critical system paths for recent changes.",
        "Мониторит время изменения критических системных путей.", SYSTEM),
    CheckMeta("selinux_status","SELinux Status Check","Статус SELinux",
        "enforce mode + process context + ctime anomaly","режим enforcing + контекст процесса + ctime аномалия",
        "Checks SELinux enforcing mode, reads /proc/self/attr/current for suspicious contexts, and detects ctime anomalies. Replaces selinux_context and selinux_enforce.",
        "Проверяет режим SELinux, читает контекст процесса, ищет ctime аномалии. Заменяет selinux_context и selinux_enforce.", SYSTEM),
    CheckMeta("selinux_xattr","SELinux Extended Attributes","SELinux расширенные атрибуты",
        "getxattr/fsetxattr security.selinux probes","getxattr/fsetxattr security.selinux зонды",
        "Probes SELinux xattr integrity: checks if fsetxattr(security.selinux) succeeds unexpectedly or xattr protection is broken.",
        "Проверяет целостность SELinux xattr: может ли fsetxattr(security.selinux) неожиданно сработать.", SYSTEM),
    CheckMeta("avc_logcat","AVC Denial Scan","Сканирование AVC отказов",
        "logcat -d | grep 'avc: denied' with root markers","logcat -d | grep 'avc: denied' с маркерами рута",
        "Reads SELinux denial logs via logcat and checks for root framework markers.",
        "Читает логи SELinux через logcat и ищет маркеры рут-фреймворков.", SYSTEM),
    CheckMeta("user_ca_certs","User CA Certificates","Пользовательские CA сертификаты",
        "/data/misc/user/0/cacerts-added/ entry count","Подсчёт /data/misc/user/0/cacerts-added/",
        "Counts user-installed CA certificates. Used by MITM proxies to intercept HTTPS traffic.",
        "Считает пользовательские CA сертификаты. Используются MITM прокси для перехвата HTTPS.", SYSTEM),
    CheckMeta("uid_namespace","UID Namespace Escape","UID namespace побег",
        "/proc/self/ns/user + uid_map + Uid/Gid from status","/proc/self/ns/user + uid_map + Uid/Gid из status",
        "Checks for UID namespace escape: the identity 0→0 mapping in uid_map is the normal initial-namespace state, so it is only flagged when the process is demonstrably inside a non-initial user namespace (ns/user inode differs from init).",
        "Проверяет побег из UID namespace: тождественный 0→0 маппинг в uid_map — норма для initial namespace, флаг ставится только если процесс реально в не-начальном namespace (inode ns/user отличается от init).", SYSTEM),

    CheckMeta("mount_namespace","Mount Namespace Gaps","Аномалии mount namespace",
        "mountinfo peer_id / minor_dev / mount_id gap analysis","Анализ gap в peer_id / minor_dev / mount_id",
        "Detects abnormal gaps in mount points indicating filesystem overlays.",
        "Обнаруживает разрывы в точках монтирования, указывающие на оверлеи.", MOUNT),
    CheckMeta("overlayfs","OverlayFS Detection","Обнаружение OverlayFS",
        "statfs() OVERLAYFS_SUPER_MAGIC on system partitions","statfs() OVERLAYFS_SUPER_MAGIC на системных разделах",
        "Uses statfs() to detect OverlayFS mounts on /system, /vendor, /product. Indicates root module overlay.",
        "Через statfs() обнаруживает OverlayFS на /system, /vendor, /product.", MOUNT),
    CheckMeta("futile_hide","Futile Hide","Futile Hide",
        "ctime comparison across isolated process boundaries","Сравнение ctime между изолированными процессами",
        "SUSFS mountinfo modification causes ctime divergence between processes.",
        "Модификация mountinfo SUSFS вызывает расхождение ctime между процессами.", MOUNT),
    CheckMeta("bind_mount_system","System Bind Mounts","Bind-моунты системных разделов",
        "mountinfo duplicate mountpoints + non-/ root + rw scan","Анализ дублей mountinfo + non-/ root + rw",
        "Detects overlay mounts on /system, /vendor, /product, /system_ext: a duplicate mountpoint with a foreign device or sub-tree root, a non-'/' root, or a writable /system.",
        "Обнаруживает overlay-моунты на /system, /vendor, /product, /system_ext: дубль точки монтирования с другим устройством или root-поддеревом, non-'/' root или rw /system.", MOUNT),
    CheckMeta("loop_mounts","Loop Device Mounts","Loop-моунты",
        "mountinfo scan for loop devices outside /apex","скан mountinfo на loop-устройства вне /apex",
        "Loop devices mounted outside the benign /apex, /mnt, /sbin trees indicate virtual-app or clone (Parallel Space / dual-app) images.",
        "Loop-устройства, смонтированные вне безобидных /apex, /mnt, /sbin, указывают на образы виртуалок/клонов (Parallel Space / dual-app).", MOUNT),
    CheckMeta("hosts_tamper","Hosts File Blocklist Injection","Подмена файла hosts (блоклист)",
        "hosts content + st_dev/st_ino/statfs/d_ino + mountinfo","контент hosts + st_dev/st_ino/statfs/d_ino + mountinfo",
        "Ad-blocking root modules (Re-Malwack, bindhosts, AdAway) bind-mount a large 0.0.0.0 blocklist over /system/etc/hosts. Stock Android's hosts file is a few localhost lines on the read-only system image. The check flags a large sinkhole list, a hosts mountpoint in mountinfo, or a hosts inode/device/filesystem that differs from its system-directory siblings.",
        "Root-модули блокировки рекламы (Re-Malwack, bindhosts, AdAway) монтируют большой блоклист 0.0.0.0 поверх /system/etc/hosts. В стоковом Android hosts — несколько строк localhost на read-only образе системы. Проверка ищет большой список sinkhole-записей, точку монтирования hosts в mountinfo или inode/устройство/ФС, отличные от соседних файлов системного раздела.", MOUNT),
    CheckMeta("mountinfo_superopts","Suspicious Mount Sources and Overlay Options","Подозрительные источники монтирования и опции overlay",
        "post-separator fstype/source/superopts in /proc/self/mountinfo","fstype/source/superopts после разделителя в /proc/self/mountinfo",
        "Magisk magic mount, KernelSU/APatch overlays, and SUSFS SUS_MOUNT leave source names such as magisk, KSU, worker, APatch, or super-options with lowerdir/upperdir/workdir under /data/adb. Stock Android has none of these in an app mount namespace. The check complements mount_namespace and bind_mount_system, which ignore the post-separator fields.",
        "Magisk magic mount, overlay-слои KernelSU/APatch и SUSFS SUS_MOUNT оставляют имена source вида magisk, KSU, worker, APatch или super-options с lowerdir/upperdir/workdir в /data/adb. В стоковом Android в mount namespace приложения такого нет. Проверка дополняет mount_namespace и bind_mount_system, которые не смотрят поля после разделителя.", MOUNT),
    CheckMeta("stat_lens_consistency","Stat and Directory-Entry Lens Mismatch","Расхождение stat и записей каталога",
        "lstat/statx/faccessat2/open(O_PATH)/getdents64 d_ino cross-check","сверка lstat/statx/faccessat2/open(O_PATH)/getdents64 d_ino",
        "SUSFS SUS_KSTAT, SUS_PATH, NoMount, and open-redirect engines spoof one VFS lens more easily than all of them. The check flags a file that exists through one syscall but not another, zeroed device/inode/link counts, a hosts or build.prop inode that differs from its directory entry, or a control file whose st_dev/filesystem type differs from its system-partition siblings. Stock Android returns consistent ENOENT for every absent su path and consistent metadata for every system file.",
        "SUSFS SUS_KSTAT, SUS_PATH, NoMount и open-redirect подменяют одну VFS-линзу легче, чем все сразу. Проверка ищет файл, который существует через один syscall, но не через другой; нулевые device/inode/nlink; inode hosts или build.prop, отличный от записи каталога; или контрольный файл, у которого st_dev/тип ФС отличается от соседей по системному разделу. Стоковый Android даёт согласованный ENOENT для всех отсутствующих su-путей и согласованные метаданные для системных файлов.", MOUNT),
    CheckMeta("nomount_attr_leak","NoMount Backing-File Attribute Leak","Утечка атрибутов backing-файла NoMount",
        "st_uid/st_gid/st_mtime on /system,/vendor,/product vs parent + btime","st_uid/st_gid/st_mtime на /system,/vendor,/product vs родитель + btime",
        "NoMount's nm_getattr() (kernel/src/nomount.c) copies the real backing file's attributes with vfs_getattr_nosec() and overrides only st_ino, st_dev and st_mode. st_uid, st_gid and st_mtime therefore come from the /data file injected over a read-only system path. On a stock Android device no file on /system, /vendor, /product or /system_ext is owned by shell (2000) or an app uid, and no such file has an mtime later than the current boot. Both conditions are impossible without VFS redirection; NoMount leaves no mount entry, so mount-based checks do not see it.",
        "nm_getattr() в NoMount (kernel/src/nomount.c) копирует атрибуты реального backing-файла через vfs_getattr_nosec() и переопределяет только st_ino, st_dev и st_mode. Поэтому st_uid, st_gid и st_mtime берутся из файла в /data, подставленного поверх read-only системного пути. На стоковом Android-устройстве ни один файл в /system, /vendor, /product или /system_ext не принадлежит shell (2000) или app-uid и не имеет mtime позже текущей загрузки. Оба условия невозможны без VFS-перенаправления; NoMount не оставляет записи в mountinfo, поэтому mount-проверки его не видят.", MOUNT),

    CheckMeta("kernel_uname_check","Kernel Uname Check","Kernel Uname Check",
        "os.version / uname -r (sh) / uname() lenses + marker analysis","Линзы os.version / uname -r (sh) / uname() + анализ маркеров",
        "Reads the kernel release through independent lenses (os.version, child-process uname -r, native uname) and scans release+version for custom markers (dirty, maybe, Wild) and unusual characters (@ # ~ $ +). A lens mismatch means the kernel version is spoofed for this app.",
        "Читает версию ядра через независимые линзы (os.version, дочерний uname -r, нативный uname) и сканирует release+version на кастомные маркеры (dirty, maybe, Wild) и необычные символы (@ # ~ $ +). Расхождение линз означает подмену версии ядра для этого приложения.", KERNEL),
    CheckMeta("kernel_cmdline","Kernel Command Line","Командная строка ядра",
        "/proc/cmdline for selinux=permissive, veritymode=disabled","/proc/cmdline на selinux=permissive, veritymode=disabled",
        "Parses kernel cmdline for root indicators: SELinux disabled at boot, dm-verity off, bootloader unlocked.",
        "Парсит cmdline ядра: SELinux отключён при загрузке, dm-verity выключен, загрузчик разблокирован.", KERNEL),
    CheckMeta("kallsyms_scan","Kernel Symbol Scan","Сканирование kallsyms",
        "/proc/kallsyms for ksu_* and magisk symbols","/proc/kallsyms на символы ksu_* и magisk",
        "Scans /proc/kallsyms for KernelSU symbols indicating KSU kernel module is loaded.",
        "Сканирует /proc/kallsyms на символы KernelSU, указывающие на загруженный KSU модуль.", KERNEL),
    CheckMeta("ksu_supercall","KSU Supercall","KSU Supercall",
        "prctl(0xDEADBEEF, 2) + KSU_IOCTL_GET_INFO via sacrificial child",
        "prctl(0xDEADBEEF, 2) + KSU_IOCTL_GET_INFO через дочерний процесс",
        "Calls KernelSU backdoor prctl with magic 0xDEADBEEF.",
        "Вызывает prctl с магическим числом 0xDEADBEEF.", KERNEL),
    CheckMeta("ksu_kill_magic","KernelSU Kill Magic","KernelSU Kill Magic",
        "kill(0, 0x1314) — expected EINVAL, 0 means KSU","kill(0, 0x1314) — ожидается EINVAL, 0 = KSU",
        "KernelSU intercepts kill(0, 0x1314) as a backdoor. Returns 0 instead of EINVAL = KernelSU active in kernel.",
        "KernelSU перехватывает kill(0, 0x1314). Возвращает 0 вместо EINVAL = KernelSU активен.", KERNEL),
    CheckMeta("ksu_prctl","KernelSU PR_SET_MM","KernelSU PR_SET_MM",
        "prctl(PR_SET_MM, 0xDEAD) errno anomaly","prctl(PR_SET_MM, 0xDEAD) аномалия errno",
        "KernelSU Next modifies PR_SET_MM behavior. errno other than EINVAL/EPERM/EBADF = KSU Next active.",
        "KernelSU Next меняет поведение PR_SET_MM. errno отличный от EINVAL/EPERM/EBADF = KSU Next активен.", KERNEL),
    CheckMeta("ksu_socket","KernelSU Unix Socket","Unix сокет KernelSU",
        "/proc/net/unix for ksu, kernelsu, magisk socket paths","/proc/net/unix на пути ksu, kernelsu, magisk",
        "Scans Unix domain sockets for KernelSU daemon (ksud) and Magisk daemon (magiskd) communication sockets.",
        "Сканирует Unix сокеты на наличие сокетов демонов KSU (ksud) и Magisk (magiskd).", KERNEL),
    CheckMeta("setresuid_child","setresuid Child","setresuid в дочернем процессе",
        "fork() + setresuid() — expects EPERM, watches for SIGKILL","fork() + setresuid() — EPERM vs SIGKILL",
        "Forks child and attempts setresuid. SIGKILL instead of EPERM indicates a kernel hook.",
        "Форкает дочерний процесс и пробует setresuid. SIGKILL вместо EPERM указывает на хук в ядре.", KERNEL),
    CheckMeta("kernel_module_scan","Known Root Kernel Modules","Известные root-модули ядра",
        "exact names in /sys/module and /proc/modules","точные имена в /sys/module и /proc/modules",
        "KernelSU can be built as a loadable module (kernelsu), SUSFS and NoMount ship separate LKMs, and APatch uses kpatch. Their names are root-specific and do not appear on a stock Pixel kernel. The check reads only names and never flags generic modules such as overlay or binder.",
        "KernelSU может собираться как загружаемый модуль (kernelsu), SUSFS и NoMount поставляются отдельными LKM, а APatch использует kpatch. Эти имена специфичны для root и не встречаются в стоковом ядре Pixel. Проверка читает только имена и не трогает обычные модули вроде overlay или binder.", KERNEL),
    CheckMeta("kernel_taint","Out-of-Tree Kernel Module Taint","Taint ядра из-за сторонних модулей",
        "/proc/sys/kernel/tainted OOT/UNSIGNED/FORCED bits","биты OOT/UNSIGNED/FORCED в /proc/sys/kernel/tainted",
        "Loading KernelSU LKM, SUSFS, NoMount, or another unsigned out-of-tree module sets kernel taint bits 12/13 (4096/8192) and often bit 1. Stock GKI kernels on a locked Pixel do not set these bits. A taint alone is a WARN because a custom kernel can load unrelated out-of-tree drivers; it becomes a FAIL when kernel_module_scan also sees a known root module.",
        "Загрузка KernelSU LKM, SUSFS, NoMount или другого неподписанного стороннего модуля выставляет биты taint 12/13 (4096/8192) и часто бит 1. Стоковое GKI-ядро на заблокированном Pixel этих битов не выставляет. Сам по себе taint — WARN, потому что кастомное ядро может грузить посторонние драйверы; FAIL только если kernel_module_scan тоже видит известный root-модуль.", KERNEL),
    CheckMeta("ksu_driver_fd","KernelSU Driver FD via Reboot Magic","Драйверный fd KernelSU через reboot-magic",
        "child-isolated reboot(0xDEADBEEF, 0xCAFEBABE) + KSU_IOCTL_GET_INFO","изолированный reboot(0xDEADBEEF, 0xCAFEBABE) + KSU_IOCTL_GET_INFO",
        "KernelSU, KernelSU-Next, and SukiSU install an anonymous driver fd from a kprobe on the reboot syscall when magic1=0xDEADBEEF and magic2=0xCAFEBABE. The kprobe runs before the capability check, so an ordinary app can receive the fd even though reboot itself returns EINVAL. GET_INFO is always allowed and returns the KSU version. The check does not rely on the reboot return value and treats a seccomp SIGSYS/ENOSYS as SKIP.",
        "KernelSU, KernelSU-Next и SukiSU устанавливают анонимный драйверный fd из kprobe на syscall reboot при magic1=0xDEADBEEF и magic2=0xCAFEBABE. Kprobe срабатывает до проверки capability, поэтому обычное приложение может получить fd, хотя сам reboot возвращает EINVAL. GET_INFO разрешён всегда и возвращает версию KSU. Проверка не зависит от возвращаемого значения reboot, а seccomp SIGSYS/ENOSYS трактует как SKIP.", KERNEL),

    CheckMeta("tee_timing","TEE Timing Side-Channel","Timing side-channel TEE",
        "ARM CNTVCT_EL0 before/after TEE call","ARM CNTVCT_EL0 до/после TEE вызова",
        "Hardware ARM counter ratio vs expected StrongBox latency.",
        "Отношение аппаратного счетчика ARM к ожидаемой задержке StrongBox.", TEE),
    CheckMeta("trickystore","TrickyStore Hook","Хук TrickyStore",
        "keystore2 process inspection + binder honeypot latency","Инспекция keystore2 + honeypot latency",
        "Inspects keystore2 for binder proxy and measures timing anomalies.",
        "Инспектирует keystore2 на binder proxy и измеряет временные аномалии.", TEE),
    CheckMeta("crl_keybox","Keybox CRL Status","Статус keybox в CRL",
        "Leaf DER inspection + Google CRL online query","Проверка leaf DER + запрос к Google CRL",
        "Checks attestation cert against Google Certificate Revocation List.",
        "Проверяет сертификат аттестации по списку отзывов Google.", TEE),
    CheckMeta("attestation","Key Attestation Challenge","Attestation-челлендж ключа",
        "AndroidKeyStore EC key + attestationChallenge + DER parse","Ключ EC в AndroidKeyStore + attestationChallenge + разбор DER",
        "Generates a hardware-backed key with a random attestation challenge and verifies the challenge is bound in the attestation extension. Detects software-backed keys or keystore/attestation tampering.",
        "Генерирует аппаратно-защищённый ключ со случайным attestation challenge и проверяет привязку челленджа в attestation-расширении. Выявляет software-ключи и подмену keystore/attestation.", TEE),
    CheckMeta("boot_hash","Attested Boot Hash","Boot hash (TEE)",
        "TEE verifiedBootHash vs ro.boot.vbmeta.digest","TEE verifiedBootHash vs ro.boot.vbmeta.digest",
        "The TEE signs the real boot hash in the attestation record; resetprop can only fake the prop. A mismatch means the boot digest is hidden or spoofed for this app.",
        "TEE подписывает реальный boot hash в attestation-записи; resetprop может подделать только проп. Расхождение означает скрытие или подмену boot-дайджеста для этого приложения.", TEE),
    CheckMeta("attest_chain","Attestation Chain","Цепочка аттестации",
        "cert-to-cert linkage + self-signed root","связность сертификатов + самоподписанный корень",
        "Verifies the attestation chain links cert-by-cert and terminates in a self-signed root. Google's current roots are serialNumber-only DNs, so roots are not matched by name.",
        "Проверяет, что цепочка аттестации связывается по сертификатам и заканчивается самоподписанным корнем. Текущие корни Google — DN только из serialNumber, поэтому корень по имени не сверяется.", TEE),
    CheckMeta("security_patch","Security Patch","Security patch",
        "TEE osPatchLevel vs ro.build.version.security_patch","TEE osPatchLevel vs ro.build.version.security_patch",
        "", "", TEE),
    CheckMeta("rkp_manufacturer_mismatch","RKP Manufacturer Mismatch","Несовпадение производителя RKP",
        "RKP provisioning info (.30) manufacturer vs Build.MANUFACTURER","Производитель из RKP provisioning info (.30) vs Build.MANUFACTURER",
        "Generates a hardware-attested key and reads the manufacturer sealed by Remote Key Provisioning (CBOR extension 1.3.6.1.4.1.11129.2.1.30, key 3). The TEE/StrongBox writes it at provisioning time, so resetprop/PlayIntegrityFix can rewrite Build.MANUFACTURER but not this field. When RKP is absent the attested device-properties manufacturer (attestationIdManufacturer, tag 716) is used as a fallback. A mismatch means the device identity is spoofed (typically a non-Pixel device posing as Pixel).",
        "Генерирует аппаратно-аттестованный ключ и читает производителя, запечатанного Remote Key Provisioning (CBOR-расширение 1.3.6.1.4.1.11129.2.1.30, ключ 3). TEE/StrongBox записывает его при провижининге, поэтому resetprop/PlayIntegrityFix может переписать Build.MANUFACTURER, но не это поле. Если RKP нет, используется аттестованный manufacturer из device-properties (тег 716). Несовпадение означает подмену личности устройства (обычно не-Pixel выдаёт себя за Pixel).", TEE),
    CheckMeta("attest_ext_topology","Attestation Extension Topology","Топология расширений аттестации",
        "count of certs carrying 1.3.6.1.4.1.11129.2.1.17 + leaf extension OID whitelist","число сертификатов с 1.3.6.1.4.1.11129.2.1.17 + whitelist OID расширений листа",
        "In a genuine AndroidKeyStore chain exactly one certificate (the leaf) carries the key-attestation extension, and the leaf uses only the standard X.509 arc (2.5.29.*), the Google attestation arc (1.3.6.1.4.1.11129.*) and AIA (1.3.6.1.5.5.7.1.1). A second attestation extension means one was injected into an intermediate/root (framework patch or keybox surgery); a foreign OID on the leaf means a fabricated leaf. Both are invisible to attest_chain, which only validates linkage.",
        "В подлинной цепочке AndroidKeyStore ровно один сертификат (лист) несёт расширение key-attestation, и лист использует только стандартную арку X.509 (2.5.29.*), арку Google (1.3.6.1.4.1.11129.*) и AIA (1.3.6.1.5.5.7.1.1). Второе расширение аттестации означает, что его внедрили в промежуточный/корневой сертификат (патч framework или «хирургия» keybox); чужой OID на листе означает подделанный лист. Ни то, ни другое не видит attest_chain, который проверяет только связность.", TEE),
    CheckMeta("attested_device_identity","TEE Device Identity","Идентичность устройства из TEE",
        "setDevicePropertiesAttestationIncluded + tags 710/711/712/716/717 vs Build/vendor","setDevicePropertiesAttestationIncluded + теги 710/711/712/716/717 vs Build/vendor",
        "Generates a TEE key with device-properties attestation, so KeyMint verifies brand/device/product/manufacturer/model against the factory-provisioned copies. PIF/resetprop can rewrite Build.* but not the TEE copies; Trickystore keyboxes carry another device's identity; Identifier-Patcher rewrites the request but then the returned attested values disagree with Build. Mismatch against Build but match against the vendor partition is a FAIL; a lone mismatch is a WARN; unsupported devices SKIP.",
        "Генерирует TEE-ключ с device-properties attestation, и KeyMint сверяет brand/device/product/manufacturer/model с заводскими копиями. PIF/resetprop может переписать Build.*, но не копии в TEE; keybox в Trickystore несёт идентичность другого устройства; Identifier-Patcher переписывает запрос, но тогда возвращённые аттестованные значения расходятся с Build. Несовпадение с Build при совпадении с vendor-разделом — FAIL; одиночное несовпадение — WARN; неподдерживаемые устройства — SKIP.", TEE),

    CheckMeta("hook_libraries","Hook Library Scanner","Сканирование hook-библиотек",
        "/proc/self/maps for hooks + non-standard lib paths","/proc/self/maps на хуки + нестандартные пути",
        "Scans /proc/self/maps for sandhook, shadowhook, inlinehook, frida, xposed, riru, zygisk, lsplant, lsposed and executable libs from non-standard paths. Replaces hook_libs, mem_injection (libs), zygisk (maps part), and fd_scan (maps part).",
        "Сканирует /proc/self/maps на sandhook, shadowhook, frida, xposed, riru, zygisk, lsplant, lsposed и исполняемые библиотеки с нестандартных путей. Заменяет hook_libs, mem_injection (libs), zygisk (maps часть) и fd_scan (maps часть).", ZYGISK),
    CheckMeta("hooking_detection","Hooking Detection","Обнаружение хуков",
        "ptrace_scope + seccomp + rwx anon scan","ptrace_scope + seccomp + rwx анонимная память",
        "Checks ptrace_scope, seccomp mode and scans /proc/self/maps for hooking artifacts.",
        "Проверяет ptrace_scope, режим seccomp и сканирует /proc/self/maps на хуки.", ZYGISK),
    CheckMeta("proc1_maps","Init Process Maps","Карты памяти init",
        "/proc/1/maps for zygisk, magisk, ksu, apatch","/proc/1/maps на zygisk, magisk, ksu, apatch",
        "Scans init (PID 1) memory maps for root framework injections. Root tools sometimes inject libraries into zygote/init.",
        "Сканирует память init на инъекции root-фреймворков.", ZYGISK),
    CheckMeta("syscall_timing","Syscall Timing Hook","Тайминг системных вызовов",
        "direct syscall vs libc getpid() timing ratio","Сравнение времени прямого syscall и libc getpid()",
        "Compares direct syscall (SYS_getpid) vs libc wrapper timing. GOT/PLT hooks add measurable latency to libc wrappers.",
        "Сравнивает время прямого syscall и libc обёртки. GOT/PLT хуки добавляют измеримую задержку.", ZYGISK),
    CheckMeta("applist_xposed","Applist Xposed Detection","Проверка окружения",
        "native: detectXposed()","нативный: detectXposed",
        "Wraps native detectXposed. Checks for abnormal environment indicators.",
        "Обёртка нативного detectXposed. Проверка индикаторов аномального окружения.", ZYGISK),
    CheckMeta("nullptr_zygote","Nullptr Zygote Check","Проверка Zygote",
        "native: NTRZygotePreload_check","нативный: NTRZygotePreload_check",
        "Wraps native NTRZygotePreload_check. Checks for environment anomalies.",
        "Обёртка нативного NTRZygotePreload_check. Проверка аномалий окружения.", ZYGISK),
    CheckMeta("memfd_elf_module","ELF Shared Object Loaded from memfd","ELF-библиотека, загруженная из memfd",
        "maps + dl_iterate_phdr memfd/jit-cache/fd candidates, ELF header check","maps + dl_iterate_phdr memfd/jit-cache/fd + проверка ELF-заголовка",
        "ZygiskNext copies each module .so into a sealed memfd named jit-cache and loads it with android_dlopen_ext('/jit-cache'); NeoZygisk uses a memfd named zygisk-module and the linker name /jit-cache-zygisk; ReZygisk loads companion libraries through /proc/self/fd/N. ART's legitimate memfd:jit-cache contains JIT code, not an ELF image. The check flags only mappings whose first bytes are a valid ARM/AArch64 ET_DYN ELF, so the ART JIT cache is not a false positive.",
        "ZygiskNext копирует каждую .so модуля в sealed memfd с именем jit-cache и загружает её через android_dlopen_ext('/jit-cache'); NeoZygisk использует memfd zygisk-module и имя линкера /jit-cache-zygisk; ReZygisk загружает companion-библиотеки через /proc/self/fd/N. Легитимный ART memfd:jit-cache содержит JIT-код, а не ELF-образ. Проверка срабатывает только на отображения, первые байты которых — валидный ARM/AArch64 ET_DYN ELF, поэтому ART JIT cache не даёт ложного срабатывания.", ZYGISK),
    CheckMeta("anon_elf_module","Anonymous ELF Module Mapping","ELF-модуль в анонимной памяти",
        "maps anonymous exec ELF scan + ELF/PT_LOAD validation","скан анонимных exec-карт на ELF + проверка ELF/PT_LOAD",
        "NeoZygisk's spoof_virtual_maps() copies every zygisk-module mapping into an anonymous mremap and renames it 'dalvik-DEX data'; dropSoPath() unlinks the soinfo from the linker solist, so memfd_elf_module sees neither a memfd path nor a dl_iterate_phdr entry. The check reads anonymous executable mappings with offset 0, skips ART JIT/vdso/sigpage names and flags only a full ARM/AArch64 ET_DYN ELF header with a PT_LOAD segment. Stock ART 'dalvik-DEX data' holds DEX/runtime bytes, not an ELF image.",
        "NeoZygisk spoof_virtual_maps() копирует все отображения zygisk-module в анонимный mremap и переименовывает их в 'dalvik-DEX data'; dropSoPath() удаляет soinfo из solist линкера, поэтому memfd_elf_module не видит ни memfd-путь, ни запись dl_iterate_phdr. Проверка читает анонимные исполняемые отображения со смещением 0, пропускает имена ART JIT/vdso/sigpage и срабатывает только на полный ELF-заголовок ARM/AArch64 ET_DYN с сегментом PT_LOAD. Штатная 'dalvik-DEX data' содержит DEX/runtime-байты, а не ELF-образ.", ZYGISK),
    CheckMeta("anon_dex_image","Hidden In-Memory DEX Image","Скрытый DEX-образ в памяти",
        "non-exec anonymous maps + DEX header validation","неисполняемые анонимные карты + проверка DEX-заголовка",
        "LSPosed/Vector loads its framework with InMemoryDexClassLoader; ART maps the DEX into an anonymous, non-executable region. The existing inmemory_dex check requires PROT_EXEC and therefore misses it. The check validates the DEX magic and header (header_size 0x70, endian_tag 0x12345678, file_size/map_off/data_off bounds) and a 64 KB minimum mapping, so ART's normal file-backed dex and small runtime structures are not flagged. A hit is a WARN because app packers use the same loader.",
        "LSPosed/Vector загружает свой framework через InMemoryDexClassLoader; ART отображает DEX в анонимную неисполняемую область. Существующая проверка inmemory_dex требует PROT_EXEC и поэтому её пропускает. Проверка валидирует magic и заголовок DEX (header_size 0x70, endian_tag 0x12345678, границы file_size/map_off/data_off) и минимальный размер 64 КБ, поэтому обычный file-backed dex ART и мелкие runtime-структуры не срабатывают. Срабатывание — WARN, так как тот же загрузчик используют упаковщики приложений.", ZYGISK),
    CheckMeta("inline_hook_integrity","Inline Hook Prologue Integrity","Целостность прологов inline-хуков",
        "in-memory libc prologues vs on-disk ELF (dlsym + PT_LOAD)","прологи libc в памяти vs ELF на диске (dlsym + PT_LOAD)",
        "Compares the first 16 bytes of hot libc entry points (open/openat/__openat/read/write/stat/fstat/access/getdents64/readlink/kill/prctl/pthread_create/__system_property_*) against the exact mapped libc file. Frida Interceptor, Dobby, ShadowHook and Pine rewrite these prologues with LDR/BR/B/ADRP trampolines; LSPatch's signature bypass hooks __openat. A branch-like rewrite is FAIL; a non-branch byte drift is WARN. The mapped file inode and executable PT_LOAD are verified, so an APEX update or a different build cannot produce a false positive. arm64 only.",
        "Сравнивает первые 16 байт горячих точек входа libc (open/openat/__openat/read/write/stat/fstat/access/getdents64/readlink/kill/prctl/pthread_create/__system_property_*) с точным отмапленным файлом libc. Frida Interceptor, Dobby, ShadowHook и Pine переписывают эти прологи трамплинами LDR/BR/B/ADRP; signature bypass в LSPatch хукает __openat. Ветвеобразная перезапись — FAIL; неветвевое расхождение байт — WARN. Проверяются inode отмапленного файла и executable PT_LOAD, поэтому обновление APEX или другая сборка не дают ложного срабатывания. Только arm64.", ZYGISK),
    CheckMeta("lspatch_patched_apk","LSPatch Patched APK","APK, пропатченный LSPatch",
        "manifest meta-data + PackageInfo.CREATOR + sourceDir + APK assets + maps","manifest meta-data + PackageInfo.CREATOR + sourceDir + APK assets + maps",
        "LSPatch rewrites the manifest (appComponentFactory=org.lsposed.lspatch.metaloader.LSPAppComponentFactoryStub, meta-data lspatch/fake-signature), stores assets/lspatch/{config.json,loader.dex,metaloader.dex,origin.apk,modules,so}, moves runtime sourceDir to dataDir/cache/lspatch/origin/<crc>.apk, and replaces PackageInfo.CREATOR with a proxy to spoof signatures. Any of these artifacts is a FAIL; a runtime sourceDir outside /data/app without another artifact is a WARN. Stock apps have none.",
        "LSPatch переписывает manifest (appComponentFactory=org.lsposed.lspatch.metaloader.LSPAppComponentFactoryStub, meta-data lspatch/fake-signature), кладёт assets/lspatch/{config.json,loader.dex,metaloader.dex,origin.apk,modules,so}, переносит runtime sourceDir в dataDir/cache/lspatch/origin/<crc>.apk и подменяет PackageInfo.CREATOR прокси для подмены подписи. Любой из этих артефактов — FAIL; runtime sourceDir вне /data/app без другого артефакта — WARN. У стоковых приложений этого нет.", ZYGISK),

    CheckMeta("root_paths","Root Artifact Paths","Пути root-артефактов",
        "stat() on 60+ known root framework paths","stat() по 60+ путям рут-фреймворков",
        "Consolidated scan: su binaries, Magisk/KSU/APatch paths, resetprop, inject binaries, /sbin tmpfs. Replaces su_paths, data_adb, extended_paths, resetprop, root_tmpfs.",
        "Объединённый поиск: su бинарники, пути Magisk/KSU/APatch, resetprop, inject, tmpfs на /sbin. Заменяет su_paths, data_adb, extended_paths, resetprop, root_tmpfs.", ROOT),
    CheckMeta("data_dir_markers","Data Directory Markers","Маркеры каталогов данных",
        "stat() on /data/data/<pkg> for known dangerous apps","stat() по /data/data/<pkg> для опасных приложений",
        "Checks /data/data directories for known root/Xposed/hook tool packages.",
        "Проверяет каталоги /data/data на наличие пакетов известных root/Xposed инструментов.", ROOT),
    CheckMeta("su_path_env","SU Binary in PATH","SU бинарник в PATH",
        "Check for 'su' in \$PATH environment variable","Проверка 'su' в переменной окружения \$PATH",
        "Verifies if the 'su' binary is accessible from the standard PATH.",
        "Проверяет доступность бинарника 'su' через стандартный PATH.", ROOT),
    CheckMeta("process_vm_readv","Cross-Process Memory Read","Чтение памяти процессов",
        "process_vm_readv(1, ...) probe on init PID","process_vm_readv(1, ...) зонд к init",
        "Probes process_vm_readv syscall against PID 1. Success indicates PTRACE capability — app can read other processes' memory.",
        "Проверяет process_vm_readv к PID 1. Успех = наличие PTRACE — приложение читает память других процессов.", ROOT),

    CheckMeta("tracer_pid","Debugger Detection","Обнаружение отладчика",
        "/proc/self/status TracerPid check","Проверка TracerPid в /proc/self/status",
        "Reads TracerPid from /proc/self/status. Non-zero value means a debugger is attached.",
        "Читает TracerPid из /proc/self/status. Ненулевое значение = подключён отладчик.", PROCESS),
    CheckMeta("proc_scan","Process Scan","Сканирование процессов",
        "/proc/<pid> cmdline + status scan","Сканирование /proc/<pid> cmdline + status",
        "Scans /proc entries for known root processes and root UID processes.",
        "Сканирует /proc на известные рут-процессы и процессы с UID root.", PROCESS),
    CheckMeta("pty_fd","PTY File Descriptor","PTY файловые дескрипторы",
        "/proc/self/fd scan for /dev/ptmx, /dev/pts/*","Сканирование /proc/self/fd на /dev/ptmx, /dev/pts/*",
        "Scans open file descriptors for pseudo-terminals. Open PTY indicates ADB shell, Frida, or interactive debug session.",
        "Сканирует FD на псевдо-терминалы. PTY указывает на ADB shell, Frida или отладку.", PROCESS),
    CheckMeta("high_fd","High FD Count","Много открытых FD",
        "/proc/self/fd entry count","Подсчёт /proc/self/fd",
        "Counts open file descriptors. >500 FDs is suspicious and often caused by root tools running in-process.",
        "Считает открытые FD. >500 подозрительно — часто из-за root инструментов в процессе.", PROCESS),
    CheckMeta("interactive_terminal","Interactive Terminal Check","Интерактивный терминал",
        "isatty(0), isatty(1), isatty(2)","isatty(0), isatty(1), isatty(2)",
        "Checks if stdin/stdout/stderr are connected to a TTY. Interactive terminal = ADB shell or terminal emulator.",
        "Проверяет, подключены ли stdin/stdout/stderr к TTY. Интерактивный терминал = ADB shell или root.", PROCESS),
    CheckMeta("env_hooking","Environment Hooking","Переменные окружения",
        "environ scan + linker namespace inspection","Сканирование environ + linker namespace",
        "Checks environment variables for injected or suspicious values.",
        "Проверяет переменные окружения на наличие внедренных значений.", PROCESS),
    CheckMeta("ld_library_path","LD_LIBRARY_PATH Check","Проверка LD_LIBRARY_PATH",
        "getenv(LD_LIBRARY_PATH) for /data/adb, /sbin, /magisk","getenv(LD_LIBRARY_PATH) на /data/adb, /sbin, /magisk",
        "Checks if LD_LIBRARY_PATH contains suspicious paths used by root tools to inject libraries before app code runs.",
        "Проверяет LD_LIBRARY_PATH на подозрительные пути для инъекции библиотек.", PROCESS),
    CheckMeta("frida_port","Frida Server Port","Порт Frida сервера",
        "TCP connect 127.0.0.1:27042 with 1s timeout","TCP connect 127.0.0.1:27042 с таймаутом 1с",
        "Attempts TCP connection to 127.0.0.1:27042. If successful, Frida server is running on the device.",
        "Пытается подключиться к 127.0.0.1:27042. Успех = Frida сервер запущен.", PROCESS),
    CheckMeta("inmemory_dex","In-Memory Dex","In-memory dex",
        "executable anonymous/memfd maps with dex magic","исполняемые анонимные/memfd карты с dex-magic",
        "Scans own /proc/self/maps for executable anonymous regions carrying dex/vdex/cdex magic — the signature of a dex loaded from memory (packed/bypassed protection).",
        "Сканирует свои /proc/self/maps на исполняемые анонимные области с dex/vdex/cdex-magic — признак dex, загруженного из памяти (упакованная/обойдённая защита).", PROCESS),

    CheckMeta("emulator_check","Emulator Detection","Обнаружение эмулятора",
        "QEMU cpuinfo + build props + emulator files","QEMU cpuinfo + build props + файлы эмулятора",
        "Detects emulator environments via QEMU CPU, known build properties, Nox/Genymotion artifacts.",
        "Обнаруживает эмуляторы через QEMU CPU, известные пропы, артефакты Nox/Genymotion.", ENVIRONMENT),
    CheckMeta("virtualization_apps","Virtualization/Multi-Instance Apps","Виртуализация/мульти-инстанс",
        "PackageManager scan for virtual environment apps","PM проверка на приложения виртуальных окружений",
        "Checks for virtual space, parallel account, and sandbox apps that can hide root.",
        "Проверяет виртуальные пространства, параллельные аккаунты и песочницы, скрывающие root.", ENVIRONMENT),
    CheckMeta("native_bridge","Native Bridge Detection","Обнаружение Native Bridge",
        "__system_property_get ro.dalvik.vm.native.bridge","__system_property_get ro.dalvik.vm.native.bridge",
        "Checks for active native bridge. Indicates emulator or ARM→x86 translation layer.",
        "Проверяет активный native bridge. Указывает на эмулятор или слой трансляции.", ENVIRONMENT),
    CheckMeta("custom_rom","Custom ROM Detection","Обнаружение кастомной прошивки",
        "Native filesystem + prop + fingerprint scan","Сканирование файловой системы, пропов и fingerprint",
        "Scans for custom ROM markers: LineageOS, PixelExperience, crDroid, etc.",
        "Проверяет маркеры кастомных прошивок: LineageOS, PixelExperience, crDroid и т.д.", ENVIRONMENT),
    CheckMeta("applist_file","Applist File Detection","Файловые проверки",
        "native: nativeDetect(path)","нативный: nativeDetect",
        "Wraps native nativeDetect. Scans specified paths for anomalies.",
        "Обёртка нативного nativeDetect. Сканирование указанных путей на аномалии.", ENVIRONMENT),
    CheckMeta("gpu_emulator","Emulated GPU","Эмуляционный GPU",
        "GL_RENDERER vs software rasterizers","GL_RENDERER vs программные растеризаторы",
        "A real device reports a hardware GL_RENDERER; llvmpipe/swiftshader/softpipe/virgl indicate an emulated or layered GPU.",
        "Реальное устройство отдаёт аппаратный GL_RENDERER; llvmpipe/swiftshader/softpipe/virgl указывают на эмуляционный или прослоенный GPU.", ENVIRONMENT),
    CheckMeta("work_profile","Separate User Profiles","Отдельные профили пользователей",
        "UserManager.userProfiles vs current user","UserManager.userProfiles vs текущий пользователь",
        "Extra Android user profiles expose work/clone containers. Samsung Knox Secure Folder / Dual Messenger (users 95–99, 150–199) are whitelisted.",
        "Дополнительные профили Android вскрывают рабочий профиль / контейнеры клонов. Samsung Knox Secure Folder / Dual Messenger (пользователи 95–99, 150–199) в белом списке.", ENVIRONMENT),

    CheckMeta("dangerous_apps","Dangerous Apps","Опасные приложения",
        "PackageManager inventory + ZWC/CodePoint bypass + FS/PM discrepancy","PM инвентарь + ZWC/CodePoint bypass + расхождение ФС/PM",
        "Checks for known root tools, management packages, and APK modding tools. Detects HMA hiding via ZWC bypass and Zygisk DenyList via filesystem/PM discrepancy.",
        "Проверяет известные инструменты для рута, управления системой и модификации APK. Обнаруживает HMA через ZWC bypass и Zygisk DenyList через расхождение ФС/PM.", APPS),
    CheckMeta("mock_location_apps","Mock Location Apps","Приложения для подмены местоположения",
        "PackageManager scan for known mock location tools","PM проверка на известные инструменты подмены GPS",
        "Checks for apps that spoof GPS location (mock location tools).",
        "Проверяет наличие приложений для подмены местоположения GPS.", APPS),
    CheckMeta("automation_tools","Automation/Macro Tools","Автоматизация/макросы",
        "PackageManager scan for automation frameworks","PM проверка на фреймворки автоматизации",
        "Checks for AutoJS, TouchSprite and other automation tools that can bypass security checks.",
        "Проверяет AutoJS, TouchSprite и другие инструменты автоматизации.", APPS),
    CheckMeta("third_party_gapps","Third-Party GApps","Сторонние Google Apps",
        "PackageManager scan for third-party GApps overlay packages","PM проверка на overlay пакеты сторонних Google Apps",
        "Checks for nikgapps, mindthegapps, flamegapps GApps overlay packages that indicate custom GApps installation.",
        "Проверяет overlay пакеты GApps от nikgapps, mindthegapps, flamegapps, указывающие на установку кастомных Google Apps.", APPS),
    CheckMeta("pkg_hiding","Package Hiding","Сокрытие пакетов",
        "installed apps ⊖ pm list + getpriority(PRIO_USER,uid) sweep","установленные ⊖ pm list + getpriority(PRIO_USER,uid) sweep",
        "App list vs pm list; getpriority finds hidden running apps.",
        "Список приложений vs pm list; getpriority находит скрытые живущие приложения.", APPS),
    CheckMeta("settings_pkg_visibility","Settings-Referenced Package Visibility","Видимость пакетов из настроек",
        "Settings.Secure component refs vs getPackageInfo + stat(dataDir)","компоненты из Settings.Secure vs getPackageInfo + stat(dataDir)",
        "HMA-OSS hides packages inside system_server (PmsHookTarget3x getPackageInfoInternal/getApplicationInfoInternal/getPackageSetting/shouldFilterApplication; Activity/UsageStats/Accessibility/IME/Account/Sync hooks) but does not rewrite raw Settings.Secure values (ContentProviderHook only applies user-configured replacements) and has no VFS hiding. A hidden default IME, accessibility service, notification listener or assistant stays named in Settings.Secure while getPackageInfo() returns NameNotFound; stat(/data/user/<n>/<pkg>) still proves the package exists. On stock every settings-referenced package is installed; uninstalled stale entries have no data dir, and QUERY_ALL_PACKAGES disables the visibility-filter false positive.",
        "HMA-OSS скрывает пакеты внутри system_server (PmsHookTarget3x getPackageInfoInternal/getApplicationInfoInternal/getPackageSetting/shouldFilterApplication; хуки Activity/UsageStats/Accessibility/IME/Account/Sync), но не переписывает сырые значения Settings.Secure (ContentProviderHook применяет только заданные пользователем замены) и не имеет VFS-сокрытия. Скрытый IME по умолчанию, accessibility-сервис, notification listener или ассистент остаётся в Settings.Secure, тогда как getPackageInfo() даёт NameNotFound; stat(/data/user/<n>/<pkg>) доказывает существование пакета. На стоке все пакеты из настроек установлены; у удалённых без данных нет каталога, а QUERY_ALL_PACKAGES убирает ложное срабатывание из-за фильтра видимости.", APPS),
    CheckMeta("xposed_module_apks","Installed Xposed Module APKs","Установленные APK Xposed-модулей",
        "ZIP scan for META-INF/xposed/* and assets/xposed_init","ZIP-скан META-INF/xposed/* и assets/xposed_init",
        "Scans every user APK's ZIP central directory for the libxposed module contract used by LSPosed/LSPatch (META-INF/xposed/module.prop, java_init.list, native_init.list) and the legacy assets/xposed_init. A modern marker is a FAIL; a legacy marker alone is a WARN. Renaming or hiding the LSPosed manager package does not remove these entries; dangerous_apps only matches known package names.",
        "Сканирует ZIP-центральный каталог каждого пользовательского APK на контракт libxposed, который используют LSPosed/LSPatch (META-INF/xposed/module.prop, java_init.list, native_init.list), и легаси-маркер assets/xposed_init. Современный маркер — FAIL; только легаси-маркер — WARN. Переименование или сокрытие пакета менеджера LSPosed не удаляет эти записи; dangerous_apps сравнивает только известные имена пакетов.", APPS),
    CheckMeta("uid_coherence","UID Coherence","Согласованность UID",
        "Process.myUid() vs stat(dataDir).st_uid","Process.myUid() vs stat(dataDir).st_uid",
        "The process UID must own its dataDir; a mismatch means the app runs under a cloned or spoofed identity.",
        "UID процесса должен владеть его dataDir; расхождение означает работу под клонированной или подменённой личностью.", SYSTEM),

    CheckMeta("native_scan","Native Runtime Probe","Нативный runtime-зонд",
        "native: Z_a() + Z_b(/) combined","нативный: Z_a() + Z_b(/) объединённо",
        "Runs the bundled native probes (Z_a and Z_b) in one pass and reports any non-null finding. Multi-vector environment scan.",
        "Запускает встроенные нативные зонды (Z_a и Z_b) одним проходом и сообщает о любых срабатываниях. Мульти-векторное сканирование окружения.", OTHER),
    CheckMeta("cheat_artifacts","Suspicious Artifacts","Подозрительные артефакты",
        "files + packages + Android/data scan","скан файлов, пакетов и Android/data",
        "Probes known tamper/game-tooling artifacts: kernel-module loaders, injected-input kits, config bundles, tuner companion apps, plus their Android/data and obb directories.",
        "Проверяет известные артефакты вмешательства: загрузчики модулей ядра, инъекции ввода, конфиг-пакеты, тюнеры-компаньоны, а также их каталоги Android/data и obb.", OTHER),
)

val NOT_IMPLEMENTED_IDS = setOf<String>()

data class CheckResult(val id: String, val status: String, val detail: String, var foundItems: List<String> = emptyList())
data class CheckState(val meta: CheckMeta, val result: CheckResult? = null, val running: Boolean = false)

data class ScanResultState(
    val checks: List<CheckState> = emptyList(),
    val isScanning: Boolean = false,
    val isDone: Boolean = false,
    val progress: Float = 0f,
    val durationMillis: Long = 0L,
    val error: String? = null,
    val ignoreWarnMode: Boolean = false
) {
    val fails = checks.count { it.result?.status == "FAIL" }
    val warns = checks.count { it.result?.status == "WARN" }
    val passes = checks.count { it.result?.status == "PASS" }

    fun getOverallLabel(): String {
        val criticalFails = fails
        val criticalWarns = if (ignoreWarnMode) 0 else warns

        return when {
            criticalFails > 0 -> "ROOTED"
            criticalWarns > 0 -> "WARNING"
            ignoreWarnMode && warns > 0 -> "CLEAN (NO WARN MODE)"
            else -> "CLEAN"
        }
    }

    fun buildReportText(appVersion: String, deviceModel: String): String {
        val sb = StringBuilder()
        sb.appendLine("=== Femboy Root Detector Report ===")
        sb.appendLine("App: $appVersion")
        sb.appendLine("Device: $deviceModel")
        sb.appendLine()
        sb.appendLine("=== SUMMARY ===")
        sb.appendLine("Status: ${getOverallLabel()}")
        sb.appendLine("FAIL: $fails  WARN: $warns")
        sb.appendLine()

        fun cleanDetail(detail: String): String =
            detail.replace(Regex("""\s*\(\+\d+ more[^)]*\)"""), "")

        fun statusOrder(status: String?): Int = when (status) {
            "FAIL" -> 0
            "WARN" -> 1
            else -> 2
        }

        val relevant = checks.filter { it.result?.status in listOf("FAIL", "WARN") }

        CheckCategory.entries.forEach { category ->
            val items = relevant
                .filter { it.meta.category == category }
                .sortedWith(compareBy({ statusOrder(it.result?.status) }, { it.meta.titleEn }))
            if (items.isEmpty()) return@forEach

            sb.appendLine("=== ${category.labelEn} ===")
            for (cs in items) {
                val status = cs.result?.status ?: "SKIP"
                val detail = cleanDetail(cs.result?.detail.orEmpty())
                val found = cs.result?.foundItems.orEmpty()
                val parts = mutableListOf<String>()
                if (detail.isNotBlank()) parts.add(detail)
                val extra = found.filter { it.isNotBlank() && !detail.contains(it) }
                if (extra.isNotEmpty()) parts.add(extra.joinToString(" "))
                val line = if (parts.isEmpty()) {
                    "[$status] ${cs.meta.titleEn}"
                } else {
                    "[$status] ${cs.meta.titleEn}: ${parts.joinToString(" — ")}"
                }
                sb.appendLine(line)
            }
            sb.appendLine()
        }
        return sb.toString()
    }
}
