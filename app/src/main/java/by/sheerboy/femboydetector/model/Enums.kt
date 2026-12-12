// Check status, theme and category enums.

package by.sheerboy.femboydetector.model

enum class CheckStatus { PASS, FAIL, WARN, SKIP }
enum class AppTheme { LIGHT, DARK, AMOLED, SYSTEM }
enum class ThemeType { LIGHT, DARK, AMOLED }

enum class CheckCategory(
    val labelEn: String,
    val labelRu: String,
    val descEn: String,
    val descRu: String,
) {
    SYSTEM(
        "System", "Система",
        "System integrity, build properties, SELinux and boot state.",
        "Целостность системы, свойства сборки, SELinux и состояние загрузки."
    ),
    MOUNT(
        "Mount", "Монтирование",
        "Mount namespaces, overlays and filesystem anomalies.",
        "Mount namespace, оверлеи и аномалии файловой системы."
    ),
    KERNEL(
        "Kernel", "Ядро",
        "Kernel identity, command line and KernelSU backdoors.",
        "Идентичность ядра, командная строка и бэкдоры KernelSU."
    ),
    TEE(
        "TEE | Keystore", "TEE | Keystore",
        "Hardware-backed key attestation, keystore hooks and CRL.",
        "Аппаратная аттестация ключей, хуки keystore и CRL."
    ),
    ZYGISK(
        "Zygisk | Hooks", "Zygisk | Хуки",
        "Zygisk, Xposed/LSPosed and runtime hook frameworks.",
        "Zygisk, Xposed/LSPosed и фреймворки хуков."
    ),
    ROOT(
        "Root | SU", "Root | SU",
        "Root binaries, manager paths and privilege artifacts.",
        "Root-бинари, пути менеджеров и артефакты привилегий."
    ),
    PROCESS(
        "Process", "Процессы",
        "Runtime process, file descriptor and environment inspection.",
        "Инспекция процессов, файловых дескрипторов и окружения."
    ),
    ENVIRONMENT(
        "Environment", "Окружение",
        "Emulator, virtualization and custom ROM signals.",
        "Эмулятор, виртуализация и кастомные прошивки."
    ),
    APPS(
        "Apps", "Приложения",
        "Installed packages and known risky tools.",
        "Установленные пакеты и известные рискованные инструменты."
    ),
    OTHER(
        "Other", "Прочее",
        "Miscellaneous multi-vector probes.",
        "Прочие мульти-векторные проверки."
    );
}
