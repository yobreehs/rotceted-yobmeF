// App build configuration: version numbering, env-only release signing, icon selection, and NDK/Compose setup.

import java.util.Properties
import java.text.SimpleDateFormat
import java.util.Date
import java.security.MessageDigest
import kotlin.random.Random

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.compose.compiler)
}

val versionPropsFile = file("version.properties")
val versionProps = Properties()
if (versionPropsFile.exists()) {
    versionPropsFile.inputStream().use { versionProps.load(it) }
} else {
    versionProps["major"] = "1"
    versionProps["minor"] = "0"
    versionProps["patch"] = "0"
}

var major = versionProps["major"]?.toString()?.toInt() ?: 1
var minor = versionProps["minor"]?.toString()?.toInt() ?: 0
var patch = versionProps["patch"]?.toString()?.toInt() ?: 0

val isReleaseBuilding = gradle.startParameter.taskNames.any {
    it.contains("assembleRelease") || it.contains("bundleRelease") || it.contains("installRelease")
}
if (isReleaseBuilding) {
    patch++
    if (patch > 9) {
        patch = 0
        minor++
    }
    if (minor > 9) {
        minor = 0
        major++
    }
    versionProps["major"] = major.toString()
    versionProps["minor"] = minor.toString()
    versionProps["patch"] = patch.toString()
    versionPropsFile.outputStream().use { versionProps.store(it, null) }
}

val computedVersionName = "$major.$minor.$patch"

val isDebugBuild = gradle.startParameter.taskNames.any {
    it.contains("assembleDebug") || it.contains("installDebug") || it.contains("bundleDebug")
}
val finalVersionName = if (isDebugBuild) "$computedVersionName-debug" else computedVersionName

val releaseKeystore = System.getenv("KS_PATH")
    ?.takeIf { it.isNotBlank() }
    ?.let { file(it) }
    ?: file("release.keystore")
val releaseStorePassword = System.getenv("KS_PW")
val releaseKeyAlias = System.getenv("KS_ALIAS")
val releaseKeyPassword = System.getenv("KS_KEY_PW")
val hasReleaseSigning = releaseKeystore.exists() &&
    !releaseStorePassword.isNullOrBlank() &&
    !releaseKeyAlias.isNullOrBlank() &&
    !releaseKeyPassword.isNullOrBlank()

if (!hasReleaseSigning) {
    logger.info("Release signing is not configured (keystore or KS_* env vars missing) — release APK will be unsigned.")
}

val generatedIconResDir = layout.buildDirectory.dir("generated/icon-res")

val iconPoolDir = file("icon_pool")
val versionPropsFile2 = file("version.properties")

val selectIconTask = tasks.register("selectRandomIcon") {
    outputs.dir(generatedIconResDir)
    val outDir = generatedIconResDir.map { it.asFile }
    doLast {
        val iconVariants = listOf("default", "shield", "hex")

        val props = Properties()
        if (versionPropsFile2.exists()) {
            versionPropsFile2.inputStream().use { props.load(it) }
        }
        val m = props["major"]?.toString()?.toIntOrNull() ?: 1
        val n = props["minor"]?.toString()?.toIntOrNull() ?: 0
        val p = props["patch"]?.toString()?.toIntOrNull() ?: 0
        val seed = m * 100 + n * 10 + p
        val variant = iconVariants[Random(seed.toLong()).nextInt(iconVariants.size)]

        val out = outDir.get()
        File(out, "drawable").mkdirs()

        File(iconPoolDir, "foreground_$variant.xml")
            .copyTo(File(out, "drawable/ic_launcher_foreground.xml"), overwrite = true)
        File(iconPoolDir, "mono_$variant.xml")
            .copyTo(File(out, "drawable/ic_launcher_monochrome.xml"), overwrite = true)

        logger.lifecycle("Selected launcher icon variant: $variant")
    }
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(selectIconTask)
}

android {
    namespace = "by.sheerboy.femboydetector"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "by.sheerboy.femboydetector"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = finalVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }
    androidResources {
        localeFilters += listOf("en", "ru")
    }
    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = releaseKeystore
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
        debug {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    sourceSets {
        getByName("main") {
            res.srcDirs(
                "src/main/res",
                "src/main/res-custom/foreground",
                "src/main/res-custom/loading",
                "src/main/res-custom/rooted",
                "src/main/res-custom/warn",
                generatedIconResDir.map { it.asFile }
            )
        }
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

android.applicationVariants.all {
    if (buildType.name == "release") {
        outputs.all {
            val output = this as com.android.build.gradle.internal.api.BaseVariantOutputImpl
            val dateStr = SimpleDateFormat("dd-MM-yyyy").format(Date())
            output.outputFileName = "Femboy-RootDetector-$dateStr-v$versionName.apk"
        }
    }
}

tasks.register("sha256ReleaseApk") {
    dependsOn("assembleRelease")
    doLast {
        val outDir = File(project.buildDir, "outputs/apk/release")
        val apk = outDir.listFiles { f -> f.extension == "apk" }?.firstOrNull()
            ?: throw GradleException("Release APK not found in $outDir")

        val digest = MessageDigest.getInstance("SHA-256")
        apk.inputStream().use { input ->
            val buffer = ByteArray(8192)
            var read: Int
            while (input.read(buffer).also { read = it } != -1) {
                digest.update(buffer, 0, read)
            }
        }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val shaFile = File(outDir, "${apk.name}.sha256")
        shaFile.writeText("$hash  ${apk.name}\n")
        println("SHA256: $hash")
        println("Saved to: ${shaFile.absolutePath}")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.datastore.preferences)
    
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.ui.test.junit4)
    debugImplementation(libs.androidx.ui.tooling)
    debugImplementation(libs.androidx.ui.test.manifest)
}

