import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        keystorePropsFile.inputStream().use { load(it) }
    }
}

val privatePropsFile = rootProject.file("local_private.properties")
val privateProps = Properties().apply {
    if (privatePropsFile.exists()) {
        privatePropsFile.inputStream().use { load(it) }
    }
}

fun privateCfg(propKey: String, envKey: String, defaultVal: String = ""): String {
    val raw = privateProps.getProperty(propKey)?.takeIf { it.isNotBlank() }
        ?: System.getenv(envKey)?.takeIf { it.isNotBlank() }
        ?: defaultVal
    return "\"" + raw.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
}

android {
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            isUniversalApk = true
        }
    }
    namespace = "com.example.vpnclient"
    compileSdk = 34
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "com.example.vpnclient"
        minSdk = 26
        targetSdk = 34
        versionCode = 21
        versionName = "1.1.2"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        buildConfigField("String", "KPC_UPDATE_URL", privateCfg("kpc.update.url", "KPC_UPDATE_URL"))
        buildConfigField("String", "KPC_VIP_MIRROR_1", privateCfg("kpc.vip.mirror1", "KPC_VIP_MIRROR_1"))
        buildConfigField("String", "KPC_VIP_MIRROR_2", privateCfg("kpc.vip.mirror2", "KPC_VIP_MIRROR_2"))
        buildConfigField("String", "KPC_PUSH_MIRROR_1", privateCfg("kpc.push.mirror1", "KPC_PUSH_MIRROR_1"))
        buildConfigField("String", "KPC_PUSH_MIRROR_2", privateCfg("kpc.push.mirror2", "KPC_PUSH_MIRROR_2"))
        buildConfigField("String", "KPC_VIP_MASTER_SALT", privateCfg("kpc.vip.masterSalt", "KPC_VIP_MASTER_SALT"))
        buildConfigField(
            "String",
            "KPC_SUPPORT_URL",
            privateCfg("kpc.support.url", "KPC_SUPPORT_URL", "https://github.com/KeepC-Pro/KeepConnect-Pro/issues")
        )
    }

    signingConfigs {
        if (keystorePropsFile.exists() && keystoreProps.getProperty("storeFile") != null) {
            create("release") {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            if (signingConfigs.findByName("release") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        release {
            if (signingConfigs.findByName("release") != null) {
                signingConfig = signingConfigs.getByName("release")
            }
            isMinifyEnabled = false
            isShrinkResources = false
        }
        create("fdroid") {
            initWith(getByName("release"))
            matchingFallbacks += listOf("release")
            // F-Droid compliant build: self-updater disabled, zero GMS/Play dependencies
            buildConfigField("String", "KPC_UPDATE_URL", "\"\"")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("com.github.mwiede:jsch:2.28.8")
    implementation(files("libs/LibXrayClasses.jar"))

    // Compose
    implementation(platform("androidx.compose:compose-bom:2024.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.5")


    // Security & EncryptedSharedPreferences
    implementation("androidx.security:security-crypto:1.1.0-alpha06")

    // OkHttp & DoH (DnsOverHttps)
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-dnsoverhttps:4.12.0")

    // Coroutines
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
}