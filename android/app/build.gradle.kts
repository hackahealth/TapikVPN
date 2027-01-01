plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.tapik.vpn"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "com.tapik.vpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 10
        versionName = "1.0.0"
        externalNativeBuild {
            ndkBuild {
                targets += "hev-socks5-tunnel"
            }
        }
    }

    signingConfigs {
        create("release") {
            val path = System.getenv("TAPIK_KEYSTORE")
            if (!path.isNullOrEmpty()) {
                storeFile = file(path)
                storePassword = System.getenv("TAPIK_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("TAPIK_KEY_ALIAS")
                keyPassword = System.getenv("TAPIK_KEY_PASSWORD")
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (System.getenv("TAPIK_KEYSTORE").isNullOrEmpty())
                signingConfigs.getByName("debug") else signingConfigs.getByName("release")
        }
    }

    externalNativeBuild {
        ndkBuild {
            path = file("src/main/jni/Android.mk")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
        freeCompilerArgs += "-Xskip-metadata-version-check"   // tor-android ships an empty Kotlin 2.2 module file
    }
    buildFeatures {
        viewBinding = false
        buildConfig = true
    }
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("com.wireguard.android:tunnel:1.0.20230706")
    implementation("info.guardianproject:tor-android:0.4.9.18.1") {
        exclude(group = "org.jetbrains.kotlin")   // plain Java; keep our own Kotlin stdlib
    }
    implementation("com.netzarchitekten:IPtProxy:5.10.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303") // exercise real profile JSON on JVM
}

// tor-android declares compileSdk 37.2 in its AAR metadata, which this Android Gradle plugin cannot express;
// its TorService only uses long-standing APIs, so the check is skipped.
tasks.matching { it.name.endsWith("AarMetadata") }.configureEach { enabled = false }
