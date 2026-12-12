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
        versionCode = 7
        versionName = "0.6.0"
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
}
