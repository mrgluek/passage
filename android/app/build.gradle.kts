plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing comes from the environment (CI secrets). Without it,
// release APKs stay unsigned: a debug-signed "release" could not be updated
// by real releases, which use another key.
val releaseKeystore: String? = System.getenv("PASSAGE_KEYSTORE")

val x86Only = project.findProperty("passageAbi") == "x86_64"

android {
    namespace = "info.gluek.passage"
    compileSdk = 36

    defaultConfig {
        applicationId = "info.gluek.passage"
        minSdk = 24
        targetSdk = 36
        versionCode = 48
        versionName = "0.9.23"
    }

    // Default run: one APK per ABI plus a universal one, all arm. With
    // -PpassageAbi=x86_64: only the x86_64 APK, from its own library
    // directory, so the universal APK never carries x86_64 code.
    splits {
        abi {
            isEnable = true
            reset()
            if (x86Only) {
                include("x86_64")
                isUniversalApk = false
            } else {
                include("arm64-v8a", "armeabi-v7a")
                isUniversalApk = true
            }
        }
    }

    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = file(releaseKeystore)
                storeType = "pkcs12"
                storePassword = System.getenv("PASSAGE_KEYSTORE_PASS")
                keyAlias = System.getenv("PASSAGE_KEY_ALIAS")
                keyPassword = System.getenv("PASSAGE_KEYSTORE_PASS")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging { jniLibs.useLegacyPackaging = true }

    // libpassage.so, built from core/cmd/libpassage.
    sourceSets.getByName("main").jniLibs.srcDir(if (x86Only) "src/main/nativeLibsX86" else "src/main/nativeLibs")
}

// versionCode * 10 + ABI digit, so a phone always gets the APK for its ABI
// as the newer one: universal 0, armeabi-v7a 1, arm64-v8a 2, x86_64 3.
val abiDigit = mapOf("armeabi-v7a" to 1, "arm64-v8a" to 2, "x86_64" to 3)
androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters.find {
                it.filterType == com.android.build.api.variant.FilterConfiguration.FilterType.ABI
            }?.identifier
            output.versionCode.set((output.versionCode.orNull ?: 1) * 10 + (abiDigit[abi] ?: 0))
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
