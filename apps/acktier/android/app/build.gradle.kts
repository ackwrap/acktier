import java.io.File
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.process.ExecOperations
import javax.inject.Inject

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

abstract class BuildAckTierAndroidCore @Inject constructor(private val exec: ExecOperations) : DefaultTask() {
    @get:Internal abstract val repository: DirectoryProperty
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection
    @get:Input abstract val ndkPath: Property<String>
    @get:Input abstract val apiLevel: Property<Int>
    @get:Input abstract val platforms: ListProperty<String>
    @get:OutputDirectory abstract val libraries: DirectoryProperty

    @TaskAction
    fun buildCore() {
        val ndk = File(ndkPath.get())
        val toolchains = ndk.resolve("toolchains/llvm/prebuilt").listFiles().orEmpty()
        val clang = toolchains.asSequence()
            .flatMap { sequenceOf(it.resolve("bin/clang"), it.resolve("bin/clang.exe")) }
            .firstOrNull { it.isFile } ?: error("Android NDK clang was not found in $ndk")
        val targets = mapOf(
            "android-arm" to Triple("armeabi-v7a", "arm", "armv7a-linux-androideabi"),
            "android-arm64" to Triple("arm64-v8a", "arm64", "aarch64-linux-android"),
            "android-x86" to Triple("x86", "386", "i686-linux-android"),
            "android-x64" to Triple("x86_64", "amd64", "x86_64-linux-android"),
        )
        val selected = platforms.get().distinct().map {
            targets[it] ?: error("Unsupported AckTier Android target: $it")
        }
        val destination = libraries.get().asFile
        val libraryName = "libacktier_node.so"
        for ((abi, arch, triple) in selected) {
            val temporary = temporaryDir.resolve(abi).apply { mkdirs() }.resolve(libraryName)
            val compiler = clang.absolutePath.replace('\\', '/')
            exec.exec {
                workingDir(repository.get().asFile)
                commandLine("go", "build", "-buildmode=c-shared", "-trimpath", "-ldflags", "-s -w",
                    "-o", temporary.absolutePath, "./cmd/acktier-mobile")
                environment("GOOS", "android")
                environment("GOARCH", arch)
                environment("GOARM", "7")
                environment("CGO_ENABLED", "1")
                environment("CC", "\"$compiler\" --target=$triple${apiLevel.get()}")
                environment("CGO_LDFLAGS", "-Wl,-z,max-page-size=16384")
            }.assertNormalExitValue()
            temporary.copyTo(destination.resolve(abi).resolve(libraryName), overwrite = true)
        }
        for ((abi) in targets.values - selected.toSet()) {
            destination.resolve(abi).resolve(libraryName).delete()
        }
    }
}

android {
    namespace = "com.ackwrap.acktier_app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = providers.gradleProperty("ackTierNdkVersion").orElse(flutter.ndkVersion).get()

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "com.ackwrap.acktier_app"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        release {
            // TODO: Add your own signing config for the release build.
            // Signing with the debug keys for now, so `flutter run --release` works.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

androidComponents {
    val ndk = sdkComponents.ndkDirectory
    val root = layout.projectDirectory.dir("../../../..")
    val targetPlatforms = providers.gradleProperty("target-platform")
        .map { it.split(',') }.orElse(listOf("android-arm", "android-arm64", "android-x64"))
    onVariants { variant ->
        val core = tasks.register<BuildAckTierAndroidCore>(
            "build${variant.name.replaceFirstChar { it.uppercaseChar() }}AckTierCore",
        ) {
            repository.set(root)
            sources.from(fileTree(root.asFile) {
                include("go.mod", "go.sum", "cmd/acktier-mobile/**", "internal/**/*.go", "pkg/**/*.go", "third_party/**/*.go")
            })
            ndkPath.set(ndk.map { it.asFile.absolutePath })
            apiLevel.set(variant.minSdk.apiLevel)
            platforms.set(targetPlatforms)
            libraries.set(layout.buildDirectory.dir("generated/acktier-jni/${variant.name}"))
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(core, BuildAckTierAndroidCore::libraries)
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
