# --- KeepConnect Pro Native, Core & Release Rules ---
-keep class libv2ray.** { *; }
-dontwarn libv2ray.**
-keep class go.** { *; }
-dontwarn go.**
-keep class com.jcraft.jsch.** { *; }
-dontwarn com.jcraft.jsch.**
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.crypto.tink.**
-keep class com.example.vpnclient.service.** { *; }
-keep class com.example.vpnclient.core.** { *; }
-keep class com.example.vpnclient.parser.** { *; }
-keep class com.example.vpnclient.utils.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Optional / Desktop-only references inside JSch, OkHttp, Tink, Libbox
-dontwarn org.ietf.jgss.**
-dontwarn javax.security.auth.kerberos.**
-dontwarn javax.naming.**
-dontwarn javax.annotation.**
-dontwarn java.lang.management.**
-dontwarn java.awt.**
-dontwarn com.jcraft.jzlib.**
-dontwarn com.sun.jna.**
-dontwarn org.newsclub.**
-dontwarn org.bouncycastle.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**
-dontwarn org.slf4j.**
-dontwarn org.apache.**
-dontwarn net.i2p.crypto.**
-dontwarn io.nekohasekai.libbox.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn kotlin.jvm.internal.**

# --- Auto-imported from R8 missing_rules.txt ---
# Please add these rules to your existing keep rules in order to suppress warnings.
# This is generated automatically by the Android Gradle plugin.
-dontwarn com.google.errorprone.annotations.CanIgnoreReturnValue
-dontwarn com.google.errorprone.annotations.CheckReturnValue
-dontwarn com.google.errorprone.annotations.Immutable
-dontwarn com.google.errorprone.annotations.RestrictedApi
