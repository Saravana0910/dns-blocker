# Keep VPN service entry point and Android components
-keep class com.example.dnsblocker.AdBlockVpnService { *; }
-keep class com.example.dnsblocker.MainActivity { *; }

# Keep DataStore protobuf/preferences internals safe under R8
-keepattributes *Annotation*
-dontwarn androidx.datastore.**

# Strip verbose debug logs in release builds for minimal runtime overhead
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}
