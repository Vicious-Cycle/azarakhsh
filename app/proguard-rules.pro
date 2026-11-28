# Keep Room database, entities, and DAOs
-keep class * extends androidx.room.RoomDatabase { *; }
-keep @androidx.room.Entity class * { *; }
-keep @androidx.room.Dao interface * { *; }
-dontwarn androidx.room.**

# Keep ViewModels (created via reflection by viewModel() factory)
-keep class * extends androidx.lifecycle.ViewModel {
    <init>(...);
}
-keep class * extends androidx.lifecycle.AndroidViewModel {
    <init>(android.app.Application, ...);
}
-keep class com.example.ui.viewmodel.** { *; }
-keep class com.example.data.model.** { *; }
-keep class com.example.core.AppContainer { *; }
-keep class com.example.core.AppController { *; }

# Keep Service, Activity, and FileProvider classes referenced in AndroidManifest
-keep public class com.example.service.ScriptVpnService { *; }
-keep public class com.example.MainActivity { *; }

# Keep OkHttp / Okio / Conscrypt
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn java.lang.invoke.**

# Keep MITM CertBuilder, DataStore, and Coroutines
-keep class com.example.core.mitm.** { *; }
-keep class com.example.data.local.** { *; }
-dontwarn kotlinx.coroutines.**
-dontwarn androidx.datastore.**
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Keep @JavascriptInterface methods (used by InAppBrowserScreen)
-keepattributes JavascriptInterface
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Keep all enum values()/valueOf() for Room & DataStore deserialization
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# Keep GAS / Crypto / Scripts / Network models safe from R8 Full Mode stripping
-keep class com.example.core.crypto.** { *; }
-keep class com.example.core.scripts.** { *; }
-keep class com.example.network.GasRelayResponse { *; }
-keep class com.example.network.GoTunProcessManager { *; }
-keep class com.example.network.LocalSocks5Server { *; }
-keep class com.example.network.SubscriptionManager { *; }
-keep class com.example.network.SubscriptionUserInfo { *; }
-keep class com.example.network.SubscriptionFetchResult { *; }

# Keep hev-socks5-tunnel JNI class and native methods
-keep class hev.htproxy.TProxyService { *; }
