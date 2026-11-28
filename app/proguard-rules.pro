# ============================================================
# BugTraceX - ProGuard / R8 Rules
# ============================================================

# ---- KEEP ALL APP CODE (prevent obfuscation breakage) ----
-keep class com.bugtracex.app.** { *; }
-keep class com.bugtracex.app.engine.** { *; }
-keep class com.bugtracex.app.adapter.** { *; }
-keep class com.bugtracex.app.model.** { *; }
-keep class com.bugtracex.app.service.** { *; }
-keep class com.bugtracex.app.util.** { *; }

# ---- KEEP ANDROID CORE CLASSES ----
-keep public class * extends android.app.Activity
-keep public class * extends android.app.Application
-keep public class * extends android.app.Service
-keep public class * extends android.content.BroadcastReceiver
-keep public class * extends android.content.ContentProvider
-keep public class * extends android.view.View { *** get*(); void set*(***); }

# ---- KEEP VIEWBINDING ----
-keep class * implements androidx.viewbinding.ViewBinding

# ---- KEEP MODEL / DATA CLASSES (Serializable) ----
-keep class * implements java.io.Serializable {
    *;
}
-keepclassmembers class * implements java.io.Serializable {
    static final long serialVersionUID;
    private static final java.io.ObjectStreamField[] serialPersistentFields;
    !static !transient <fields>;
    private void writeObject(java.io.ObjectOutputStream);
    private void readObject(java.io.ObjectInputStream);
    java.lang.Object writeReplace();
    java.lang.Object readResolve();
}

# ---- KEEP ENUMS ----
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}

# ---- OKHTTP + OKIO ----
-keep class okhttp3.** { *; }
-keep interface okhttp3.** { *; }
-keep class okio.** { *; }
-dontwarn okhttp3.internal.**
-dontwarn okio.**

# ---- COROUTINES ----
-keep class kotlinx.coroutines.** { *; }
-keepclassmembers class kotlinx.coroutines.** { *; }
-keep class kotlin.coroutines.** { *; }
-keep class kotlin.jvm.internal.** { *; }

# ---- CONCURRENCY / EXECUTORS ----
-keep class java.util.concurrent.** { *; }
-keep class java.util.concurrent.atomic.** { *; }

# ---- JSON (org.json) ----
-keep class org.json.** { *; }

# ---- RECYCLERVIEW ----
-keep class androidx.recyclerview.widget.** { *; }

# ---- SWIPE REFRESH ----
-keep class androidx.swiperefreshlayout.widget.** { *; }

# ---- LIFECYCLE ----
-keep class androidx.lifecycle.** { *; }
-keep class androidx.lifecycle.ViewModelProvider.** { *; }

# ---- KOTLIN REFLECTION ----
-keep class kotlin.reflect.** { *; }

# ---- KEEP ATTRIBUTES ----
-keepattributes *Annotation*, Signature, InnerClasses, EnclosingMethod
-keepattributes SourceFile, LineNumberTable

# ---- OPTIMIZATION (conservative) ----
-optimizationpasses 3
-dontusemixedcaseclassnames
-dontskipnonpubliclibraryclasses
-dontpreverify
-verbose
-optimizations !code/simplification/arithmetic,!field/*,!class/merging/*
