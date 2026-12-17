# Keep Go gomobile bindings
-keep class mobile.** { *; }
-keep class go.** { *; }

# Keep JNI native methods for ByeDPI
-keep class com.dotproxy.app.engine.ByeDpiNative {
    native <methods>;
}

# Keep Kotlinx Serialization models
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.dotproxy.app.data.**$$serializer { *; }
-keepclassmembers class com.dotproxy.app.data.** {
    *** Companion;
}
-keepclasseswithmembers class com.dotproxy.app.data.** {
    kotlinx.serialization.KSerializer serializer(...);
}
