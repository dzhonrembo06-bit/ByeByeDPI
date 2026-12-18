# Keep JNI methods
-keepclasseswithmembernames class * {
    native <methods>;
}

-keep,allowoptimization class io.github.romanvht.byedpi.activities.** { *; }
-keep,allowoptimization class io.github.romanvht.byedpi.services.** { *; }
-keep,allowoptimization class io.github.romanvht.byedpi.receiver.** { *; }

-keep class io.github.romanvht.byedpi.fragments.** {
    <init>();
}

-keep,allowoptimization class io.github.romanvht.byedpi.data.** {
    <fields>;
}

-keepattributes Signature
-keepattributes *Annotation*

-repackageclasses 'ru.romanvht'
-renamesourcefileattribute ''
-keepattributes SourceFile,InnerClasses,EnclosingMethod,Signature,RuntimeVisibleAnnotations,*Annotation*,*Parcelable*
-allowaccessmodification
-overloadaggressively
-optimizationpasses 5
-verbose
-dontusemixedcaseclassnames
-adaptclassstrings
-adaptresourcefilecontents **.xml,**.json
-adaptresourcefilenames **.xml,**.json
# Rust JNI bridges are resolved by exact class and method names.
-keep class io.github.romanvht.byedpi.services.RustTunnelBridge { *; }
-keep class io.github.romanvht.byedpi.services.RustProxyBridge { *; }

# Called by the Rust JNI site-checker using the interface method name.
-keep interface io.github.romanvht.byedpi.services.RustSiteCheckBridge$Callback { *; }
