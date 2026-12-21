# Reglas R8 / ProGuard para Escudo Soberano (Release)

-keepattributes SourceFile,LineNumberTable,*Annotation*
-renamesourcefileattribute SourceFile

# Kotlin Serialization (Navigation Compose routes y serializacion segura en boveda)
-keepattributes *Annotation*,InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class ve.soberania.escudo.ui.navigation.**$$serializer { *; }
-keepclassmembers class ve.soberania.escudo.ui.navigation.** {
    *** Companion;
}
-keepclasseswithmembers class ve.soberania.escudo.ui.navigation.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class ve.soberania.escudo.security.vault.**$$serializer { *; }
-keepclassmembers class ve.soberania.escudo.security.vault.** {
    *** Companion;
}

# Room Database & Entidades locales
-keep class * extends androidx.room.RoomDatabase
-dontwarn androidx.room.paging.**
-keepclassmembers class * extends androidx.room.RoomDatabase {
    public <init>();
}
-keep class ve.soberania.escudo.data.local.** { *; }

# DataStore Preferences
-keepclassmembers class * extends androidx.datastore.preferences.protobuf.GeneratedMessageLite {
    <fields>;
}

# AndroidX Biometric
-keep class androidx.biometric.** { *; }
-dontwarn androidx.biometric.**

# WorkManager (ClipboardClearWorker)
-keep class ve.soberania.escudo.security.vault.ClipboardClearWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
-keep class * extends androidx.work.Worker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# Servicio VPN, arranque y Application
-keep class ve.soberania.escudo.service.VpnFirewallService { *; }
-keep class ve.soberania.escudo.service.BootCompletedReceiver { *; }
-keep class ve.soberania.escudo.service.EscudoTileService { *; }
-keep class ve.soberania.escudo.service.PackageAddedReceiver { *; }
-keep class ve.soberania.escudo.service.ScamNotificationListenerService { *; }
-keep class ve.soberania.escudo.EscudoSoberanoApp { *; }

# Jetpack Compose & ViewModels
-keepclassmembers class * extends androidx.lifecycle.ViewModel {
    <init>(...);
}
-keepclassmembers class * implements androidx.lifecycle.ViewModelProvider$Factory {
    <init>(...);
}
