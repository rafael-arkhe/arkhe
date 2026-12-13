# Regras ProGuard/R8 para builds Android de release do Arkhe (Tauri v2).
# Aplicadas durante o empacotamento `.apk` quando `minifyEnabled = true`
# estiver ativo no projeto Gradle gerado por `tauri android init`.

# Preservar ponte JNI e classes do runtime Tauri / Wry
-keep class app.tauri.** { *; }
-keep class org.arkhe_os.arkhe.** { *; }
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# Preservar métodos nativos carregados via JNI (libarkhe_ui_app_lib.so)
-keepclasseswithmembernames class * {
    native <methods>;
}

# Manter metadados úteis de diagnóstico em pilha
-keepattributes SourceFile,LineNumberTable
