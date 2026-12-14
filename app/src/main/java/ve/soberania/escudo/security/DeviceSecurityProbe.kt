package ve.soberania.escudo.security

import android.content.Context
import androidx.biometric.BiometricManager
import java.security.KeyStore

data class HardwareSecurityCapabilities(
    val isBiometricStrongAvailable: Boolean,
    val isAndroidKeystoreAvailable: Boolean
)

class DeviceSecurityProbe(private val context: Context) {

    fun inspectCapabilities(): HardwareSecurityCapabilities {
        val biometricManager = BiometricManager.from(context)
        val biometricStatus = biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        )
        val biometricReady = biometricStatus == BiometricManager.BIOMETRIC_SUCCESS

        val keystoreReady = runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER)
            keyStore.load(null)
            true
        }.getOrDefault(false)

        return HardwareSecurityCapabilities(
            isBiometricStrongAvailable = biometricReady,
            isAndroidKeystoreAvailable = keystoreReady
        )
    }

    private companion object {
        const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
    }
}
