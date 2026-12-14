package ve.soberania.escudo.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.preferencesOf
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

private val KEY_ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed_v1")

private val Context.onboardingDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "escudo_onboarding_prefs",
    corruptionHandler = ReplaceFileCorruptionHandler {
        preferencesOf(KEY_ONBOARDING_COMPLETED to false)
    }
)

class OnboardingPreferences(
    context: Context,
    private val dataStore: DataStore<Preferences> = context.applicationContext.onboardingDataStore
) {

    val isOnboardingCompleted: Flow<Boolean> = dataStore.data
        .map { prefs -> prefs[KEY_ONBOARDING_COMPLETED] ?: false }
        .catch { emit(false) }

    suspend fun setOnboardingCompleted(completed: Boolean) {
        withContext(Dispatchers.IO) {
            dataStore.edit { prefs ->
                prefs[KEY_ONBOARDING_COMPLETED] = completed
            }
        }
    }
}
