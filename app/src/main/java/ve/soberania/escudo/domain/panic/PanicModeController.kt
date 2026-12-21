package ve.soberania.escudo.domain.panic

import ve.soberania.escudo.domain.context.ContextManager
import ve.soberania.escudo.domain.model.SecurityProfile

class PanicModeController(
    private val contextManager: ContextManager,
    private val lockVault: () -> Unit
) {

    suspend fun activate(): SecurityProfile {
        contextManager.setProfile(SecurityProfile.TOTAL_ISOLATION)
        lockVault()
        return SecurityProfile.TOTAL_ISOLATION
    }
}
