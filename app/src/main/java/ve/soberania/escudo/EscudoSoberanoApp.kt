package ve.soberania.escudo

import android.app.Application
import ve.soberania.escudo.di.AppContainer

class EscudoSoberanoApp : Application() {

    val container: AppContainer by lazy {
        AppContainer(this)
    }
}
