// App entry point.

package by.sheerboy.femboydetector

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import by.sheerboy.femboydetector.ui.theme.DetectorApp
import by.sheerboy.femboydetector.util.CrashHandler

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Thread.setDefaultUncaughtExceptionHandler(
            CrashHandler(applicationContext, Thread.getDefaultUncaughtExceptionHandler())
        )

        enableEdgeToEdge()
        setContent { DetectorApp() }
    }
}
