package com.biswas.houndgate

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.ViewModelProvider
import com.biswas.houndgate.ui.AuthScreen
import com.biswas.houndgate.ui.HoundGateViewModel
import com.biswas.houndgate.ui.HoundGateViewModelFactory
import com.biswas.houndgate.ui.MainAppShell
import com.biswas.houndgate.ui.PendingApprovalScreen
import com.biswas.houndgate.ui.PendingVoiceAction

private val HoundGateDarkColors = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF082F49),
    primaryContainer = Color(0xFF0C4A6E),
    onPrimaryContainer = Color(0xFFE0F2FE),
    background = Color(0xFF0F172A),
    onBackground = Color(0xFFF8FAFC),
    surface = Color(0xFF0F172A),
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFFCBD5E1),
    error = Color(0xFFF87171),
    errorContainer = Color(0xFF7F1D1D),
    onErrorContainer = Color(0xFFFEE2E2)
)

class MainActivity : ComponentActivity() {

    private lateinit var vm: HoundGateViewModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        vm = ViewModelProvider(this, HoundGateViewModelFactory(applicationContext))[HoundGateViewModel::class.java]
        handleLaunchIntent(intent)

        setContent {
            MaterialTheme(colorScheme = HoundGateDarkColors) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    val state = vm.uiState
                    when {
                        state.initializing -> {
                            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator()
                            }
                        }
                        state.user == null -> AuthScreen(vm)
                        !state.user.approved -> PendingApprovalScreen(vm)
                        else -> MainAppShell(vm)
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    private fun handleLaunchIntent(launchIntent: Intent?) {
        if (launchIntent == null) return

        val componentName = launchIntent.component?.className.orEmpty()
        val action = launchIntent.action.orEmpty()
        val deepHost = launchIntent.data?.host?.lowercase().orEmpty()
        val feature = launchIntent.getStringExtra("feature")?.lowercase().orEmpty()

        val voiceAction = when {
            componentName.endsWith("VoiceUnlockAlias") -> PendingVoiceAction.UNLOCK
            action == "com.biswas.houndgate.ACTION_VOICE_UNLOCK" -> PendingVoiceAction.UNLOCK
            action == "com.biswas.houndgate.ACTION_OPEN_LIVE" -> PendingVoiceAction.OPEN_LIVE
            deepHost == "unlock" || feature.contains("unlock") -> PendingVoiceAction.UNLOCK
            deepHost == "live" || feature.contains("live") || feature.contains("camera") -> PendingVoiceAction.OPEN_LIVE
            else -> PendingVoiceAction.NONE
        }

        if (voiceAction != PendingVoiceAction.NONE) {
            vm.queueVoiceAction(voiceAction)
            // Consume intent so rotating the screen does not re-trigger unlock
            launchIntent.action = Intent.ACTION_MAIN
            launchIntent.data = null
            launchIntent.removeExtra("feature")
            launchIntent.component = null
        }
    }
}
