package ve.soberania.escudo.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import ve.soberania.escudo.domain.qr.QrSafetyResult
import ve.soberania.escudo.domain.qr.QrVerdict
import ve.soberania.escudo.security.QrFrameDecoder
import ve.soberania.escudo.security.UserAppListing
import ve.soberania.escudo.ui.theme.AmberWarning
import ve.soberania.escudo.ui.theme.CriticalRed
import ve.soberania.escudo.ui.theme.CyberCyan
import ve.soberania.escudo.ui.theme.EscudoMonoTypography
import java.util.concurrent.Executors

@Composable
fun SignatureImportCard(
    signatureCount: Int,
    onImport: (Uri) -> Unit
) {
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onImport(uri)
    }
    TacticalSectionCard(title = "FIRMAS SHA-256 OFFLINE") {
        Text(
            text = "La tabla local tiene $signatureCount firmas. Puedes importar una lista actualizada sin Internet: una línea por hash, formato sha256|familia|nombre.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = { picker.launch(arrayOf("text/*", "*/*")) },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Importar lista de firmas")
        }
    }
}

@Composable
fun NotificationShieldCard() {
    val context = LocalContext.current
    TacticalSectionCard(title = "ESCUDO ANTIESTAFAS 24/7") {
        Text(
            text = "Paso 1. Privacidad: el teléfono lee la notificación, puntúa el riesgo y no guarda el texto del mensaje. Nada sale del dispositivo.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = "Paso 2. Activa el acceso a notificaciones. Si instalaste el APK fuera de Play Store en Android 13 o superior, abre la ficha de la app y elige Permitir ajustes restringidos.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = {
                context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            },
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_notification_listener_button")
        ) {
            Text("Abrir acceso a notificaciones")
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = {
                val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = Uri.fromParts("package", context.packageName, null)
                }
                context.startActivity(intent)
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Abrir ficha de la app")
        }
    }
}

@Composable
fun SafeQrScannerCard(
    payload: String,
    result: QrSafetyResult?,
    onPayloadChanged: (String) -> Unit,
    onEvaluate: () -> Unit,
    onScanned: (String) -> Unit
) {
    val context = LocalContext.current
    var cameraGranted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> cameraGranted = granted }

    TacticalSectionCard(title = "ESCÁNER QR SEGURO") {
        Text(
            text = "Lee el QR en el teléfono, muestra la URL real y nunca la abre sola. Primero ves el veredicto; tú decides si abrir.",
            style = MaterialTheme.typography.bodyMedium
        )
        Spacer(modifier = Modifier.height(8.dp))
        if (cameraGranted) {
            QrCameraPreview(onScanned = onScanned)
        } else {
            Button(
                onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Permitir cámara para leer QR")
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedTextField(
            value = payload,
            onValueChange = onPayloadChanged,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_qr_payload_input"),
            label = { Text("O pega el contenido del QR") }
        )
        Spacer(modifier = Modifier.height(8.dp))
        Button(
            onClick = onEvaluate,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("escudo_qr_evaluate_button")
        ) {
            Text("Evaluar QR")
        }
        result?.let { verdict ->
            Spacer(modifier = Modifier.height(8.dp))
            val color = when (verdict.verdict) {
                QrVerdict.SAFE -> CyberCyan
                QrVerdict.SUSPICIOUS -> AmberWarning
                QrVerdict.DANGER -> CriticalRed
            }
            val label = when (verdict.verdict) {
                QrVerdict.SAFE -> "Seguro"
                QrVerdict.SUSPICIOUS -> "Sospechoso"
                QrVerdict.DANGER -> "Peligro"
            }
            Text("Veredicto: $label · ${verdict.score}/100", color = color)
            Text(
                text = verdict.destinationUrl ?: "El QR no contiene una URL.",
                style = EscudoMonoTypography.logSmall
            )
            verdict.reasons.forEach { reason ->
                Text(reason, style = MaterialTheme.typography.bodySmall)
            }
            if (!verdict.destinationUrl.isNullOrBlank() && verdict.verdict != QrVerdict.DANGER) {
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(verdict.destinationUrl))
                        context.startActivity(intent)
                    }
                ) {
                    Text("Abrir solo si confirmo")
                }
            }
        }
    }
}

@Composable
private fun QrCameraPreview(onScanned: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    DisposableEffect(Unit) {
        onDispose { executor.shutdown() }
    }
    AndroidView(
        modifier = Modifier
            .fillMaxWidth()
            .height(220.dp),
        factory = { ctx ->
            PreviewView(ctx).also { previewView ->
                val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
                cameraProviderFuture.addListener({
                    val cameraProvider = cameraProviderFuture.get()
                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    analysis.setAnalyzer(executor) { image ->
                        val plane = image.planes.firstOrNull()
                        if (plane != null) {
                            val buffer = plane.buffer
                            val bytes = ByteArray(buffer.remaining())
                            buffer.get(bytes)
                            val decoded = QrFrameDecoder.decodeLuminance(
                                data = bytes,
                                width = image.width,
                                height = image.height,
                                rowStride = plane.rowStride
                            )
                            if (!decoded.isNullOrBlank()) {
                                previewView.post { onScanned(decoded) }
                            }
                        }
                        image.close()
                    }
                    runCatching {
                        cameraProvider.unbindAll()
                        cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                    }
                }, ContextCompat.getMainExecutor(ctx))
            }
        }
    )
}

@Composable
fun PerAppFirewallCard(
    apps: List<UserAppListing>,
    blocked: Set<String>,
    query: String,
    firewallActive: Boolean,
    onQueryChanged: (String) -> Unit,
    onRefresh: () -> Unit,
    onToggle: (String, Boolean) -> Unit
) {
    TacticalSectionCard(title = "CORTAFUEGOS POR APP") {
        Text(
            text = "Corta Internet a una app sospechosa con un toque. Activa primero la protección VPN. Las apps bloqueadas entran al túnel local y su tráfico se descarta; las demás siguen navegando.",
            style = MaterialTheme.typography.bodyMedium
        )
        if (!firewallActive) {
            Spacer(modifier = Modifier.height(6.dp))
            Text("Activa la protección para que el corte de Internet tenga efecto.", color = AmberWarning)
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(onClick = onRefresh, modifier = Modifier.fillMaxWidth()) {
            Text("Cargar apps de usuario")
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedTextField(
            value = query,
            onValueChange = onQueryChanged,
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Buscar app") },
            singleLine = true
        )
        val filtered = apps.filter {
            query.isBlank() ||
                it.appLabel.contains(query, ignoreCase = true) ||
                it.packageName.contains(query, ignoreCase = true)
        }
        filtered.take(40).forEach { app ->
            Spacer(modifier = Modifier.height(8.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                shape = MaterialTheme.shapes.small
            ) {
                Row(
                    modifier = Modifier.padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(app.appLabel)
                        Text(app.packageName, style = EscudoMonoTypography.logSmall)
                    }
                    Switch(
                        checked = app.packageName in blocked,
                        onCheckedChange = { onToggle(app.packageName, it) }
                    )
                }
            }
        }
    }
}
