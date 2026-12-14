package ve.soberania.escudo.domain.report

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.provider.Settings
import androidx.core.content.FileProvider
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.SecurityProfile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class AuditReportData(
    val generatedAtEpochMs: Long,
    val activeProfile: SecurityProfile,
    val totalQueriesAnalyzed: Int,
    val allowedQueries: Int,
    val blockedQueries: Int,
    val blacklistDomainCount: Int,
    val whitelistDomainCount: Int,
    val heuristicEventsCount: Int,
    val blockedByProfile: Map<SecurityProfile, Int>,
    val blockedByVector: Map<String, Int>,
    val blockedIncidents: List<DnsLogEntity>,
    val networkStatusLabel: String = "Sin conexión de red / Modo Avión",
    val firewallActive: Boolean = false
)

data class AuditPdfGenerationResult(
    val pageCount: Int,
    val sha256Hex: String,
    val byteCount: Int
)

internal data class AuditPagePlan(
    val pageNumber: Int,
    val includeExecutiveSummary: Boolean,
    val incidents: List<DnsLogEntity>,
    val includeClosingIntegrityNote: Boolean
)

internal interface PdfDocumentWriter {
    fun beginPage(width: Int, height: Int, pageNumber: Int): Canvas
    fun endPage()
    fun writeOutput(outputStream: OutputStream)
    fun closeDocument()
}

private class AndroidPdfDocumentWriter : PdfDocumentWriter {
    private val document = PdfDocument()
    private var activePage: PdfDocument.Page? = null

    override fun beginPage(width: Int, height: Int, pageNumber: Int): Canvas {
        val pageInfo = PdfDocument.PageInfo.Builder(width, height, pageNumber).create()
        val page = document.startPage(pageInfo)
        activePage = page
        return page.canvas
    }

    override fun endPage() {
        val page = activePage ?: return
        document.finishPage(page)
        activePage = null
    }

    override fun writeOutput(outputStream: OutputStream) {
        document.writeTo(outputStream)
    }

    override fun closeDocument() {
        document.close()
    }
}

class AuditPdfGenerator internal constructor(
    context: Context,
    private val writerFactory: () -> PdfDocumentWriter
) {

    constructor(context: Context) : this(context, { AndroidPdfDocumentWriter() })

    private val appContext = context.applicationContext

    fun exportToUri(uri: Uri, data: AuditReportData): Result<AuditPdfGenerationResult> = runCatching {
        val outputStream = appContext.contentResolver.openOutputStream(uri)
            ?: throw IllegalStateException("No se pudo abrir el archivo de destino para el PDF.")
        outputStream.use { stream ->
            generatePdfToStream(data, stream)
        }
    }

    fun generateShareablePdfUri(data: AuditReportData): Result<Pair<Uri, AuditPdfGenerationResult>> =
        runCatching {
            val reportsDir = getReportsCacheDir()
            clearCachedReports()
            val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
                .format(Date(data.generatedAtEpochMs))
            val pdfFile = File(reportsDir, "escudo_auditoria_$timestamp.pdf")
            val result = FileOutputStream(pdfFile).use { stream ->
                generatePdfToStream(data, stream)
            }
            val contentUri = FileProvider.getUriForFile(
                appContext,
                "${appContext.packageName}.fileprovider",
                pdfFile
            )
            contentUri to result
        }

    fun clearCachedReports() {
        runCatching {
            val reportsDir = File(appContext.cacheDir, REPORTS_DIR_NAME)
            if (reportsDir.exists()) {
                reportsDir.listFiles()?.forEach { file ->
                    if (file.isFile) {
                        file.delete()
                    }
                }
            }
        }
    }

    private fun getReportsCacheDir(): File {
        return File(appContext.cacheDir, REPORTS_DIR_NAME).apply {
            if (!exists()) mkdirs()
        }
    }

    fun generatePdfToStream(
        data: AuditReportData,
        outputStream: OutputStream
    ): AuditPdfGenerationResult {
        // Garantiza orden estrictamente cronológico ascendente (más antiguo -> más reciente)
        val sortedIncidents = data.blockedIncidents.sortedWith(
            compareBy<DnsLogEntity> { it.timestampEpochMs }.thenBy { it.id }
        )
        val normalizedData = data.copy(blockedIncidents = sortedIncidents)
        val pages = buildPaginationPlan(normalizedData)
        val totalPages = pages.size

        val pdfBuffer = ByteArrayOutputStream()
        val writer = writerFactory()
        try {
            pages.forEach { pagePlan ->
                val canvas = writer.beginPage(A4_WIDTH_PT, A4_HEIGHT_PT, pagePlan.pageNumber)
                drawPage(
                    canvas = canvas,
                    data = normalizedData,
                    plan = pagePlan,
                    totalPages = totalPages
                )
                writer.endPage()
            }
            writer.writeOutput(pdfBuffer)
        } finally {
            writer.closeDocument()
        }

        // El hash SHA-256 se calcula exactamente sobre los bytes finales del archivo PDF exportado
        val pdfBytes = pdfBuffer.toByteArray()
        val sha256Hex = sha256Hex(pdfBytes)

        outputStream.write(pdfBytes)
        outputStream.flush()

        return AuditPdfGenerationResult(
            pageCount = totalPages,
            sha256Hex = sha256Hex,
            byteCount = pdfBytes.size
        )
    }

    private fun drawPage(
        canvas: Canvas,
        data: AuditReportData,
        plan: AuditPagePlan,
        totalPages: Int
    ) {
        val bgPaint = Paint().apply { color = Color.WHITE }
        canvas.drawRect(0f, 0f, A4_WIDTH_PT.toFloat(), A4_HEIGHT_PT.toFloat(), bgPaint)

        val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_HEADER_BG
            textSize = 13.5f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val subtitlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_MUTED_TEXT
            textSize = 8.5f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL)
        }
        val sectionTitlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_ACCENT_DARK
            textSize = 9.8f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_DARK_TEXT
            textSize = 8.5f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL)
        }
        val bodyBoldPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_DARK_TEXT
            textSize = 8.5f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val monoPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = COLOR_DARK_TEXT
            textSize = 7.6f
            typeface = Typeface.MONOSPACE
        }
        val linePaint = Paint().apply {
            color = COLOR_BORDER
            strokeWidth = 0.8f
        }
        val headerBandPaint = Paint().apply {
            color = COLOR_HEADER_BG
        }
        val whiteHeaderText = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 11.5f
            typeface = Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD)
        }
        val whiteSubText = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.rgb(185, 224, 240)
            textSize = 7.8f
            typeface = Typeface.MONOSPACE
        }

        var cursorY = MARGIN_PT
        val dateFormat = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US)

        if (plan.includeExecutiveSummary) {
            // Encabezado técnico objetivo basado en hechos verificables del entorno
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + 50f, headerBandPaint)
            canvas.drawText(
                REPORT_TITLE,
                MARGIN_PT + 12f,
                cursorY + 21f,
                whiteHeaderText
            )
            canvas.drawText(
                REPORT_SUBTITLE,
                MARGIN_PT + 12f,
                cursorY + 37f,
                whiteSubText
            )
            cursorY += 62f

            // Caja de metadatos verificables en tiempo real
            val boxPaint = Paint().apply { color = COLOR_SURFACE_LIGHT }
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + 56f, boxPaint)
            canvas.drawLine(MARGIN_PT, cursorY, RIGHT_X, cursorY, linePaint)
            canvas.drawLine(MARGIN_PT, cursorY + 56f, RIGHT_X, cursorY + 56f, linePaint)

            canvas.drawText(
                "Fecha de emisión: ${dateFormat.format(Date(data.generatedAtEpochMs))}",
                MARGIN_PT + 10f,
                cursorY + 16f,
                bodyPaint
            )
            canvas.drawText(
                "Perfil activo: ${data.activeProfile.displayName} (${data.activeProfile.codeName})",
                MARGIN_PT + 265f,
                cursorY + 16f,
                bodyBoldPaint
            )
            canvas.drawText(
                "Conectividad al emitir: ${data.networkStatusLabel}",
                MARGIN_PT + 10f,
                cursorY + 33f,
                bodyPaint
            )
            canvas.drawText(
                "Cortafuegos VPN: ${if (data.firewallActive) "Activo" else "En espera"}",
                MARGIN_PT + 265f,
                cursorY + 33f,
                bodyPaint
            )
            canvas.drawText(
                "Dominios en Lista Negra: ${data.blacklistDomainCount}  •  Dominios en Lista Blanca: ${data.whitelistDomainCount}",
                MARGIN_PT + 10f,
                cursorY + 48f,
                bodyPaint
            )
            cursorY += 72f

            // 1. Resumen ejecutivo (paridad exacta con AuditoriaScreen: BLOCKED + ALLOWED)
            canvas.drawText("1. RESUMEN EJECUTIVO DE AUDITORÍA", MARGIN_PT, cursorY, sectionTitlePaint)
            cursorY += 14f
            canvas.drawLine(MARGIN_PT, cursorY, RIGHT_X, cursorY, linePaint)
            cursorY += 14f

            canvas.drawText("Consultas DNS analizadas:", MARGIN_PT, cursorY, bodyPaint)
            canvas.drawText(data.totalQueriesAnalyzed.toString(), MARGIN_PT + 165f, cursorY, bodyBoldPaint)
            canvas.drawText("Amenazas DNS bloqueadas:", MARGIN_PT + 260f, cursorY, bodyPaint)
            canvas.drawText(data.blockedQueries.toString(), MARGIN_PT + 415f, cursorY, bodyBoldPaint)
            cursorY += 15f

            canvas.drawText("Consultas DNS permitidas:", MARGIN_PT, cursorY, bodyPaint)
            canvas.drawText(data.allowedQueries.toString(), MARGIN_PT + 165f, cursorY, bodyBoldPaint)
            canvas.drawText("Alertas heurísticas locales:", MARGIN_PT + 260f, cursorY, bodyPaint)
            canvas.drawText(data.heuristicEventsCount.toString(), MARGIN_PT + 415f, cursorY, bodyBoldPaint)
            cursorY += 22f

            // 2. Desglose por perfil y vector
            canvas.drawText("2. DESGLOSE POR PERFIL OPERATIVO Y VECTOR DE AMENAZA", MARGIN_PT, cursorY, sectionTitlePaint)
            cursorY += 14f
            canvas.drawLine(MARGIN_PT, cursorY, RIGHT_X, cursorY, linePaint)
            cursorY += 14f

            canvas.drawText("Por Perfil Activo:", MARGIN_PT, cursorY, bodyBoldPaint)
            canvas.drawText("Por Vector de Amenaza:", MARGIN_PT + 260f, cursorY, bodyBoldPaint)
            cursorY += 14f

            val profileEntries = SecurityProfile.entries.map { profile ->
                "${profile.displayName}: ${data.blockedByProfile[profile] ?: 0}"
            }
            val vectorOrder = listOf(
                DnsLogEntity.CATEGORY_PHISHING_MALWARE to "Phishing / Malware",
                DnsLogEntity.CATEGORY_TRACKER to "Rastreadores",
                DnsLogEntity.CATEGORY_TOTAL_ISOLATION to "Aislamiento Total",
                DnsLogEntity.CATEGORY_PUBLIC_TRANSIT to "Red Pública",
                DnsLogEntity.CATEGORY_BLACKLIST to "Lista Negra"
            )
            val vectorEntries = vectorOrder.map { (key, label) ->
                "$label: ${data.blockedByVector[key] ?: 0}"
            }

            val breakdownRows = maxOf(profileEntries.size, vectorEntries.size)
            for (i in 0 until breakdownRows) {
                if (i < profileEntries.size) {
                    canvas.drawText("• ${profileEntries[i]}", MARGIN_PT + 8f, cursorY, bodyPaint)
                }
                if (i < vectorEntries.size) {
                    canvas.drawText("• ${vectorEntries[i]}", MARGIN_PT + 268f, cursorY, bodyPaint)
                }
                cursorY += 13f
            }
            cursorY += 12f

            val totalRegisteredBlocked = maxOf(data.blockedQueries, data.blockedIncidents.size)
            val section3Header = if (totalRegisteredBlocked > data.blockedIncidents.size) {
                "3. BITÁCORA CRONOLÓGICA (Últimos ${data.blockedIncidents.size} de $totalRegisteredBlocked eventos • orden ascendente)"
            } else {
                "3. BITÁCORA CRONOLÓGICA DE INCIDENTES BLOQUEADOS (${data.blockedIncidents.size} • orden ascendente)"
            }
            canvas.drawText(section3Header, MARGIN_PT, cursorY, sectionTitlePaint)
            cursorY += 14f
        } else {
            canvas.drawText(
                "$REPORT_TITLE (CONTINUACIÓN)",
                MARGIN_PT,
                cursorY + 12f,
                titlePaint
            )
            canvas.drawText(
                "Bitácora cronológica de incidentes bloqueados (orden ascendente)",
                MARGIN_PT,
                cursorY + 25f,
                subtitlePaint
            )
            cursorY += 38f
        }

        if (plan.incidents.isNotEmpty() || plan.includeExecutiveSummary) {
            val tableHeaderBg = Paint().apply { color = COLOR_TABLE_HEADER_BG }
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + TABLE_HEADER_HEIGHT_PT, tableHeaderBg)
            canvas.drawText("FECHA / HORA", COL_TIME_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("DOMINIO INTERCEPTADO", COL_DOMAIN_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("PERFIL", COL_PROFILE_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("VECTOR / ACCIÓN", COL_ACTION_X, cursorY + 13f, bodyBoldPaint)
            cursorY += TABLE_HEADER_HEIGHT_PT + 4f

            if (plan.incidents.isEmpty()) {
                canvas.drawText(
                    "Sin incidentes DNS bloqueados registrados hasta la fecha de emisión.",
                    MARGIN_PT + 6f,
                    cursorY + 12f,
                    bodyPaint
                )
                cursorY += 24f
            } else {
                plan.incidents.forEachIndexed { index, incident ->
                    if (index % 2 == 1) {
                        val zebraPaint = Paint().apply { color = COLOR_ZEBRA_ROW }
                        canvas.drawRect(MARGIN_PT, cursorY - 1f, RIGHT_X, cursorY + ROW_HEIGHT_PT - 1f, zebraPaint)
                    }
                    val timeStr = dateFormat.format(Date(incident.timestampEpochMs))
                    val domainStr = truncateText(incident.domain, 34)
                    val profileStr = SecurityProfile.fromCodeName(incident.activeProfile).displayName
                    val actionStr = "${incident.threatCategory} / NXDOMAIN"

                    canvas.drawText(timeStr, COL_TIME_X, cursorY + 11f, monoPaint)
                    canvas.drawText(domainStr, COL_DOMAIN_X, cursorY + 11f, monoPaint)
                    canvas.drawText(truncateText(profileStr, 16), COL_PROFILE_X, cursorY + 11f, bodyPaint)
                    canvas.drawText(truncateText(actionStr, 26), COL_ACTION_X, cursorY + 11f, bodyPaint)
                    cursorY += ROW_HEIGHT_PT
                }
            }
        } else {
            canvas.drawText(
                "Cierre documental del reporte de auditoría.",
                MARGIN_PT,
                cursorY + 12f,
                bodyPaint
            )
            cursorY += 24f
        }

        if (plan.includeClosingIntegrityNote) {
            val sealY = minOf(cursorY + 12f, FOOTER_TOP_Y - 40f)
            val sealBg = Paint().apply { color = COLOR_SURFACE_LIGHT }
            canvas.drawRect(MARGIN_PT, sealY, RIGHT_X, sealY + 34f, sealBg)
            canvas.drawLine(MARGIN_PT, sealY, RIGHT_X, sealY, linePaint)
            canvas.drawLine(MARGIN_PT, sealY + 34f, RIGHT_X, sealY + 34f, linePaint)
            canvas.drawText(
                "NOTA TÉCNICA DE INTEGRIDAD:",
                MARGIN_PT + 8f,
                sealY + 12f,
                bodyBoldPaint
            )
            canvas.drawText(
                "Verifica este archivo calculando SHA-256 sobre sus bytes (.pdf) y compáralo con la huella en pantalla.",
                MARGIN_PT + 8f,
                sealY + 25f,
                bodyPaint
            )
        }

        // Pie de página con numeración exacta
        canvas.drawLine(MARGIN_PT, FOOTER_TOP_Y, RIGHT_X, FOOTER_TOP_Y, linePaint)
        canvas.drawText(
            "Escudo Soberano • Motor de Auditoría Local",
            MARGIN_PT,
            FOOTER_TOP_Y + 14f,
            monoPaint
        )
        val pageLabel = "Página ${plan.pageNumber} de $totalPages"
        val pageLabelWidth = bodyBoldPaint.measureText(pageLabel)
        canvas.drawText(
            pageLabel,
            RIGHT_X - pageLabelWidth,
            FOOTER_TOP_Y + 14f,
            bodyBoldPaint
        )
    }

    internal fun buildPaginationPlan(data: AuditReportData): List<AuditPagePlan> {
        val pages = mutableListOf<AuditPagePlan>()
        val allIncidents = data.blockedIncidents

        if (allIncidents.isEmpty()) {
            pages.add(
                AuditPagePlan(
                    pageNumber = 1,
                    includeExecutiveSummary = true,
                    incidents = emptyList(),
                    includeClosingIntegrityNote = true
                )
            )
            return pages
        }

        var offset = 0
        var pageNum = 1
        while (offset < allIncidents.size) {
            val isFirstPage = pageNum == 1
            val maxRows = if (isFirstPage) MAX_ROWS_FIRST_PAGE else MAX_ROWS_CONTINUATION_PAGE
            val end = minOf(offset + maxRows, allIncidents.size)
            val slice = allIncidents.subList(offset, end)
            val isLastDataChunk = end == allIncidents.size

            val fitsSealOnThisPage = slice.size <= maxRows - 3
            if (isLastDataChunk && !fitsSealOnThisPage) {
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum,
                        includeExecutiveSummary = isFirstPage,
                        incidents = slice,
                        includeClosingIntegrityNote = false
                    )
                )
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum + 1,
                        includeExecutiveSummary = false,
                        incidents = emptyList(),
                        includeClosingIntegrityNote = true
                    )
                )
            } else {
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum,
                        includeExecutiveSummary = isFirstPage,
                        incidents = slice,
                        includeClosingIntegrityNote = isLastDataChunk
                    )
                )
            }
            offset = end
            pageNum++
        }
        return pages
    }

    internal fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString(separator = "") { byte ->
            "%02x".format(byte.toInt() and 0xFF)
        }
    }

    private fun truncateText(text: String, maxChars: Int): String {
        return if (text.length <= maxChars) text else text.take(maxChars - 1) + "…"
    }

    companion object {
        const val A4_WIDTH_PT = 595
        const val A4_HEIGHT_PT = 842
        private const val MARGIN_PT = 36f
        private const val RIGHT_X = A4_WIDTH_PT - MARGIN_PT
        private const val FOOTER_TOP_Y = 796f
        private const val TABLE_HEADER_HEIGHT_PT = 19f
        private const val ROW_HEIGHT_PT = 16f

        internal const val MAX_ROWS_FIRST_PAGE = 22
        internal const val MAX_ROWS_CONTINUATION_PAGE = 42

        private const val COL_TIME_X = MARGIN_PT + 4f
        private const val COL_DOMAIN_X = MARGIN_PT + 106f
        private const val COL_PROFILE_X = MARGIN_PT + 312f
        private const val COL_ACTION_X = MARGIN_PT + 402f

        private const val REPORTS_DIR_NAME = "reports"
        private const val REPORT_TITLE =
            "ESCUDO SOBERANO — REPORTE TÉCNICO DE AUDITORÍA DNS"
        private const val REPORT_SUBTITLE =
            "REPORTE GENERADO LOCALMENTE POR EL MOTOR DE AUDITORÍA DE ESCUDO SOBERANO"

        private val COLOR_HEADER_BG = Color.rgb(10, 22, 36)
        private val COLOR_ACCENT_DARK = Color.rgb(0, 122, 148)
        private val COLOR_DARK_TEXT = Color.rgb(20, 28, 38)
        private val COLOR_MUTED_TEXT = Color.rgb(90, 104, 120)
        private val COLOR_SURFACE_LIGHT = Color.rgb(241, 245, 249)
        private val COLOR_TABLE_HEADER_BG = Color.rgb(226, 234, 242)
        private val COLOR_ZEBRA_ROW = Color.rgb(248, 250, 252)
        private val COLOR_BORDER = Color.rgb(198, 208, 220)

        fun inspectLiveNetworkState(context: Context): String {
            val isAirplaneMode = runCatching {
                Settings.Global.getInt(
                    context.contentResolver,
                    Settings.Global.AIRPLANE_MODE_ON,
                    0
                ) != 0
            }.getOrDefault(false)
            if (isAirplaneMode) {
                return "Sin conexión de red / Modo Avión"
            }

            val cm = context.getSystemService(ConnectivityManager::class.java)
                ?: return "Sin conexión de red / Modo Avión"

            val active = cm.activeNetwork
            val activeCaps = active?.let { cm.getNetworkCapabilities(it) }
            val allNetworks = runCatching {
                @Suppress("DEPRECATION")
                cm.allNetworks.toList()
            }.getOrDefault(emptyList())

            val candidateCaps = listOfNotNull(activeCaps) + allNetworks.mapNotNull {
                runCatching { cm.getNetworkCapabilities(it) }.getOrNull()
            }

            val internetCaps = candidateCaps.firstOrNull { caps ->
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
            }

            return when {
                internetCaps == null -> "Sin conexión de red / Modo Avión"
                internetCaps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Red activa (Wi-Fi)"
                internetCaps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Red activa (Datos móviles)"
                else -> "Red activa"
            }
        }
    }
}
