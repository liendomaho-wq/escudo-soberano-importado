package ve.soberania.escudo.domain.report

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import androidx.core.content.FileProvider
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.model.SecurityProfile
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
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
    val isOfflineVerified: Boolean = true
)

data class AuditPdfGenerationResult(
    val pageCount: Int,
    val sha256Hex: String,
    val canonicalDigestSource: String
)

internal data class AuditPagePlan(
    val pageNumber: Int,
    val includeExecutiveSummary: Boolean,
    val incidents: List<DnsLogEntity>,
    val includeFinalIntegritySeal: Boolean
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
            val reportsDir = File(appContext.cacheDir, REPORTS_DIR_NAME).apply {
                if (!exists()) mkdirs()
            }
            // Remove older cached reports to keep cache minimal and tidy
            reportsDir.listFiles()?.forEach { oldFile ->
                if (oldFile.isFile) {
                    oldFile.delete()
                }
            }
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

    fun generatePdfToStream(
        data: AuditReportData,
        outputStream: OutputStream
    ): AuditPdfGenerationResult {
        val canonical = buildCanonicalReportPayload(data)
        val sha256Hex = sha256Hex(canonical)
        val pages = buildPaginationPlan(data)
        val totalPages = pages.size

        val writer = writerFactory()
        try {
            pages.forEach { pagePlan ->
                val canvas = writer.beginPage(A4_WIDTH_PT, A4_HEIGHT_PT, pagePlan.pageNumber)
                drawPage(
                    canvas = canvas,
                    data = data,
                    plan = pagePlan,
                    totalPages = totalPages,
                    sha256Hex = sha256Hex
                )
                writer.endPage()
            }
            writer.writeOutput(outputStream)
            outputStream.flush()
        } finally {
            writer.closeDocument()
        }

        return AuditPdfGenerationResult(
            pageCount = totalPages,
            sha256Hex = sha256Hex,
            canonicalDigestSource = canonical
        )
    }

    private fun drawPage(
        canvas: Canvas,
        data: AuditReportData,
        plan: AuditPagePlan,
        totalPages: Int,
        sha256Hex: String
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
            textSize = 10f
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
            textSize = 8f
            typeface = Typeface.MONOSPACE
        }

        var cursorY = MARGIN_PT
        val dateFormat = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.US)

        if (plan.includeExecutiveSummary) {
            // Official header block
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + 50f, headerBandPaint)
            canvas.drawText(
                REPORT_TITLE,
                MARGIN_PT + 12f,
                cursorY + 21f,
                whiteHeaderText
            )
            canvas.drawText(
                "RESPALDO INSTITUCIONAL OFFLINE • CERO TELEMETRÍA • VERIFICACIÓN SHA-256",
                MARGIN_PT + 12f,
                cursorY + 37f,
                whiteSubText
            )
            cursorY += 64f

            // Metadata box
            val boxPaint = Paint().apply {
                color = COLOR_SURFACE_LIGHT
            }
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + 56f, boxPaint)
            canvas.drawLine(MARGIN_PT, cursorY, RIGHT_X, cursorY, linePaint)
            canvas.drawLine(MARGIN_PT, cursorY + 56f, RIGHT_X, cursorY + 56f, linePaint)

            canvas.drawText(
                "Fecha de generación: ${dateFormat.format(Date(data.generatedAtEpochMs))}",
                MARGIN_PT + 10f,
                cursorY + 16f,
                bodyPaint
            )
            canvas.drawText(
                "Perfil operativo activo: ${data.activeProfile.displayName} (${data.activeProfile.codeName})",
                MARGIN_PT + 270f,
                cursorY + 16f,
                bodyBoldPaint
            )
            canvas.drawText(
                "Integridad del entorno: ${if (data.isOfflineVerified) "100% OFFLINE • ZERO TELEMETRY" else "VERIFICACIÓN PARCIAL"}",
                MARGIN_PT + 10f,
                cursorY + 33f,
                bodyPaint
            )
            canvas.drawText(
                "Lista negra: ${data.blacklistDomainCount}  •  Lista blanca: ${data.whitelistDomainCount}",
                MARGIN_PT + 270f,
                cursorY + 33f,
                bodyPaint
            )
            canvas.drawText(
                "Digest SHA-256: $sha256Hex",
                MARGIN_PT + 10f,
                cursorY + 48f,
                monoPaint
            )
            cursorY += 72f

            // Executive metrics
            canvas.drawText("1. RESUMEN EJECUTIVO DE AUDITORÍA", MARGIN_PT, cursorY, sectionTitlePaint)
            cursorY += 14f
            canvas.drawLine(MARGIN_PT, cursorY, RIGHT_X, cursorY, linePaint)
            cursorY += 14f

            canvas.drawText("Total consultas DNS analizadas:", MARGIN_PT, cursorY, bodyPaint)
            canvas.drawText(data.totalQueriesAnalyzed.toString(), MARGIN_PT + 165f, cursorY, bodyBoldPaint)
            canvas.drawText("Amenazas DNS bloqueadas:", MARGIN_PT + 260f, cursorY, bodyPaint)
            canvas.drawText(data.blockedQueries.toString(), MARGIN_PT + 415f, cursorY, bodyBoldPaint)
            cursorY += 15f

            canvas.drawText("Consultas DNS permitidas:", MARGIN_PT, cursorY, bodyPaint)
            canvas.drawText(data.allowedQueries.toString(), MARGIN_PT + 165f, cursorY, bodyBoldPaint)
            canvas.drawText("Alertas heurísticas locales:", MARGIN_PT + 260f, cursorY, bodyPaint)
            canvas.drawText(data.heuristicEventsCount.toString(), MARGIN_PT + 415f, cursorY, bodyBoldPaint)
            cursorY += 22f

            // Breakdown by profile & vector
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

            canvas.drawText(
                "3. REGISTRO CRONOLÓGICO DE INCIDENTES BLOQUEADOS (${data.blockedIncidents.size})",
                MARGIN_PT,
                cursorY,
                sectionTitlePaint
            )
            cursorY += 14f
        } else {
            canvas.drawText(
                "$REPORT_TITLE (CONTINUACIÓN)",
                MARGIN_PT,
                cursorY + 12f,
                titlePaint
            )
            canvas.drawText(
                "Registro cronológico de incidentes bloqueados",
                MARGIN_PT,
                cursorY + 25f,
                subtitlePaint
            )
            cursorY += 38f
        }

        if (plan.incidents.isNotEmpty() || plan.includeExecutiveSummary) {
            // Table header
            val tableHeaderBg = Paint().apply { color = COLOR_TABLE_HEADER_BG }
            canvas.drawRect(MARGIN_PT, cursorY, RIGHT_X, cursorY + TABLE_HEADER_HEIGHT_PT, tableHeaderBg)
            canvas.drawText("FECHA / HORA", COL_TIME_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("DOMINIO INTERCEPTADO", COL_DOMAIN_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("PERFIL", COL_PROFILE_X, cursorY + 13f, bodyBoldPaint)
            canvas.drawText("VECTOR / ACCIÓN", COL_ACTION_X, cursorY + 13f, bodyBoldPaint)
            cursorY += TABLE_HEADER_HEIGHT_PT + 4f

            if (plan.incidents.isEmpty()) {
                canvas.drawText(
                    "Sin incidentes DNS bloqueados registrados hasta la fecha de este reporte.",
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
                "Cierre de verificación criptográfica y custodia local.",
                MARGIN_PT,
                cursorY + 12f,
                bodyPaint
            )
            cursorY += 24f
        }

        if (plan.includeFinalIntegritySeal) {
            val sealY = minOf(cursorY + 12f, FOOTER_TOP_Y - 38f)
            val sealBg = Paint().apply { color = COLOR_SURFACE_LIGHT }
            canvas.drawRect(MARGIN_PT, sealY, RIGHT_X, sealY + 32f, sealBg)
            canvas.drawLine(MARGIN_PT, sealY, RIGHT_X, sealY, linePaint)
            canvas.drawLine(MARGIN_PT, sealY + 32f, RIGHT_X, sealY + 32f, linePaint)
            canvas.drawText(
                "SELLO LOCAL DE VERIFICACIÓN DE INTEGRIDAD (SHA-256):",
                MARGIN_PT + 8f,
                sealY + 12f,
                bodyBoldPaint
            )
            canvas.drawText(sha256Hex, MARGIN_PT + 8f, sealY + 24f, monoPaint)
        }

        // Page footer with page numbering
        canvas.drawLine(MARGIN_PT, FOOTER_TOP_Y, RIGHT_X, FOOTER_TOP_Y, linePaint)
        canvas.drawText(
            "Escudo Soberano • SHA-256: ${sha256Hex.take(20)}...",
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
                    includeFinalIntegritySeal = true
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

            // Reserve room for integrity seal on the last page; overflow onto a clean final page if full
            val fitsSealOnThisPage = slice.size <= maxRows - 3
            if (isLastDataChunk && !fitsSealOnThisPage) {
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum,
                        includeExecutiveSummary = isFirstPage,
                        incidents = slice,
                        includeFinalIntegritySeal = false
                    )
                )
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum + 1,
                        includeExecutiveSummary = false,
                        incidents = emptyList(),
                        includeFinalIntegritySeal = true
                    )
                )
            } else {
                pages.add(
                    AuditPagePlan(
                        pageNumber = pageNum,
                        includeExecutiveSummary = isFirstPage,
                        incidents = slice,
                        includeFinalIntegritySeal = isLastDataChunk
                    )
                )
            }
            offset = end
            pageNum++
        }
        return pages
    }

    internal fun buildCanonicalReportPayload(data: AuditReportData): String {
        val sb = StringBuilder()
        sb.append(REPORT_TITLE).append('\n')
        sb.append("generatedAt=").append(data.generatedAtEpochMs).append('\n')
        sb.append("activeProfile=").append(data.activeProfile.codeName).append('\n')
        sb.append("offlineVerified=").append(data.isOfflineVerified).append('\n')
        sb.append("totalQueries=").append(data.totalQueriesAnalyzed).append('\n')
        sb.append("allowedQueries=").append(data.allowedQueries).append('\n')
        sb.append("blockedQueries=").append(data.blockedQueries).append('\n')
        sb.append("blacklistCount=").append(data.blacklistDomainCount).append('\n')
        sb.append("whitelistCount=").append(data.whitelistDomainCount).append('\n')
        sb.append("heuristicCount=").append(data.heuristicEventsCount).append('\n')
        SecurityProfile.entries.forEach { profile ->
            sb.append("profile.").append(profile.codeName).append('=')
                .append(data.blockedByProfile[profile] ?: 0).append('\n')
        }
        data.blockedByVector.toSortedMap().forEach { (vector, count) ->
            sb.append("vector.").append(vector).append('=').append(count).append('\n')
        }
        data.blockedIncidents.forEach { incident ->
            sb.append("row=")
                .append(incident.timestampEpochMs).append('|')
                .append(incident.domain).append('|')
                .append(incident.activeProfile).append('|')
                .append(incident.threatCategory).append('|')
                .append(incident.severity).append('|')
                .append(incident.upstreamDns).append('\n')
        }
        return sb.toString()
    }

    internal fun sha256Hex(content: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(content.toByteArray(StandardCharsets.UTF_8))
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
            "ESCUDO SOBERANO — REPORTE TÉCNICO DE CIBERDEFENSA Y AUDITORÍA DNS"

        private val COLOR_HEADER_BG = Color.rgb(10, 22, 36)
        private val COLOR_ACCENT_DARK = Color.rgb(0, 122, 148)
        private val COLOR_DARK_TEXT = Color.rgb(20, 28, 38)
        private val COLOR_MUTED_TEXT = Color.rgb(90, 104, 120)
        private val COLOR_SURFACE_LIGHT = Color.rgb(241, 245, 249)
        private val COLOR_TABLE_HEADER_BG = Color.rgb(226, 234, 242)
        private val COLOR_ZEBRA_ROW = Color.rgb(248, 250, 252)
        private val COLOR_BORDER = Color.rgb(198, 208, 220)
    }
}
