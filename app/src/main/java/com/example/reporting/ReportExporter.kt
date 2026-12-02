package com.example.reporting

import android.content.Context
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import androidx.core.content.FileProvider
import com.example.data.model.BulkAnalysisSummary
import com.example.data.model.EmailAnalysis
import com.example.data.model.Investigation
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportExporter {

    private val dateFormatter = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US)

    fun writeAnalysisPdf(analysis: EmailAnalysis, outputStream: OutputStream) {
        val document = PdfDocument()
        val pageInfo = PdfDocument.PageInfo.Builder(595, 842, 1).create()
        val page = document.startPage(pageInfo)
        val canvas: Canvas = page.canvas

        val headerBg = Paint().apply { color = Color.rgb(101, 70, 232) }
        canvas.drawRect(0f, 0f, 595f, 88f, headerBg)

        val titlePaint = Paint().apply {
            color = Color.WHITE
            textSize = 20f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        val subtitlePaint = Paint().apply {
            color = Color.rgb(225, 220, 255)
            textSize = 11f
        }
        canvas.drawText("MAILGUARD AI — SECURITY ANALYSIS REPORT", 36f, 42f, titlePaint)
        canvas.drawText("Detect. Analyse. Protect.", 36f, 64f, subtitlePaint)

        val labelPaint = Paint().apply {
            color = Color.rgb(90, 101, 125)
            textSize = 10f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        val bodyPaint = Paint().apply {
            color = Color.rgb(23, 32, 51)
            textSize = 11.5f
        }

        var y = 122f
        fun drawField(label: String, value: String) {
            canvas.drawText(label.uppercase(Locale.US), 36f, y, labelPaint)
            y += 16f
            val lines = wrapText(value, bodyPaint, 520f)
            for (line in lines.take(12)) {
                if (y > 790f) break
                canvas.drawText(line, 36f, y, bodyPaint)
                y += 15f
            }
            y += 10f
        }

        val ts = analysis.createdAt?.toDate() ?: Date()
        drawField("Analysis ID", analysis.id.ifBlank { "Local-Preview" })
        drawField("Date & Time", dateFormatter.format(ts))
        drawField("Classification & Risk", "${analysis.parsedClassification.label} | Risk: ${analysis.parsedRiskLevel.label} | Spam Prob: ${(analysis.spamProbability * 100).toInt()}%")
        drawField("Sender & Subject", "From: ${analysis.senderAddress.ifBlank { "Unknown" }} | Subject: ${analysis.subjectPreview.ifBlank { "(No Subject)" }}")
        drawField("ML Engine", "${analysis.mlModelUsed} (Preliminary/Simulated: ${analysis.mlPredictionSimulated})")
        drawField("Evidence Indicators", (analysis.phishingIndicators + analysis.urlIndicators).ifEmpty { listOf("No known suspicious indicators detected.") }.joinToString(" • "))
        drawField("Security Explanation", analysis.explanation)
        drawField("Recommended Safety Actions", analysis.recommendedActions.ifEmpty { listOf("Verify sender independently.") }.joinToString(" • "))

        document.finishPage(page)
        document.writeTo(outputStream)
        document.close()
    }

    fun writeInvestigationPdf(investigation: Investigation, outputStream: OutputStream) {
        val document = PdfDocument()
        val pageInfo = PdfDocument.PageInfo.Builder(595, 842, 1).create()
        val page = document.startPage(pageInfo)
        val canvas = page.canvas

        val headerBg = Paint().apply { color = Color.rgb(23, 32, 51) }
        canvas.drawRect(0f, 0f, 595f, 88f, headerBg)

        val titlePaint = Paint().apply {
            color = Color.WHITE
            textSize = 19f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        val subtitlePaint = Paint().apply {
            color = Color.rgb(196, 181, 253)
            textSize = 11f
        }
        canvas.drawText("MAILGUARD AI — INVESTIGATION CASE REPORT", 36f, 42f, titlePaint)
        canvas.drawText("Case ${investigation.caseCode} • Status: ${investigation.parsedStatus.label}", 36f, 64f, subtitlePaint)

        val labelPaint = Paint().apply {
            color = Color.rgb(90, 101, 125)
            textSize = 10f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        val bodyPaint = Paint().apply {
            color = Color.rgb(23, 32, 51)
            textSize = 11.5f
        }

        var y = 122f
        fun drawField(label: String, value: String) {
            canvas.drawText(label.uppercase(Locale.US), 36f, y, labelPaint)
            y += 16f
            val lines = wrapText(value, bodyPaint, 520f)
            for (line in lines.take(10)) {
                if (y > 795f) break
                canvas.drawText(line, 36f, y, bodyPaint)
                y += 15f
            }
            y += 10f
        }

        drawField("Investigation ID / Case", "${investigation.id} (${investigation.caseCode})")
        drawField("Case Title", investigation.title)
        drawField("Classification & Risk", "${investigation.parsedClassification.label} | Risk: ${investigation.parsedRiskLevel.label}")
        drawField("Sender & Subject", "From: ${investigation.senderAddress} | Subject: ${investigation.emailSubject}")
        drawField("Risk Assessment", investigation.riskAssessment)
        drawField("Evidence Indicators", investigation.evidenceIndicators.ifEmpty { listOf("None recorded") }.joinToString(" • "))
        drawField("Analyst Notes", investigation.notes.ifBlank { "No notes added." })
        drawField("Timeline", investigation.timelineEvents.joinToString(" -> "))

        document.finishPage(page)
        document.writeTo(outputStream)
        document.close()
    }

    fun analysisToCsv(analyses: List<EmailAnalysis>): String = buildString {
        appendLine("AnalysisID,Timestamp,Classification,RiskLevel,SpamProbability,Sender,Subject,Module,Indicators,Explanation,RecommendedActions")
        analyses.forEach { item ->
            val ts = item.createdAt?.toDate()?.let { dateFormatter.format(it) } ?: "Pending"
            val indicators = (item.phishingIndicators + item.urlIndicators).joinToString(" | ")
            val actions = item.recommendedActions.joinToString(" | ")
            appendLine(
                listOf(
                    csvEscape(item.id),
                    csvEscape(ts),
                    csvEscape(item.classification),
                    csvEscape(item.riskLevel),
                    csvEscape(String.format(Locale.US, "%.2f", item.spamProbability)),
                    csvEscape(item.senderAddress),
                    csvEscape(item.subjectPreview),
                    csvEscape(item.sourceModule),
                    csvEscape(indicators),
                    csvEscape(item.explanation),
                    csvEscape(actions)
                ).joinToString(",")
            )
        }
    }

    fun bulkSummaryToCsv(summary: BulkAnalysisSummary): String = buildString {
        appendLine("Row,Subject,Sender,Classification,RiskLevel,SpamProbability,IndicatorSummary")
        summary.rows.forEach { row ->
            appendLine(
                listOf(
                    row.rowIndex.toString(),
                    csvEscape(row.subject),
                    csvEscape(row.sender),
                    csvEscape(row.classification.name),
                    csvEscape(row.riskLevel.name),
                    csvEscape(String.format(Locale.US, "%.2f", row.spamProbability)),
                    csvEscape(row.indicatorSummary)
                ).joinToString(",")
            )
        }
    }

    fun shareFileViaProvider(context: Context, fileName: String, mimeType: String, writeBlock: (OutputStream) -> Unit) {
        val reportsDir = File(context.cacheDir, "reports").apply { mkdirs() }
        val target = File(reportsDir, fileName)
        target.outputStream().use(writeBlock)
        val uri: Uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", target)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(Intent.createChooser(intent, "Export MailGuard AI Report"))
    }

    private fun csvEscape(value: String): String {
        val safe = value.replace("\"", "\"\"").replace("\n", " ").replace("\r", " ")
        return "\"$safe\""
    }

    private fun wrapText(text: String, paint: Paint, maxWidth: Float): List<String> {
        val words = text.split(Regex("\\s+"))
        val lines = mutableListOf<String>()
        var current = StringBuilder()
        for (w in words) {
            val candidate = if (current.isEmpty()) w else "$current $w"
            if (paint.measureText(candidate) <= maxWidth) {
                current = StringBuilder(candidate)
            } else {
                if (current.isNotEmpty()) lines.add(current.toString())
                current = StringBuilder(w)
            }
        }
        if (current.isNotEmpty()) lines.add(current.toString())
        return lines
    }
}
