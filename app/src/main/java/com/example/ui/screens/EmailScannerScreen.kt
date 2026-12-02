package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Gavel
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.EmailAnalysis
import com.example.data.model.EmailScanReport
import com.example.data.model.MlAlgorithm
import com.example.data.model.SourceModule
import com.example.reporting.ReportExporter
import com.example.security.DeterministicAnalyzers
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.viewmodel.AsyncActionState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun EmailScannerScreen(
    scanState: AsyncActionState<EmailScanReport>,
    onScanEmail: (subject: String, sender: String, body: String, algorithm: MlAlgorithm) -> Unit,
    onCreateInvestigation: (EmailAnalysis) -> Unit,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    var subject by remember { mutableStateOf("") }
    var sender by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var selectedModel by remember { mutableStateOf(MlAlgorithm.RANDOM_FOREST) }

    val emlPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            try {
                val raw = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
                val parsed = DeterministicAnalyzers.parseEmlContent(raw)
                subject = parsed.subject
                sender = parsed.sender
                body = parsed.body
                onFeedback("Loaded .eml message cleanly.")
            } catch (e: Exception) {
                onFeedback("Failed to read .eml file: ${e.localizedMessage}")
            }
        }
    }

    var pendingPdfReport by remember { mutableStateOf<EmailAnalysis?>(null) }
    val pdfCreateLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        val report = pendingPdfReport
        if (uri != null && report != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    ReportExporter.writeAnalysisPdf(report, out)
                }
                onFeedback("PDF report saved.")
            } catch (e: Exception) {
                onFeedback("Failed to save PDF: ${e.localizedMessage}")
            }
        }
        pendingPdfReport = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Email Security Scanner",
            subtitle = "Paste email fields or import an .eml file for Gemini + ML threat analysis"
        ) {
            OutlinedTextField(
                value = subject,
                onValueChange = { subject = it },
                label = { Text("Email Subject") },
                placeholder = { Text("e.g., Urgent: Verify your billing details") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("scanner_subject_input")
            )
            OutlinedTextField(
                value = sender,
                onValueChange = { sender = it },
                label = { Text("Sender Address") },
                placeholder = { Text("e.g., support@example-alerts.com") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("scanner_sender_input")
            )
            OutlinedTextField(
                value = body,
                onValueChange = { body = it },
                label = { Text("Email Message Content") },
                placeholder = { Text("Paste the raw or plain-text email body...") },
                minLines = 5,
                maxLines = 10,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("scanner_body_input")
            )

            Text(
                text = "ML Classifier Profile (used if external Python ML service is connected):",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MlAlgorithm.entries.forEach { algo ->
                    FilterChip(
                        selected = selectedModel == algo,
                        onClick = { selectedModel = algo },
                        label = { Text(algo.displayName) }
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = { onScanEmail(subject, sender, body, selectedModel) },
                    enabled = scanState !is AsyncActionState.Loading,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("scanner_analyse_btn")
                ) {
                    if (scanState is AsyncActionState.Loading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = MaterialTheme.colorScheme.onPrimary,
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Analysing...")
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Analyse Email")
                    }
                }
                OutlinedButton(
                    onClick = { emlPicker.launch(arrayOf("message/rfc822", "text/plain", "*/*")) },
                    modifier = Modifier
                        .height(48.dp)
                        .testTag("scanner_import_eml_btn")
                ) {
                    Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Import .eml")
                }
            }
        }

        when (scanState) {
            is AsyncActionState.Error -> {
                StatusBanner(text = scanState.message, isError = true)
            }
            is AsyncActionState.Success -> {
                val report = scanState.data
                SectionCard(
                    title = "Analysis Verdict",
                    subtitle = "SHA-256: ${report.bodySha256.take(24)}..."
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        ClassificationBadge(report.classification)
                        RiskBadge(report.riskLevel)
                    }

                    if (report.mlPredictionSimulated) {
                        StatusBanner(
                            text = "ML Status: ${report.mlModelUsed}. Until your Python ML API is connected, ML probability is a preliminary heuristic estimate alongside Gemini AI analysis.",
                            isWarning = true
                        )
                    }

                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text("Threat / Spam Probability", style = MaterialTheme.typography.labelLarge)
                            Text("${(report.spamProbability * 100).toInt()}%", fontWeight = FontWeight.Bold)
                        }
                        LinearProgressIndicator(
                            progress = { report.spamProbability.toFloat() },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(8.dp)
                        )
                        Text(
                            text = "Confidence: ${report.confidenceLabel}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    Text(
                        text = if (report.aiPowered) "Gemini AI Security Explanation" else "Security Explanation",
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = report.aiExplanation,
                        style = MaterialTheme.typography.bodyMedium
                    )

                    if (report.phishingIndicators.isNotEmpty()) {
                        Text("Phishing & Spoofing Indicators", style = MaterialTheme.typography.titleSmall)
                        report.phishingIndicators.forEach { ind ->
                            Text("• $ind", style = MaterialTheme.typography.bodySmall)
                        }
                    }

                    if (report.suspiciousPhrases.isNotEmpty()) {
                        Text("Suspicious Phrases Detected", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = report.suspiciousPhrases.joinToString(", "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }

                    if (report.urlResults.isNotEmpty()) {
                        Text("Extracted URL Indicators (${report.urlResults.size})", style = MaterialTheme.typography.titleSmall)
                        report.urlResults.forEach { urlRes ->
                            Text(
                                text = "• ${urlRes.rawUrl} — ${urlRes.riskLevel.label} (${urlRes.summary})",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }

                    Text("Recommended Safety Actions", style = MaterialTheme.typography.titleSmall)
                    report.recommendedActions.forEach { act ->
                        Text("✓ $act", style = MaterialTheme.typography.bodySmall)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        val entity = EmailAnalysis(
                            id = report.savedAnalysisId.orEmpty(),
                            subjectPreview = report.subject,
                            senderAddress = report.senderAddress,
                            senderDomain = report.senderDomain,
                            bodySha256 = report.bodySha256,
                            snippet = report.snippet,
                            classification = report.classification.name,
                            riskLevel = report.riskLevel.name,
                            spamProbability = report.spamProbability,
                            phishingIndicators = report.phishingIndicators,
                            suspiciousPhrases = report.suspiciousPhrases,
                            urlIndicators = report.urlResults.map { it.rawUrl },
                            explanation = report.aiExplanation,
                            recommendedActions = report.recommendedActions,
                            sourceModule = SourceModule.EMAIL_SCANNER.name,
                            mlModelUsed = report.mlModelUsed,
                            mlPredictionSimulated = report.mlPredictionSimulated
                        )
                        FilledTonalButton(
                            onClick = { onCreateInvestigation(entity) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Gavel, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Open Investigation")
                        }
                        OutlinedButton(
                            onClick = {
                                pendingPdfReport = entity
                                pdfCreateLauncher.launch("mailguard_analysis_${System.currentTimeMillis()}.pdf")
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Export PDF")
                        }
                    }
                }
            }
            else -> Unit
        }
    }
}
