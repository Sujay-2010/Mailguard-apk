package com.example.ui.screens

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.TableChart
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.BulkAnalysisSummary
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.RiskLevel
import com.example.data.model.ThreatIntelLookupResponse
import com.example.data.model.UserPreferences
import com.example.reporting.ReportExporter
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.KpiMetricCard
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.theme.SecurityDanger
import com.example.ui.theme.SecuritySuccess
import com.example.ui.theme.SecurityWarning
import com.example.ui.viewmodel.AsyncActionState
import com.example.ui.viewmodel.UiState

@Composable
fun BulkEmailAnalysisScreen(
    bulkState: AsyncActionState<BulkAnalysisSummary>,
    progress: Float,
    onProcessCsv: (ContentResolver, Uri) -> Unit,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val csvPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onProcessCsv(context.contentResolver, uri)
    }

    var pendingSummaryForExport by remember { mutableStateOf<BulkAnalysisSummary?>(null) }
    val exportCsvLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/csv")
    ) { uri ->
        val summary = pendingSummaryForExport
        if (uri != null && summary != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(ReportExporter.bulkSummaryToCsv(summary).toByteArray(Charsets.UTF_8))
                }
                onFeedback("Bulk results CSV exported.")
            } catch (e: Exception) {
                onFeedback("Export failed: ${e.localizedMessage}")
            }
        }
        pendingSummaryForExport = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Bulk Email CSV Analysis",
            subtitle = "Upload CSV files with subject, sender, and body columns (max 500 records / 5 MB)"
        ) {
            Button(
                onClick = { csvPicker.launch(arrayOf("text/csv", "text/comma-separated-values", "text/plain", "*/*")) },
                enabled = bulkState !is AsyncActionState.Loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("bulk_upload_csv_btn")
            ) {
                Icon(Icons.Filled.TableChart, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Select .csv File for Batch Scan")
            }

            if (bulkState is AsyncActionState.Loading) {
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth().height(8.dp)
                )
                Text("Processing CSV rows...", style = MaterialTheme.typography.bodySmall)
            }
        }

        when (bulkState) {
            is AsyncActionState.Error -> StatusBanner(bulkState.message, isError = true)
            is AsyncActionState.Success -> {
                val summary = bulkState.data
                summary.truncatedMessage?.let { StatusBanner(it, isWarning = true) }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    KpiMetricCard("Total", summary.totalRows.toString(), Icons.Filled.TableChart, MaterialTheme.colorScheme.primary, Modifier.weight(1f))
                    KpiMetricCard("Spam", summary.spamCount.toString(), Icons.Filled.TableChart, SecurityWarning, Modifier.weight(1f))
                    KpiMetricCard("Ham", summary.hamCount.toString(), Icons.Filled.TableChart, SecuritySuccess, Modifier.weight(1f))
                    KpiMetricCard("Suspicious", summary.suspiciousOrPhishingCount.toString(), Icons.Filled.TableChart, SecurityDanger, Modifier.weight(1f))
                }

                SectionCard(
                    title = "Batch Results (${summary.fileName})",
                    headerAction = {
                        OutlinedButton(
                            onClick = {
                                pendingSummaryForExport = summary
                                exportCsvLauncher.launch("mailguard_bulk_results_${System.currentTimeMillis()}.csv")
                            }
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Export CSV")
                        }
                    }
                ) {
                    summary.rows.take(100).forEachIndexed { idx, row ->
                        if (idx > 0) HorizontalDivider()
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("#${row.rowIndex} • ${row.subject}", style = MaterialTheme.typography.titleSmall)
                                Text(row.sender, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(row.indicatorSummary, style = MaterialTheme.typography.bodySmall)
                            }
                            Column(horizontalAlignment = androidx.compose.ui.Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                ClassificationBadge(row.classification)
                                RiskBadge(row.riskLevel)
                            }
                        }
                    }
                }
            }
            else -> Unit
        }
    }
}

@Composable
fun ThreatIntelligenceScreen(
    analysesState: UiState<List<EmailAnalysis>>,
    preferencesState: UiState<UserPreferences?>,
    lookupState: AsyncActionState<ThreatIntelLookupResponse>,
    onLookupIndicator: (String) -> Unit
) {
    val analyses = (analysesState as? UiState.Success)?.data.orEmpty()
    val prefs = (preferencesState as? UiState.Success)?.data
    val threatEndpoint = prefs?.threatIntelBaseUrl?.takeIf { it.isNotBlank() }

    var indicatorQuery by remember { mutableStateOf("") }

    val observedDomains = analyses.mapNotNull { it.senderDomain.takeIf { d -> d.isNotBlank() } }
        .groupingBy { it }.eachCount().entries.sortedByDescending { it.value }.take(8)
    val observedUrls = analyses.flatMap { it.urlIndicators }.distinct().take(10)
    val impersonationFindings = analyses.flatMap { it.phishingIndicators }
        .filter { it.contains("resembles", true) || it.contains("impersonation", true) || it.contains("domain", true) }
        .distinct().take(10)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "External Threat Intelligence Provider",
            subtitle = if (threatEndpoint != null) "Connected endpoint: $threatEndpoint" else "Provider Unavailable — Configure HTTPS endpoint in Settings"
        ) {
            if (threatEndpoint == null) {
                StatusBanner(
                    text = "External threat intelligence feed is unavailable. Configure an authorized Threat Intel HTTPS URL in Settings to query live domain/URL reputation.",
                    isWarning = true
                )
            }
            OutlinedTextField(
                value = indicatorQuery,
                onValueChange = { indicatorQuery = it },
                label = { Text("Query Domain, URL, or SHA-256 Indicator") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("threat_intel_input")
            )
            Button(
                onClick = { onLookupIndicator(indicatorQuery) },
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("threat_intel_lookup_btn")
            ) {
                Icon(Icons.Filled.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Query Threat Provider")
            }

            when (lookupState) {
                is AsyncActionState.Error -> StatusBanner(lookupState.message, isError = true)
                is AsyncActionState.Success -> {
                    val res = lookupState.data
                    StatusBanner(
                        text = "Provider ${res.provider}: ${res.verdict} (${res.categories.joinToString(", ")})",
                        isWarning = res.verdict.contains("malicious", true)
                    )
                }
                else -> Unit
            }
        }

        SectionCard(
            title = "Observed Threat Categories",
            subtitle = "Aggregated strictly from your real Firestore detections"
        ) {
            if (analyses.isEmpty()) {
                EmptyStateCard(
                    title = "No Threat Telemetry Yet",
                    description = "Analyse emails or URLs to populate workspace threat indicators."
                )
            } else {
                Classification.entries.forEach { cls ->
                    val count = analyses.count { it.parsedClassification == cls }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(cls.label, style = MaterialTheme.typography.bodyMedium)
                        Text(count.toString(), fontWeight = FontWeight.Bold)
                    }
                }
                HorizontalDivider()
                Text(
                    "High/Critical Security Alerts: ${analyses.count { it.parsedRiskLevel == RiskLevel.HIGH || it.parsedRiskLevel == RiskLevel.CRITICAL }}",
                    style = MaterialTheme.typography.titleSmall
                )
            }
        }

        SectionCard(title = "Suspicious Domain & URL Indicators") {
            if (observedDomains.isEmpty() && observedUrls.isEmpty()) {
                Text("No domain or URL indicators recorded yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                observedDomains.forEach { (domain, count) ->
                    Text("• Domain: $domain ($count scan(s))", style = MaterialTheme.typography.bodySmall)
                }
                observedUrls.forEach { url ->
                    Text("• URL: $url", style = MaterialTheme.typography.bodySmall)
                }
            }
        }

        SectionCard(title = "Email Impersonation Indicators") {
            if (impersonationFindings.isEmpty()) {
                Text("No impersonation indicators recorded yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                impersonationFindings.forEach { finding ->
                    Text("• $finding", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
