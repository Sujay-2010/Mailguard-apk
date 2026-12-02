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
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Science
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.MlAlgorithm
import com.example.data.model.ModelMetadata
import com.example.data.model.RiskLevel
import com.example.data.model.ThemeMode
import com.example.data.model.UserPreferences
import com.example.data.model.UserProfile
import com.example.reporting.ReportExporter
import com.example.ui.components.ConfusionMatrixGrid
import com.example.ui.components.DistributionDonutChart
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.MailGuardCopyrightFooter
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.theme.SecurityDanger
import com.example.ui.theme.SecurityInfo
import com.example.ui.theme.SecuritySuccess
import com.example.ui.theme.SecurityWarning
import com.example.ui.viewmodel.AsyncActionState
import com.example.ui.viewmodel.UiState
import java.util.Locale
import kotlin.math.roundToLong

@Composable
fun AiModelLaboratoryScreen(
    modelMetadataState: UiState<List<ModelMetadata>>,
    preferencesState: UiState<UserPreferences?>,
    mlConnectionStatus: AsyncActionState<String>,
    onSyncMlService: (String) -> Unit,
    onSaveMlEndpoint: (UserPreferences) -> Unit
) {
    val prefs = (preferencesState as? UiState.Success)?.data
    val syncedModels = (modelMetadataState as? UiState.Success)?.data.orEmpty()
    var endpointInput by remember(prefs?.mlServiceBaseUrl) {
        mutableStateOf(prefs?.mlServiceBaseUrl.orEmpty())
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "External Python ML Service Connector",
            subtitle = "Supports Logistic Regression, Multinomial Naive Bayes, and Random Forest via HTTPS REST API"
        ) {
            StatusBanner(
                text = "Metrics (Accuracy, Precision, Recall, F1-score, Confusion Matrix) are displayed ONLY when returned by a connected trained Python ML backend. No metrics are fabricated.",
                isWarning = syncedModels.isEmpty()
            )
            OutlinedTextField(
                value = endpointInput,
                onValueChange = { endpointInput = it },
                label = { Text("Python ML Service HTTPS Base URL") },
                placeholder = { Text("https://mailguard-ml-service.run.app/") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("ml_endpoint_input")
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = {
                        prefs?.let { onSaveMlEndpoint(it.copy(mlServiceBaseUrl = endpointInput.trim())) }
                        onSyncMlService(endpointInput)
                    },
                    enabled = mlConnectionStatus !is AsyncActionState.Loading,
                    modifier = Modifier.weight(1f).height(48.dp).testTag("ml_sync_btn")
                ) {
                    if (mlConnectionStatus is AsyncActionState.Loading) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Filled.CloudSync, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Test & Sync Models")
                }
            }

            when (mlConnectionStatus) {
                is AsyncActionState.Error -> StatusBanner(mlConnectionStatus.message, isError = true)
                is AsyncActionState.Success -> StatusBanner(mlConnectionStatus.data, isWarning = false)
                else -> Unit
            }
        }

        if (syncedModels.isEmpty()) {
            MlAlgorithm.entries.forEach { algo ->
                SectionCard(
                    title = algo.displayName,
                    subtitle = "Model Key: ${algo.key} • Status: Not Connected"
                ) {
                    Text("Accuracy: Unavailable (connect Python ML service)", style = MaterialTheme.typography.bodySmall)
                    Text("Precision / Recall / F1: Unavailable", style = MaterialTheme.typography.bodySmall)
                    Text("Dataset & Training Date: Unavailable", style = MaterialTheme.typography.bodySmall)
                }
            }
        } else {
            syncedModels.forEach { m ->
                SectionCard(
                    title = m.displayName,
                    subtitle = "${m.parsedAlgorithm.displayName} • v${m.version} • Trained: ${m.lastTrainingDate}"
                ) {
                    if (!m.metricsAvailable) {
                        StatusBanner("Metrics unavailable from backend.", isWarning = true)
                    } else {
                        Text("Dataset: ${m.datasetName} (${m.datasetSize} samples)", style = MaterialTheme.typography.bodySmall)
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            MetricPill("Accuracy", m.accuracy)
                            MetricPill("Precision", m.precision)
                            MetricPill("Recall", m.recall)
                            MetricPill("F1", m.f1Score)
                        }
                        Text("Confusion Matrix", style = MaterialTheme.typography.titleSmall)
                        ConfusionMatrixGrid(m.confusionMatrix)
                    }
                }
            }
        }

        SectionCard(
            title = "Expected Python ML API Contract",
            subtitle = "Deploy your Scikit-learn / NLTK service (e.g. FastAPI on Cloud Run) with these endpoints"
        ) {
            Text(
                text = "GET /health -> {\"status\": \"ok\"}\nGET /models/metadata -> {\"status\": \"ok\", \"models\": [...]}\nPOST /predict -> {\"subject\", \"sender\", \"body\", \"model\": \"random_forest\"}",
                style = MaterialTheme.typography.labelSmall
            )
        }
    }
}

@Composable
private fun MetricPill(label: String, score: Double) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            text = String.format(Locale.US, "%.1f%%", score * 100.0),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
fun ReportsAnalyticsScreen(
    analysesState: UiState<List<EmailAnalysis>>,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val analyses = (analysesState as? UiState.Success)?.data.orEmpty()

    val exportAllCsvLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/csv")
    ) { uri ->
        if (uri != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(ReportExporter.analysisToCsv(analyses).toByteArray(Charsets.UTF_8))
                }
                onFeedback("Exported ${analyses.size} record(s) to CSV.")
            } catch (e: Exception) {
                onFeedback("CSV export failed: ${e.localizedMessage}")
            }
        }
    }

    var selectedForPdf by remember { mutableStateOf<EmailAnalysis?>(null) }
    val exportSinglePdfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        val item = selectedForPdf
        if (uri != null && item != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    ReportExporter.writeAnalysisPdf(item, out)
                }
                onFeedback("PDF report saved.")
            } catch (e: Exception) {
                onFeedback("PDF export failed: ${e.localizedMessage}")
            }
        }
        selectedForPdf = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Reports & Security Analytics",
            subtitle = "Download audit-ready PDF and CSV security reports"
        ) {
            Button(
                onClick = { exportAllCsvLauncher.launch("mailguard_analyses_${System.currentTimeMillis()}.csv") },
                enabled = analyses.isNotEmpty(),
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("reports_export_csv_btn")
            ) {
                Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Download All Analyses (CSV)")
            }
        }

        if (analyses.isEmpty()) {
            EmptyStateCard(
                title = "No Analytics Data Yet",
                description = "Run email scans to generate charts and downloadable PDF/CSV reports."
            )
        } else {
            SectionCard(title = "Risk Severity Breakdown") {
                DistributionDonutChart(
                    slices = listOf(
                        Triple("Critical", analyses.count { it.parsedRiskLevel == RiskLevel.CRITICAL }, SecurityDanger),
                        Triple("High", analyses.count { it.parsedRiskLevel == RiskLevel.HIGH }, SecurityWarning),
                        Triple("Medium", analyses.count { it.parsedRiskLevel == RiskLevel.MEDIUM }, SecurityInfo),
                        Triple("Low", analyses.count { it.parsedRiskLevel == RiskLevel.LOW }, SecuritySuccess)
                    )
                )
            }

            SectionCard(title = "Individual PDF Reports") {
                analyses.take(15).forEach { item ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.subjectPreview, style = MaterialTheme.typography.titleSmall)
                            Text("${item.parsedClassification.label} • ${item.parsedRiskLevel.label}", style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(
                            onClick = {
                                selectedForPdf = item
                                exportSinglePdfLauncher.launch("mailguard_${item.id.take(8)}.pdf")
                            }
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("PDF")
                        }
                    }
                    HorizontalDivider()
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsProfileScreen(
    userProfileState: UiState<UserProfile?>,
    preferencesState: UiState<UserPreferences?>,
    onUpdateDisplayName: (String) -> Unit,
    onSavePreferences: (UserPreferences) -> Unit,
    onPurgeAllAnalyses: () -> Unit,
    onApplyRetentionCleanup: (Long) -> Unit,
    onLogout: () -> Unit,
    onDeleteAccount: () -> Unit
) {
    val profile = (userProfileState as? UiState.Success)?.data
    val prefs = (preferencesState as? UiState.Success)?.data ?: UserPreferences()

    var displayName by remember(profile?.displayName) { mutableStateOf(profile?.displayName.orEmpty()) }
    var themeMode by remember(prefs.themeMode) { mutableStateOf(prefs.parsedThemeMode) }
    var language by remember(prefs.language) { mutableStateOf(prefs.language) }
    var notifyHighRisk by remember(prefs.notifyHighRisk) { mutableStateOf(prefs.notifyHighRisk) }
    var notifyWeekly by remember(prefs.notifyWeeklyDigest) { mutableStateOf(prefs.notifyWeeklyDigest) }
    var storeFullBody by remember(prefs.storeFullEmailBody) { mutableStateOf(prefs.storeFullEmailBody) }
    var retentionDays by remember(prefs.retentionDays) { mutableFloatStateOf(prefs.retentionDays.toFloat()) }
    var mlUrl by remember(prefs.mlServiceBaseUrl) { mutableStateOf(prefs.mlServiceBaseUrl.orEmpty()) }
    var threatUrl by remember(prefs.threatIntelBaseUrl) { mutableStateOf(prefs.threatIntelBaseUrl.orEmpty()) }

    var showDeleteAccountDialog by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Analyst Profile",
            subtitle = profile?.email ?: "Google Account Authenticated"
        ) {
            OutlinedTextField(
                value = displayName,
                onValueChange = { displayName = it },
                label = { Text("Display Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("settings_name_input")
            )
            Button(
                onClick = { onUpdateDisplayName(displayName) },
                modifier = Modifier.height(48.dp)
            ) {
                Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Update Profile Name")
            }
        }

        SectionCard(title = "Appearance & Localization") {
            Text("Theme Selection", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ThemeMode.entries.forEach { mode ->
                    FilterChip(
                        selected = themeMode == mode,
                        onClick = { themeMode = mode },
                        label = { Text(mode.label) }
                    )
                }
            }
            Text("Language Preference", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("en" to "English", "es" to "Español", "fr" to "Français", "de" to "Deutsch").forEach { (code, label) ->
                    FilterChip(
                        selected = language == code,
                        onClick = { language = code },
                        label = { Text(label) }
                    )
                }
            }
        }

        SectionCard(title = "Notifications & Privacy Controls") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("High-Risk Threat Alerts", style = MaterialTheme.typography.bodyMedium)
                Switch(checked = notifyHighRisk, onCheckedChange = { notifyHighRisk = it })
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text("Weekly Summary Digest", style = MaterialTheme.typography.bodyMedium)
                Switch(checked = notifyWeekly, onCheckedChange = { notifyWeekly = it })
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Store Extended Email Snippet", style = MaterialTheme.typography.bodyMedium)
                    Text("Off by default for privacy minimization", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = storeFullBody, onCheckedChange = { storeFullBody = it })
            }

            Text("Data Retention Window: ${retentionDays.roundToLong()} days", style = MaterialTheme.typography.labelLarge)
            Slider(
                value = retentionDays,
                onValueChange = { retentionDays = it },
                valueRange = 7f..365f
            )

            OutlinedTextField(
                value = mlUrl,
                onValueChange = { mlUrl = it },
                label = { Text("Python ML Service HTTPS URL (Optional)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = threatUrl,
                onValueChange = { threatUrl = it },
                label = { Text("External Threat Intel HTTPS URL (Optional)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Button(
                onClick = {
                    onSavePreferences(
                        prefs.copy(
                            themeMode = themeMode.name,
                            language = language,
                            notifyHighRisk = notifyHighRisk,
                            notifyWeeklyDigest = notifyWeekly,
                            storeFullEmailBody = storeFullBody,
                            retentionDays = retentionDays.roundToLong(),
                            mlServiceBaseUrl = mlUrl.trim().takeIf { it.isNotEmpty() },
                            threatIntelBaseUrl = threatUrl.trim().takeIf { it.isNotEmpty() }
                        )
                    )
                },
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_save_prefs_btn")
            ) {
                Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Save Preferences")
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { onApplyRetentionCleanup(retentionDays.roundToLong()) },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Prune Expired")
                }
                OutlinedButton(
                    onClick = onPurgeAllAnalyses,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Purge History")
                }
            }
        }

        SectionCard(title = "Session & Account") {
            OutlinedButton(
                onClick = onLogout,
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_logout_btn")
            ) {
                Icon(Icons.AutoMirrored.Filled.Logout, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Sign Out")
            }
            Button(
                onClick = { showDeleteAccountDialog = true },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("settings_delete_account_btn")
            ) {
                Icon(Icons.Filled.DeleteForever, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Delete Account & All Data")
            }
        }

        MailGuardCopyrightFooter()
    }

    if (showDeleteAccountDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteAccountDialog = false },
            title = { Text("Delete Account & Security Data?") },
            text = { Text("This permanently removes your profile, preferences, scan history, investigations, and alerts from Cloud Firestore and deletes your Firebase session.") },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteAccountDialog = false
                        onDeleteAccount()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Text("Delete Permanently")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteAccountDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}
