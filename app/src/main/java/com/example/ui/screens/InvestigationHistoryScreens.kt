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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Gavel
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.Investigation
import com.example.data.model.InvestigationStatus
import com.example.reporting.ReportExporter
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.viewmodel.UiState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InvestigationCentreScreen(
    investigationsState: UiState<List<Investigation>>,
    onUpdateInvestigation: (Investigation, String, String, InvestigationStatus, String?) -> Unit,
    onDeleteInvestigation: (String) -> Unit,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val list = (investigationsState as? UiState.Success)?.data.orEmpty()
    var selectedCase by remember(list) { mutableStateOf<Investigation?>(list.firstOrNull()) }

    var pendingPdfCase by remember { mutableStateOf<Investigation?>(null) }
    val pdfCreateLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        val inv = pendingPdfCase
        if (uri != null && inv != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    ReportExporter.writeInvestigationPdf(inv, out)
                }
                onFeedback("Investigation PDF exported.")
            } catch (e: Exception) {
                onFeedback("Export failed: ${e.localizedMessage}")
            }
        }
        pendingPdfCase = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        if (investigationsState is UiState.Error) {
            StatusBanner(investigationsState.message, isError = true)
        }

        if (list.isEmpty()) {
            EmptyStateCard(
                title = "No Active Investigations",
                description = "Scan an email or open Detection History and tap 'Open Investigation' to create a case."
            )
        } else {
            SectionCard(
                title = "Saved Investigation Cases (${list.size})",
                subtitle = "Select a case to inspect evidence, update notes, or download a report"
            ) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    list.forEach { inv ->
                        FilterChip(
                            selected = selectedCase?.id == inv.id,
                            onClick = { selectedCase = inv },
                            label = { Text("${inv.caseCode} (${inv.parsedStatus.label})") }
                        )
                    }
                }
            }

            selectedCase?.let { active ->
                var editTitle by remember(active.id, active.title) { mutableStateOf(active.title) }
                var editNotes by remember(active.id, active.notes) { mutableStateOf(active.notes) }
                var editStatus by remember(active.id, active.status) { mutableStateOf(active.parsedStatus) }
                var timelineNote by remember(active.id) { mutableStateOf("") }
                val isLocked = active.parsedStatus == InvestigationStatus.CLOSED

                SectionCard(
                    title = "${active.caseCode}: ${active.title}",
                    subtitle = "Investigation ID: ${active.id}",
                    headerAction = {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            ClassificationBadge(active.parsedClassification)
                            RiskBadge(active.parsedRiskLevel)
                        }
                    }
                ) {
                    if (isLocked) {
                        StatusBanner("This case is CLOSED and locked against further modifications.", isWarning = true)
                    }
                    Text("Subject: ${active.emailSubject}", style = MaterialTheme.typography.bodySmall)
                    Text("Sender: ${active.senderAddress}", style = MaterialTheme.typography.bodySmall)
                    Text("Risk Assessment: ${active.riskAssessment}", style = MaterialTheme.typography.bodyMedium)

                    if (active.evidenceIndicators.isNotEmpty()) {
                        Text("Evidence Indicators", style = MaterialTheme.typography.titleSmall)
                        active.evidenceIndicators.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    }

                    OutlinedTextField(
                        value = editTitle,
                        onValueChange = { editTitle = it },
                        enabled = !isLocked,
                        label = { Text("Case Title") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = editNotes,
                        onValueChange = { editNotes = it },
                        enabled = !isLocked,
                        label = { Text("Analyst Investigation Notes") },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = timelineNote,
                        onValueChange = { timelineNote = it },
                        enabled = !isLocked,
                        label = { Text("Add Timeline Entry (Optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text("Case Status", style = MaterialTheme.typography.labelLarge)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        InvestigationStatus.entries.forEach { st ->
                            FilterChip(
                                selected = editStatus == st,
                                enabled = !isLocked,
                                onClick = { editStatus = st },
                                label = { Text(st.label) }
                            )
                        }
                    }

                    Text("Timeline", style = MaterialTheme.typography.titleSmall)
                    active.timelineEvents.forEach { ev ->
                        Text("• $ev", style = MaterialTheme.typography.bodySmall)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = {
                                val stamp = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date())
                                val evText = timelineNote.trim().takeIf { it.isNotEmpty() }?.let { "[$stamp] $it" }
                                onUpdateInvestigation(active, editTitle, editNotes, editStatus, evText)
                                timelineNote = ""
                            },
                            enabled = !isLocked,
                            modifier = Modifier.weight(1f).testTag("investigation_save_btn")
                        ) {
                            Icon(Icons.Filled.Save, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Save Case")
                        }
                        OutlinedButton(
                            onClick = {
                                pendingPdfCase = active
                                pdfCreateLauncher.launch("${active.caseCode}.pdf")
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Download PDF")
                        }
                        IconButton(onClick = { onDeleteInvestigation(active.id) }) {
                            Icon(Icons.Filled.Delete, contentDescription = "Delete Investigation", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DetectionHistoryScreen(
    analysesState: UiState<List<EmailAnalysis>>,
    onCreateInvestigation: (EmailAnalysis) -> Unit,
    onDeleteAnalysis: (String) -> Unit,
    onFeedback: (String) -> Unit
) {
    val context = LocalContext.current
    val analyses = (analysesState as? UiState.Success)?.data.orEmpty()
    var searchQuery by remember { mutableStateOf("") }
    var filterClass by remember { mutableStateOf<Classification?>(null) }

    val filtered = remember(analyses, searchQuery, filterClass) {
        analyses.filter { item ->
            val matchesClass = filterClass == null || item.parsedClassification == filterClass
            val matchesQuery = searchQuery.isBlank() ||
                item.subjectPreview.contains(searchQuery, true) ||
                item.senderAddress.contains(searchQuery, true) ||
                item.explanation.contains(searchQuery, true)
            matchesClass && matchesQuery
        }
    }

    var pendingPdfItem by remember { mutableStateOf<EmailAnalysis?>(null) }
    val pdfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        val item = pendingPdfItem
        if (uri != null && item != null) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    ReportExporter.writeAnalysisPdf(item, out)
                }
                onFeedback("Analysis PDF exported.")
            } catch (e: Exception) {
                onFeedback("Failed to export PDF: ${e.localizedMessage}")
            }
        }
        pendingPdfItem = null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Detection History (${filtered.size})",
            subtitle = "Private Cloud Firestore records scoped strictly to your account"
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text("Search subject, sender, or findings") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("history_search_input")
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = filterClass == null,
                    onClick = { filterClass = null },
                    label = { Text("All") }
                )
                Classification.entries.forEach { cls ->
                    FilterChip(
                        selected = filterClass == cls,
                        onClick = { filterClass = cls },
                        label = { Text(cls.label) }
                    )
                }
            }
        }

        if (filtered.isEmpty()) {
            EmptyStateCard(
                title = "No Matching Analyses",
                description = "Run a scan or adjust your search filters."
            )
        } else {
            filtered.forEach { item ->
                SectionCard(
                    title = item.subjectPreview.ifBlank { "(No Subject)" },
                    subtitle = "${item.senderAddress} • ${item.parsedSourceModule.label}",
                    headerAction = {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            ClassificationBadge(item.parsedClassification)
                            RiskBadge(item.parsedRiskLevel)
                        }
                    }
                ) {
                    Text(item.explanation, style = MaterialTheme.typography.bodySmall)
                    Text(
                        text = "Spam Probability: ${(item.spamProbability * 100).toInt()}% • Engine: ${item.mlModelUsed}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedButton(
                            onClick = { onCreateInvestigation(item) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Gavel, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("Investigate")
                        }
                        OutlinedButton(
                            onClick = {
                                pendingPdfItem = item
                                pdfLauncher.launch("mailguard_${item.id.take(8)}.pdf")
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("PDF")
                        }
                        IconButton(onClick = { onDeleteAnalysis(item.id) }) {
                            Icon(Icons.Filled.Delete, contentDescription = "Delete analysis", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }
}
