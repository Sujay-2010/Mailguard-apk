package com.example.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Phishing
import androidx.compose.material.icons.filled.Report
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.Investigation
import com.example.data.model.RiskLevel
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.DistributionDonutChart
import com.example.ui.components.EmptyStateCard
import com.example.ui.components.KpiMetricCard
import com.example.ui.components.MailGuardCopyrightFooter
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.components.TrendLineChart
import com.example.ui.navigation.AppModule
import com.example.ui.theme.SecurityDanger
import com.example.ui.theme.SecurityInfo
import com.example.ui.theme.SecuritySuccess
import com.example.ui.theme.SecurityWarning
import com.example.ui.viewmodel.UiState
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun OverviewDashboardScreen(
    analysesState: UiState<List<EmailAnalysis>>,
    investigationsState: UiState<List<Investigation>>,
    onNavigate: (AppModule) -> Unit
) {
    val analyses = (analysesState as? UiState.Success)?.data.orEmpty()
    val investigations = (investigationsState as? UiState.Success)?.data.orEmpty()

    val total = analyses.size
    val spamCount = analyses.count { it.parsedClassification == Classification.SPAM }
    val hamCount = analyses.count { it.parsedClassification == Classification.HAM }
    val phishingCount = analyses.count {
        it.parsedClassification == Classification.PHISHING || it.parsedClassification == Classification.SCAM
    }
    val highRiskCount = analyses.count {
        it.parsedRiskLevel == RiskLevel.HIGH || it.parsedRiskLevel == RiskLevel.CRITICAL
    }

    val weeklyTrend = remember(analyses) {
        val fmt = SimpleDateFormat("EEE", Locale.US)
        val dayKeyFmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        val cal = Calendar.getInstance()
        val countsByDay = analyses.groupBy { item ->
            dayKeyFmt.format(item.createdAt?.toDate() ?: Date())
        }.mapValues { it.value.size }

        (6 downTo 0).map { offset ->
            val c = (cal.clone() as Calendar).apply { add(Calendar.DAY_OF_YEAR, -offset) }
            val key = dayKeyFmt.format(c.time)
            fmt.format(c.time) to (countsByDay[key] ?: 0)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Hero Command Banner
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(MaterialTheme.colorScheme.surface)
        ) {
            Image(
                painter = painterResource(id = R.drawable.img_security_hero),
                contentDescription = "MailGuard AI Overview Banner",
                modifier = Modifier
                    .fillMaxWidth()
                    .height(172.dp),
                contentScale = ContentScale.Crop
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(172.dp)
                    .background(
                        Brush.horizontalGradient(
                            listOf(
                                MaterialTheme.colorScheme.primary.copy(alpha = 0.90f),
                                MaterialTheme.colorScheme.secondary.copy(alpha = 0.72f)
                            )
                        )
                    )
                    .padding(20.dp)
            ) {
                Column(
                    modifier = Modifier.align(Alignment.CenterStart),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "MAILGUARD AI COMMAND CENTRE",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.85f)
                    )
                    Text(
                        text = "Detect. Analyse. Protect.",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = { onNavigate(AppModule.EMAIL_SCANNER) },
                            modifier = Modifier.testTag("overview_scan_email_btn"),
                            colors = androidx.compose.material3.ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.surface,
                                contentColor = MaterialTheme.colorScheme.primary
                            )
                        ) {
                            Icon(Icons.Filled.DocumentScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Scan Email")
                        }
                        FilledTonalButton(
                            onClick = { onNavigate(AppModule.INVESTIGATIONS) },
                            modifier = Modifier.testTag("overview_investigations_btn")
                        ) {
                            Text("Cases (${investigations.size})")
                        }
                    }
                }
            }
        }

        if (analysesState is UiState.Error) {
            StatusBanner(text = analysesState.message, isError = true)
        } else if (analysesState is UiState.Loading) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center
            ) {
                CircularProgressIndicator(modifier = Modifier.size(28.dp))
            }
        }

        // KPI Grid
        BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
            val isWide = maxWidth >= 680.dp
            val cards = listOf(
                Triple("Emails Analysed", total.toString(), Icons.Filled.Email to MaterialTheme.colorScheme.primary),
                Triple("Spam Detected", spamCount.toString(), Icons.Filled.Report to SecurityWarning),
                Triple("Ham (No Indicators)", hamCount.toString(), Icons.Filled.CheckCircle to SecuritySuccess),
                Triple("Phishing / Scam", phishingCount.toString(), Icons.Filled.Phishing to SecurityDanger),
                Triple("High-Risk Alerts", highRiskCount.toString(), Icons.Filled.Warning to SecurityInfo)
            )

            if (isWide) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    cards.forEach { (title, value, iconColor) ->
                        KpiMetricCard(
                            label = title,
                            value = value,
                            icon = iconColor.first,
                            accentColor = iconColor.second,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            } else {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                    maxItemsInEachRow = 2
                ) {
                    cards.forEach { (title, value, iconColor) ->
                        KpiMetricCard(
                            label = title,
                            value = value,
                            icon = iconColor.first,
                            accentColor = iconColor.second,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // Quick Module Launchers
        SectionCard(
            title = "Security Modules",
            subtitle = "Jump directly into an inspection or forensic tool"
        ) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                QuickChip("Phishing Intel", Icons.Filled.Phishing) { onNavigate(AppModule.PHISHING_INTEL) }
                QuickChip("Spam ML Check", Icons.Filled.Security) { onNavigate(AppModule.SPAM_DETECTION) }
                QuickChip("URL Scanner", Icons.Filled.Link) { onNavigate(AppModule.URL_SCANNER) }
                QuickChip("Attachment Lab", Icons.Filled.AttachFile) { onNavigate(AppModule.ATTACHMENT_INSPECTOR) }
                QuickChip("Header Forensics", Icons.Filled.Email) { onNavigate(AppModule.HEADER_ANALYZER) }
            }
        }

        // Charts Row
        BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
            val sideBySide = maxWidth >= 720.dp
            if (sideBySide) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(16.dp)
                ) {
                    SectionCard(
                        title = "Weekly Analysis Activity",
                        subtitle = "Last 7 days across your protected workspace",
                        modifier = Modifier.weight(1f)
                    ) {
                        TrendLineChart(points = weeklyTrend)
                    }
                    SectionCard(
                        title = "Classification Distribution",
                        subtitle = "Verified Firestore analysis breakdown",
                        modifier = Modifier.weight(1f)
                    ) {
                        DistributionDonutChart(
                            slices = listOf(
                                Triple("Ham", hamCount, SecuritySuccess),
                                Triple("Spam", spamCount, SecurityWarning),
                                Triple("Phishing/Scam", phishingCount, SecurityDanger),
                                Triple("Suspicious", analyses.count { it.parsedClassification == Classification.SUSPICIOUS }, SecurityInfo)
                            )
                        )
                    }
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    SectionCard(
                        title = "Weekly Analysis Activity",
                        subtitle = "Last 7 days across your protected workspace"
                    ) {
                        TrendLineChart(points = weeklyTrend)
                    }
                    SectionCard(
                        title = "Classification Distribution",
                        subtitle = "Verified Firestore analysis breakdown"
                    ) {
                        DistributionDonutChart(
                            slices = listOf(
                                Triple("Ham", hamCount, SecuritySuccess),
                                Triple("Spam", spamCount, SecurityWarning),
                                Triple("Phishing/Scam", phishingCount, SecurityDanger),
                                Triple("Suspicious", analyses.count { it.parsedClassification == Classification.SUSPICIOUS }, SecurityInfo)
                            )
                        )
                    }
                }
            }
        }

        // Recent Detections
        if (analyses.isEmpty()) {
            EmptyStateCard(
                title = "No Emails Analysed Yet",
                description = "Run your first scan in Email Scanner, URL Security Scanner, or Bulk CSV Analysis to populate live threat telemetry."
            )
        } else {
            SectionCard(
                title = "Recent Security Detections",
                subtitle = "Tap any scan to review in Detection History",
                headerAction = {
                    FilledTonalButton(onClick = { onNavigate(AppModule.HISTORY) }) {
                        Text("View All")
                    }
                }
            ) {
                analyses.take(5).forEach { item ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                            .clickable { onNavigate(AppModule.HISTORY) }
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = item.subjectPreview.ifBlank { "(No Subject)" },
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = item.senderAddress,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            ClassificationBadge(item.parsedClassification)
                            RiskBadge(item.parsedRiskLevel)
                        }
                    }
                }
            }
        }

        MailGuardCopyrightFooter()
    }
}

@Composable
private fun QuickChip(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    onClick: () -> Unit
) {
    FilledTonalButton(onClick = onClick) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(modifier = Modifier.width(6.dp))
        Text(label)
    }
}
