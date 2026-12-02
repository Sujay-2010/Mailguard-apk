package com.example.ui.screens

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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Phishing
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.model.MlAlgorithm
import com.example.data.remote.GeminiPhishingInsight
import com.example.ui.components.ClassificationBadge
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.theme.SecurityDanger
import com.example.ui.theme.SecuritySuccess
import com.example.ui.viewmodel.AsyncActionState
import com.example.ui.viewmodel.SpamDetectionResult

@Composable
fun PhishingIntelligenceScreen(
    phishingState: AsyncActionState<GeminiPhishingInsight>,
    onAnalysePhishing: (subject: String, sender: String, body: String) -> Unit
) {
    var subject by remember { mutableStateOf("") }
    var sender by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Phishing Intelligence",
            subtitle = "Deep detection for credential harvesting, payment fraud, fake account warnings, and impersonation"
        ) {
            OutlinedTextField(
                value = subject,
                onValueChange = { subject = it },
                label = { Text("Subject") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = sender,
                onValueChange = { sender = it },
                label = { Text("Sender Email / Display Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = body,
                onValueChange = { body = it },
                label = { Text("Email Body / Links") },
                minLines = 5,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = { onAnalysePhishing(subject, sender, body) },
                enabled = phishingState !is AsyncActionState.Loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("phishing_analyse_btn")
            ) {
                if (phishingState is AsyncActionState.Loading) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Running Phishing Intelligence...")
                } else {
                    Icon(Icons.Filled.Phishing, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Run Phishing Analysis")
                }
            }
        }

        when (phishingState) {
            is AsyncActionState.Error -> StatusBanner(phishingState.message, isError = true)
            is AsyncActionState.Success -> {
                val r = phishingState.data
                SectionCard(
                    title = "Phishing Intelligence Report",
                    headerAction = { RiskBadge(r.riskLevel) }
                ) {
                    IndicatorFlagRow("Urgent credential requests", r.urgentCredentialRequest)
                    IndicatorFlagRow("Suspicious payment requests", r.suspiciousPaymentRequest)
                    IndicatorFlagRow("Fake account warnings", r.fakeAccountWarning)
                    IndicatorFlagRow("Impersonation language", r.impersonationLanguage)
                    IndicatorFlagRow("Misleading links", r.misleadingLinks)
                    IndicatorFlagRow("Unusual sender domain", r.unusualSenderDomain)
                    IndicatorFlagRow("Suspicious login requests", r.suspiciousLoginRequest)

                    Text("Detailed Intelligence Narrative", style = MaterialTheme.typography.titleSmall)
                    Text(r.detailedReport, style = MaterialTheme.typography.bodyMedium)

                    Text("Recommended Actions", style = MaterialTheme.typography.titleSmall)
                    r.recommendedActions.forEach { Text("✓ $it", style = MaterialTheme.typography.bodySmall) }
                }
            }
            else -> Unit
        }
    }
}

@Composable
private fun IndicatorFlagRow(label: String, flagged: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = if (flagged) Icons.Filled.Warning else Icons.Filled.CheckCircle,
                contentDescription = null,
                tint = if (flagged) SecurityDanger else SecuritySuccess,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = if (flagged) "Detected" else "Not Flagged",
                style = MaterialTheme.typography.labelMedium,
                color = if (flagged) SecurityDanger else SecuritySuccess,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SpamDetectionScreen(
    spamState: AsyncActionState<SpamDetectionResult>,
    onClassifySpam: (subject: String, sender: String, body: String, algorithm: MlAlgorithm) -> Unit
) {
    var subject by remember { mutableStateOf("") }
    var sender by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var selectedAlgo by remember { mutableStateOf(MlAlgorithm.MULTINOMIAL_NAIVE_BAYES) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Spam vs Ham Classification",
            subtitle = "Configurable Python ML classification (Logistic Regression, Multinomial Naive Bayes, Random Forest)"
        ) {
            OutlinedTextField(
                value = subject,
                onValueChange = { subject = it },
                label = { Text("Subject") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = sender,
                onValueChange = { sender = it },
                label = { Text("Sender") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = body,
                onValueChange = { body = it },
                label = { Text("Message Text") },
                minLines = 5,
                modifier = Modifier.fillMaxWidth()
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MlAlgorithm.entries.forEach { algo ->
                    FilterChip(
                        selected = selectedAlgo == algo,
                        onClick = { selectedAlgo = algo },
                        label = { Text(algo.displayName) }
                    )
                }
            }
            Button(
                onClick = { onClassifySpam(subject, sender, body, selectedAlgo) },
                enabled = spamState !is AsyncActionState.Loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("spam_classify_btn")
            ) {
                Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Classify Spam / Ham")
            }
        }

        when (spamState) {
            is AsyncActionState.Error -> StatusBanner(spamState.message, isError = true)
            is AsyncActionState.Success -> {
                val res = spamState.data
                SectionCard(
                    title = "Classification Output",
                    headerAction = { ClassificationBadge(res.predictedClass) }
                ) {
                    if (res.isSimulated) {
                        StatusBanner(res.notes, isWarning = true)
                    } else {
                        StatusBanner(res.notes, isWarning = false)
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("Spam Probability", style = MaterialTheme.typography.labelLarge)
                        Text("${(res.spamProbability * 100).toInt()}%", fontWeight = FontWeight.Bold)
                    }
                    LinearProgressIndicator(
                        progress = { res.spamProbability.toFloat() },
                        modifier = Modifier.fillMaxWidth().height(8.dp)
                    )
                    Text("Confidence: ${res.confidenceLabel}", style = MaterialTheme.typography.bodySmall)
                    Text("Model: ${res.modelName}", style = MaterialTheme.typography.bodySmall)
                    Text("Suspicious Keyword Analysis", style = MaterialTheme.typography.titleSmall)
                    if (res.keywordMatches.isEmpty()) {
                        Text(
                            "No classic spam keywords matched. Remember: absence of keywords does not guarantee safety.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        res.keywordMatches.forEach { (kw, count) ->
                            Text("• \"$kw\" ($count occurrence(s))", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            else -> Unit
        }
    }
}
