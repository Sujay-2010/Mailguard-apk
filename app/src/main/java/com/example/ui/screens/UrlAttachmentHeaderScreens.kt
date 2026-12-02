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
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Link
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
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
import com.example.data.model.AttachmentInspectionResult
import com.example.data.model.EmailHeaderReport
import com.example.data.model.UrlInspectionResult
import com.example.security.DeterministicAnalyzers
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionCard
import com.example.ui.components.StatusBanner
import com.example.ui.viewmodel.AsyncActionState

@Composable
fun UrlSecurityScannerScreen(
    urlState: AsyncActionState<List<UrlInspectionResult>>,
    onInspectUrls: (String) -> Unit
) {
    var urlInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "URL Security Scanner",
            subtitle = "Inspect HTTPS, domain structure, lookalike typosquatting, redirects, and threat reputation without opening destinations"
        ) {
            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                label = { Text("URL(s) to Inspect (one per line)") },
                placeholder = { Text("https://example.com/login\nhttp://paypa1-verify.tk/auth?redirect=...") },
                minLines = 3,
                maxLines = 6,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("url_scanner_input")
            )
            Button(
                onClick = { onInspectUrls(urlInput) },
                enabled = urlState !is AsyncActionState.Loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("url_scanner_btn")
            ) {
                if (urlState is AsyncActionState.Loading) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = MaterialTheme.colorScheme.onPrimary, strokeWidth = 2.dp)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Inspecting URLs...")
                } else {
                    Icon(Icons.Filled.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Examine URLs Safely")
                }
            }
        }

        when (urlState) {
            is AsyncActionState.Error -> StatusBanner(urlState.message, isError = true)
            is AsyncActionState.Success -> {
                urlState.data.forEach { res ->
                    SectionCard(
                        title = res.normalizedHost,
                        subtitle = res.rawUrl,
                        headerAction = { RiskBadge(res.riskLevel) }
                    ) {
                        Text("HTTPS Encryption: ${if (res.usesHttps) "Yes" else "No (Unencrypted HTTP)"}", style = MaterialTheme.typography.bodySmall)
                        Text("Lookalike Brand Target: ${res.lookalikeTarget ?: "None detected"}", style = MaterialTheme.typography.bodySmall)
                        Text("Redirect Query Pattern: ${if (res.hasRedirectParam) "Detected" else "None"}", style = MaterialTheme.typography.bodySmall)
                        Text("Risk Score: ${res.riskScore}/100", style = MaterialTheme.typography.labelLarge)
                        StatusBanner(
                            text = "External Reputation: ${res.externalReputationStatus}",
                            isWarning = res.externalReputationStatus.startsWith("Unavailable")
                        )
                        Text(res.summary, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            else -> Unit
        }
    }
}

@Composable
fun AttachmentInspectorScreen(
    attachmentState: AsyncActionState<AttachmentInspectionResult>,
    onInspectAttachment: (ContentResolver, Uri) -> Unit
) {
    val context = LocalContext.current
    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onInspectAttachment(context.contentResolver, uri)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Attachment Inspector",
            subtitle = "Zero-execution inspection: file extension, magic bytes, MIME verification, and SHA-256 hash"
        ) {
            StatusBanner(
                text = "Uploaded attachments are read as byte streams solely for hashing and signature inspection. MailGuard AI never executes attachments.",
                isWarning = false
            )
            Button(
                onClick = { filePicker.launch(arrayOf("*/*")) },
                enabled = attachmentState !is AsyncActionState.Loading,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("attachment_pick_btn")
            ) {
                Icon(Icons.Filled.AttachFile, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Select Attachment to Inspect")
            }
        }

        when (attachmentState) {
            is AsyncActionState.Error -> StatusBanner(attachmentState.message, isError = true)
            is AsyncActionState.Loading -> CircularProgressIndicator()
            is AsyncActionState.Success -> {
                val r = attachmentState.data
                SectionCard(
                    title = r.fileName,
                    subtitle = "Size: ${r.sizeBytes} bytes • Ext: .${r.extension}",
                    headerAction = { RiskBadge(r.riskLevel) }
                ) {
                    Text("Reported MIME Type: ${r.reportedMimeType}", style = MaterialTheme.typography.bodySmall)
                    Text("Magic-Byte Signature: ${r.magicSignatureMatch}", style = MaterialTheme.typography.bodySmall)
                    Text("Double Extension Spoofing: ${if (r.doubleExtensionDetected) "YES (High Risk)" else "No"}", style = MaterialTheme.typography.bodySmall)
                    Text("SHA-256 Digest:", style = MaterialTheme.typography.labelLarge)
                    Text(r.sha256, style = MaterialTheme.typography.labelSmall)
                    StatusBanner(text = "Malware Scan Status: ${r.malwareScanStatus}", isWarning = true)
                    if (r.riskIndicators.isNotEmpty()) {
                        Text("Risk Indicators", style = MaterialTheme.typography.titleSmall)
                        r.riskIndicators.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    }
                    Text(r.explanation, style = MaterialTheme.typography.bodyMedium)
                }
            }
            else -> Unit
        }
    }
}

@Composable
fun EmailHeaderAnalyzerScreen(
    headerState: AsyncActionState<EmailHeaderReport>,
    onAnalyzeHeaders: (String) -> Unit
) {
    val context = LocalContext.current
    var rawHeaders by remember { mutableStateOf("") }

    val emlHeaderPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val raw = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }.orEmpty()
            rawHeaders = DeterministicAnalyzers.parseEmlContent(raw).rawHeaders
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        SectionCard(
            title = "Email Header Analyzer",
            subtitle = "Parse From, Reply-To, Return-Path, Received hops, SPF, DKIM, and DMARC without fabricating missing verdicts"
        ) {
            OutlinedTextField(
                value = rawHeaders,
                onValueChange = { rawHeaders = it },
                label = { Text("Raw RFC-5322 Email Headers") },
                placeholder = { Text("Paste Authentication-Results, From, Reply-To, Return-Path, Received headers...") },
                minLines = 6,
                maxLines = 12,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("header_raw_input")
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { onAnalyzeHeaders(rawHeaders) },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("header_analyse_btn")
                ) {
                    Icon(Icons.Filled.Email, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Analyse Headers")
                }
                OutlinedButton(
                    onClick = { emlHeaderPicker.launch(arrayOf("message/rfc822", "text/plain", "*/*")) },
                    modifier = Modifier.height(48.dp)
                ) {
                    Icon(Icons.Filled.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Load .eml")
                }
            }
        }

        when (headerState) {
            is AsyncActionState.Error -> StatusBanner(headerState.message, isError = true)
            is AsyncActionState.Success -> {
                val h = headerState.data
                SectionCard(
                    title = "Header Forensics Report",
                    headerAction = { RiskBadge(h.riskLevel) }
                ) {
                    Text("From: ${h.fromHeader}", style = MaterialTheme.typography.bodySmall)
                    Text("Reply-To: ${h.replyToHeader}", style = MaterialTheme.typography.bodySmall)
                    Text("Return-Path: ${h.returnPathHeader}", style = MaterialTheme.typography.bodySmall)
                    Text("Sender Domain: ${h.fromDomain}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)

                    Text("Authentication Verdicts", style = MaterialTheme.typography.titleSmall)
                    Text("• SPF: ${h.spfResult.label}", style = MaterialTheme.typography.bodySmall)
                    Text("• DKIM: ${h.dkimResult.label}", style = MaterialTheme.typography.bodySmall)
                    Text("• DMARC: ${h.dmarcResult.label}", style = MaterialTheme.typography.bodySmall)

                    if (h.inconsistencies.isNotEmpty()) {
                        Text("Authentication & Alignment Inconsistencies", style = MaterialTheme.typography.titleSmall)
                        h.inconsistencies.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    }

                    if (h.receivedHops.isNotEmpty()) {
                        Text("Received Trace (${h.receivedHops.size} hop(s))", style = MaterialTheme.typography.titleSmall)
                        h.receivedHops.take(8).forEachIndexed { idx, hop ->
                            Text("${idx + 1}. $hop", style = MaterialTheme.typography.labelSmall)
                        }
                    }

                    Text(h.explanation, style = MaterialTheme.typography.bodyMedium)
                }
            }
            else -> Unit
        }
    }
}
