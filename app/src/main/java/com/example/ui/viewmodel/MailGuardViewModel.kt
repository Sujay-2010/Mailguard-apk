package com.example.ui.viewmodel

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.model.AttachmentInspectionResult
import com.example.data.model.BulkAnalysisSummary
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.EmailHeaderReport
import com.example.data.model.EmailScanReport
import com.example.data.model.Investigation
import com.example.data.model.InvestigationStatus
import com.example.data.model.MlAlgorithm
import com.example.data.model.ModelMetadata
import com.example.data.model.NotificationSeverity
import com.example.data.model.RiskLevel
import com.example.data.model.SecurityNotification
import com.example.data.model.SourceModule
import com.example.data.model.ThreatIntelLookupResponse
import com.example.data.model.UrlInspectionResult
import com.example.data.model.UserPreferences
import com.example.data.model.UserProfile
import com.example.data.remote.GeminiPhishingInsight
import com.example.data.remote.GeminiSecurityService
import com.example.data.remote.PythonMlServiceClient
import com.example.data.repository.MailGuardRepository
import com.example.security.DeterministicAnalyzers
import com.example.security.InputSanitizer
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed interface UiState<out T> {
    data object Loading : UiState<Nothing>
    data class Success<T>(val data: T) : UiState<T>
    data class Error(val message: String) : UiState<Nothing>
}

sealed interface AsyncActionState<out T> {
    data object Idle : AsyncActionState<Nothing>
    data object Loading : AsyncActionState<Nothing>
    data class Success<T>(val data: T) : AsyncActionState<T>
    data class Error(val message: String) : AsyncActionState<Nothing>
}

data class SpamDetectionResult(
    val predictedClass: Classification,
    val spamProbability: Double,
    val confidenceLabel: String,
    val keywordMatches: List<Pair<String, Int>>,
    val modelName: String,
    val isSimulated: Boolean,
    val notes: String
)

class MailGuardViewModel(
    private val repository: MailGuardRepository,
    private val geminiService: GeminiSecurityService,
    private val mlClient: PythonMlServiceClient,
    private val currentUserId: String,
    private val auth: FirebaseAuth = Firebase.auth
) : ViewModel() {

    private fun <T> Flow<T>.toUiStateFlow(initial: UiState<T> = UiState.Loading): StateFlow<UiState<T>> =
        map<T, UiState<T>> { UiState.Success(it) }
            .catch { error ->
                val firestoreError = generateSequence(error) { it.cause }
                    .filterIsInstance<FirebaseFirestoreException>()
                    .firstOrNull()
                if (firestoreError == null && error is CancellationException) throw error
                val root = firestoreError ?: error
                emit(UiState.Error(root.localizedMessage ?: "Failed to load data"))
            }
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(5000L),
                initialValue = initial
            )

    val userProfileState: StateFlow<UiState<UserProfile?>> =
        repository.observeUserProfile(currentUserId).toUiStateFlow()

    val preferencesState: StateFlow<UiState<UserPreferences?>> =
        repository.observePreferences(currentUserId).toUiStateFlow()

    val analysesState: StateFlow<UiState<List<EmailAnalysis>>> =
        repository.observeAnalyses(currentUserId).toUiStateFlow()

    val investigationsState: StateFlow<UiState<List<Investigation>>> =
        repository.observeInvestigations(currentUserId).toUiStateFlow()

    val notificationsState: StateFlow<UiState<List<SecurityNotification>>> =
        repository.observeNotifications(currentUserId).toUiStateFlow()

    val modelMetadataState: StateFlow<UiState<List<ModelMetadata>>> =
        repository.observeModelMetadata(currentUserId).toUiStateFlow()

    // Module interactive states
    private val _emailScanState = MutableStateFlow<AsyncActionState<EmailScanReport>>(AsyncActionState.Idle)
    val emailScanState: StateFlow<AsyncActionState<EmailScanReport>> = _emailScanState.asStateFlow()

    private val _spamDetectState = MutableStateFlow<AsyncActionState<SpamDetectionResult>>(AsyncActionState.Idle)
    val spamDetectState: StateFlow<AsyncActionState<SpamDetectionResult>> = _spamDetectState.asStateFlow()

    private val _phishingState = MutableStateFlow<AsyncActionState<GeminiPhishingInsight>>(AsyncActionState.Idle)
    val phishingState: StateFlow<AsyncActionState<GeminiPhishingInsight>> = _phishingState.asStateFlow()

    private val _urlScanState = MutableStateFlow<AsyncActionState<List<UrlInspectionResult>>>(AsyncActionState.Idle)
    val urlScanState: StateFlow<AsyncActionState<List<UrlInspectionResult>>> = _urlScanState.asStateFlow()

    private val _attachmentState = MutableStateFlow<AsyncActionState<AttachmentInspectionResult>>(AsyncActionState.Idle)
    val attachmentState: StateFlow<AsyncActionState<AttachmentInspectionResult>> = _attachmentState.asStateFlow()

    private val _headerState = MutableStateFlow<AsyncActionState<EmailHeaderReport>>(AsyncActionState.Idle)
    val headerState: StateFlow<AsyncActionState<EmailHeaderReport>> = _headerState.asStateFlow()

    private val _bulkProgress = MutableStateFlow(0f)
    val bulkProgress: StateFlow<Float> = _bulkProgress.asStateFlow()

    private val _bulkState = MutableStateFlow<AsyncActionState<BulkAnalysisSummary>>(AsyncActionState.Idle)
    val bulkState: StateFlow<AsyncActionState<BulkAnalysisSummary>> = _bulkState.asStateFlow()

    private val _threatIntelLookupState = MutableStateFlow<AsyncActionState<ThreatIntelLookupResponse>>(AsyncActionState.Idle)
    val threatIntelLookupState: StateFlow<AsyncActionState<ThreatIntelLookupResponse>> = _threatIntelLookupState.asStateFlow()

    private val _mlConnectionStatus = MutableStateFlow<AsyncActionState<String>>(AsyncActionState.Idle)
    val mlConnectionStatus: StateFlow<AsyncActionState<String>> = _mlConnectionStatus.asStateFlow()

    private val _snackbarMessage = MutableStateFlow<String?>(null)
    val snackbarMessage: StateFlow<String?> = _snackbarMessage.asStateFlow()

    init {
        viewModelScope.launch {
            auth.currentUser?.let { user ->
                repository.ensureUserInitialized(user)
            }
        }
    }

    fun clearSnackbar() {
        _snackbarMessage.value = null
    }

    fun scanEmail(
        subject: String,
        sender: String,
        body: String,
        selectedAlgorithm: MlAlgorithm = MlAlgorithm.RANDOM_FOREST
    ) {
        val cleanSubject = InputSanitizer.sanitizeSingleLine(subject, 200)
        val cleanSender = InputSanitizer.sanitizeSingleLine(sender, 200)
        val cleanBody = InputSanitizer.sanitizeText(body, 20_000)

        if (cleanBody.isBlank() && cleanSubject.isBlank()) {
            _emailScanState.value = AsyncActionState.Error("Please enter an email subject or body content to analyse.")
            return
        }

        viewModelScope.launch {
            _emailScanState.value = AsyncActionState.Loading
            try {
                val prefs = (preferencesState.value as? UiState.Success)?.data
                val local = withContext(Dispatchers.Default) {
                    DeterministicAnalyzers.analyzeEmailHeuristics(cleanSubject, cleanSender, cleanBody)
                }

                // Attempt external Python ML prediction if user configured endpoint
                val mlUrl = prefs?.mlServiceBaseUrl?.takeIf { it.isNotBlank() }
                val mlResult = if (mlUrl != null) {
                    mlClient.predictWithModel(mlUrl, selectedAlgorithm, cleanSubject, cleanSender, cleanBody).getOrNull()
                } else null

                val mlModelLabel = if (mlResult != null) {
                    "${mlResult.model_name} (External Python ML)"
                } else {
                    "Preliminary Heuristic Estimator (Python ML Disconnected)"
                }
                val isSimulatedMl = mlResult == null

                // Call Gemini AI via Firebase AI Logic
                val geminiRes = geminiService.analyzeEmail(
                    subject = cleanSubject,
                    sender = cleanSender,
                    body = cleanBody,
                    localIndicators = local.phishingIndicators,
                    extractedUrls = local.extractedUrls.map { it.rawUrl }
                )

                val aiInsight = geminiRes.getOrNull()
                val finalClass = aiInsight?.classification ?: local.preliminaryClass
                val finalRisk = aiInsight?.riskLevel ?: local.preliminaryRisk
                val finalProb = mlResult?.spam_probability?.coerceIn(0.0, 1.0)
                    ?: aiInsight?.spamProbability
                    ?: local.preliminarySpamProb

                val mergedIndicators = (local.phishingIndicators + (aiInsight?.phishingIndicators ?: emptyList()))
                    .distinct()
                    .take(25)

                val explanationText = aiInsight?.explanation ?: buildString {
                    append("Gemini AI explanation unavailable (${geminiRes.exceptionOrNull()?.localizedMessage ?: "network error"}). ")
                    if (mergedIndicators.isEmpty()) {
                        append("Deterministic scan found no known malicious indicators; however, absence of indicators never guarantees a message is safe.")
                    } else {
                        append("Deterministic scan detected ${mergedIndicators.size} indicator(s): ${mergedIndicators.joinToString("; ")}.")
                    }
                }

                val actions = aiInsight?.recommendedActions ?: listOf(
                    "Do not click unverified links or download unexpected attachments.",
                    "Verify the sender via a separate trusted communication channel."
                )

                val storeFull = prefs?.storeFullEmailBody == true
                val snippetToSave = if (storeFull) cleanBody.take(1900) else cleanBody.take(240)
                val sha256 = InputSanitizer.sha256Hex("$cleanSubject\n$cleanSender\n$cleanBody")

                val analysisEntity = EmailAnalysis(
                    userId = currentUserId,
                    subjectPreview = cleanSubject.ifBlank { "(No Subject)" },
                    senderAddress = cleanSender.ifBlank { "(Unknown Sender)" },
                    senderDomain = local.senderDomain,
                    bodySha256 = sha256,
                    snippet = snippetToSave,
                    classification = finalClass.name,
                    riskLevel = finalRisk.name,
                    spamProbability = finalProb,
                    phishingIndicators = mergedIndicators,
                    suspiciousPhrases = local.suspiciousPhrases,
                    urlIndicators = local.extractedUrls.map { "${it.rawUrl} (${it.riskLevel.label})" }.take(25),
                    explanation = explanationText,
                    recommendedActions = actions,
                    sourceModule = SourceModule.EMAIL_SCANNER.name,
                    mlModelUsed = mlModelLabel,
                    mlPredictionSimulated = isSimulatedMl
                )

                val savedId = repository.saveAnalysis(analysisEntity).getOrNull()

                if ((finalRisk == RiskLevel.HIGH || finalRisk == RiskLevel.CRITICAL) && (prefs?.notifyHighRisk != false)) {
                    repository.createNotification(
                        SecurityNotification(
                            userId = currentUserId,
                            title = "${finalRisk.label} ${finalClass.label} Detected",
                            message = "From ${cleanSender.ifBlank { "unknown sender" }} — ${cleanSubject.ifBlank { "No subject" }}",
                            severity = if (finalRisk == RiskLevel.CRITICAL) NotificationSeverity.CRITICAL.name else NotificationSeverity.WARNING.name,
                            category = "THREAT_ALERT",
                            readFlag = false,
                            relatedAnalysisId = savedId
                        )
                    )
                }

                val confidenceText = if (mlResult != null) {
                    "${(mlResult.confidence * 100).toInt()}% (Verified Python ML)"
                } else {
                    "Preliminary Heuristic (${(finalProb * 100).toInt()}% risk index)"
                }

                _emailScanState.value = AsyncActionState.Success(
                    EmailScanReport(
                        subject = cleanSubject.ifBlank { "(No Subject)" },
                        senderAddress = cleanSender.ifBlank { "(Unknown)" },
                        senderDomain = local.senderDomain.ifBlank { "Unknown" },
                        bodySha256 = sha256,
                        snippet = cleanBody.take(300),
                        classification = finalClass,
                        riskLevel = finalRisk,
                        spamProbability = finalProb,
                        confidenceLabel = confidenceText,
                        phishingIndicators = mergedIndicators,
                        suspiciousPhrases = local.suspiciousPhrases,
                        urlResults = local.extractedUrls,
                        keywordMatches = local.keywordMatches,
                        aiExplanation = explanationText,
                        aiPowered = aiInsight != null,
                        recommendedActions = actions,
                        mlModelUsed = mlModelLabel,
                        mlPredictionSimulated = isSimulatedMl,
                        savedAnalysisId = savedId
                    )
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _emailScanState.value = AsyncActionState.Error(e.localizedMessage ?: "Email analysis failed.")
            }
        }
    }

    fun runSpamDetection(
        subject: String,
        sender: String,
        body: String,
        algorithm: MlAlgorithm
    ) {
        val cleanSubject = InputSanitizer.sanitizeSingleLine(subject, 200)
        val cleanSender = InputSanitizer.sanitizeSingleLine(sender, 200)
        val cleanBody = InputSanitizer.sanitizeText(body, 20_000)
        if (cleanBody.isBlank() && cleanSubject.isBlank()) {
            _spamDetectState.value = AsyncActionState.Error("Enter email subject or body text to classify.")
            return
        }

        viewModelScope.launch {
            _spamDetectState.value = AsyncActionState.Loading
            try {
                val prefs = (preferencesState.value as? UiState.Success)?.data
                val local = withContext(Dispatchers.Default) {
                    DeterministicAnalyzers.analyzeEmailHeuristics(cleanSubject, cleanSender, cleanBody)
                }

                val mlUrl = prefs?.mlServiceBaseUrl?.takeIf { it.isNotBlank() }
                if (mlUrl != null) {
                    val mlRes = mlClient.predictWithModel(mlUrl, algorithm, cleanSubject, cleanSender, cleanBody)
                    mlRes.onSuccess { pred ->
                        val cls = if (pred.predicted_class.equals("spam", true)) Classification.SPAM else Classification.HAM
                        _spamDetectState.value = AsyncActionState.Success(
                            SpamDetectionResult(
                                predictedClass = cls,
                                spamProbability = pred.spam_probability.coerceIn(0.0, 1.0),
                                confidenceLabel = "${(pred.confidence * 100).toInt()}% Confidence",
                                keywordMatches = local.keywordMatches,
                                modelName = "${pred.model_name} ${pred.model_version.orEmpty()}".trim(),
                                isSimulated = false,
                                notes = "Live inference from connected external Python ML service."
                            )
                        )
                        return@launch
                    }
                }

                val spamCls = if (local.preliminarySpamProb >= 0.5) Classification.SPAM else Classification.HAM
                _spamDetectState.value = AsyncActionState.Success(
                    SpamDetectionResult(
                        predictedClass = spamCls,
                        spamProbability = local.preliminarySpamProb,
                        confidenceLabel = "Preliminary Heuristic Estimate",
                        keywordMatches = local.keywordMatches,
                        modelName = "${algorithm.displayName} (Simulated Fallback — Service Not Connected)",
                        isSimulated = true,
                        notes = "External Python ML service is not connected. Showing preliminary keyword/heuristic scoring. Connect your Scikit-learn API in Model Laboratory or Settings for trained ${algorithm.displayName} inference."
                    )
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _spamDetectState.value = AsyncActionState.Error(e.localizedMessage ?: "Spam classification failed.")
            }
        }
    }

    fun runPhishingIntelligence(subject: String, sender: String, body: String) {
        val cleanSubject = InputSanitizer.sanitizeSingleLine(subject, 200)
        val cleanSender = InputSanitizer.sanitizeSingleLine(sender, 200)
        val cleanBody = InputSanitizer.sanitizeText(body, 20_000)
        if (cleanBody.isBlank() && cleanSubject.isBlank()) {
            _phishingState.value = AsyncActionState.Error("Enter email content for phishing intelligence.")
            return
        }

        viewModelScope.launch {
            _phishingState.value = AsyncActionState.Loading
            val result = geminiService.analyzePhishing(cleanSubject, cleanSender, cleanBody)
            result.onSuccess { insight ->
                _phishingState.value = AsyncActionState.Success(insight)
                repository.saveAnalysis(
                    EmailAnalysis(
                        userId = currentUserId,
                        subjectPreview = cleanSubject.ifBlank { "(Phishing Check)" },
                        senderAddress = cleanSender.ifBlank { "(Unknown)" },
                        senderDomain = DeterministicAnalyzers.extractDomain(cleanSender),
                        bodySha256 = InputSanitizer.sha256Hex(cleanBody),
                        snippet = cleanBody.take(240),
                        classification = if (insight.riskLevel.weight >= 3) Classification.PHISHING.name else Classification.SUSPICIOUS.name,
                        riskLevel = insight.riskLevel.name,
                        spamProbability = when (insight.riskLevel) {
                            RiskLevel.CRITICAL -> 0.92
                            RiskLevel.HIGH -> 0.78
                            RiskLevel.MEDIUM -> 0.45
                            RiskLevel.LOW -> 0.15
                        },
                        phishingIndicators = buildList {
                            if (insight.urgentCredentialRequest) add("Urgent credential request")
                            if (insight.suspiciousPaymentRequest) add("Suspicious payment request")
                            if (insight.fakeAccountWarning) add("Fake account warning")
                            if (insight.impersonationLanguage) add("Impersonation language")
                            if (insight.misleadingLinks) add("Misleading links")
                            if (insight.unusualSenderDomain) add("Unusual sender domain")
                            if (insight.suspiciousLoginRequest) add("Suspicious login request")
                        },
                        explanation = insight.detailedReport,
                        recommendedActions = insight.recommendedActions,
                        sourceModule = SourceModule.PHISHING_INTEL.name,
                        mlModelUsed = "Gemini Phishing Intelligence",
                        mlPredictionSimulated = false
                    )
                )
            }.onFailure { err ->
                _phishingState.value = AsyncActionState.Error(err.localizedMessage ?: "Phishing analysis failed.")
            }
        }
    }

    fun inspectUrls(rawInput: String) {
        val lines = rawInput.lines().map { it.trim() }.filter { it.isNotBlank() }.take(15)
        if (lines.isEmpty()) {
            _urlScanState.value = AsyncActionState.Error("Enter one or more URLs to inspect.")
            return
        }
        viewModelScope.launch {
            _urlScanState.value = AsyncActionState.Loading
            try {
                val prefs = (preferencesState.value as? UiState.Success)?.data
                val threatUrl = prefs?.threatIntelBaseUrl?.takeIf { it.isNotBlank() }
                val results = lines.map { url ->
                    val extOverride = if (threatUrl != null) {
                        mlClient.queryThreatIntel(threatUrl, url).fold(
                            onSuccess = { "${it.provider}: ${it.verdict}" },
                            onFailure = { "External lookup error: ${it.localizedMessage}" }
                        )
                    } else null
                    withContext(Dispatchers.Default) {
                        DeterministicAnalyzers.inspectUrl(url, externalIntelConfigured = threatUrl != null, externalStatusOverride = extOverride)
                    }
                }
                _urlScanState.value = AsyncActionState.Success(results)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _urlScanState.value = AsyncActionState.Error(e.localizedMessage ?: "URL inspection failed.")
            }
        }
    }

    fun inspectAttachment(contentResolver: ContentResolver, uri: Uri) {
        viewModelScope.launch {
            _attachmentState.value = AsyncActionState.Loading
            try {
                val result = withContext(Dispatchers.IO) {
                    var name = "attachment.bin"
                    var size = 0L
                    contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                        if (cursor.moveToFirst()) {
                            if (nameIdx >= 0) name = cursor.getString(nameIdx) ?: name
                            if (sizeIdx >= 0) size = cursor.getLong(sizeIdx)
                        }
                    }
                    val mime = contentResolver.getType(uri) ?: "application/octet-stream"
                    val stream = contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException("Unable to open selected file.")
                    DeterministicAnalyzers.inspectAttachmentStream(name, mime, size, stream)
                }
                _attachmentState.value = AsyncActionState.Success(result)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _attachmentState.value = AsyncActionState.Error(e.localizedMessage ?: "Attachment inspection failed.")
            }
        }
    }

    fun analyzeHeaders(rawHeaders: String) {
        if (rawHeaders.isBlank()) {
            _headerState.value = AsyncActionState.Error("Paste raw email headers or import an .eml file first.")
            return
        }
        viewModelScope.launch {
            _headerState.value = AsyncActionState.Loading
            val report = withContext(Dispatchers.Default) {
                DeterministicAnalyzers.analyzeEmailHeaders(rawHeaders)
            }
            _headerState.value = AsyncActionState.Success(report)
        }
    }

    fun processBulkCsv(contentResolver: ContentResolver, uri: Uri) {
        viewModelScope.launch {
            _bulkState.value = AsyncActionState.Loading
            _bulkProgress.value = 0.25f
            try {
                val summary = withContext(Dispatchers.IO) {
                    var name = "bulk_emails.csv"
                    contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (cursor.moveToFirst() && nameIdx >= 0) {
                            name = cursor.getString(nameIdx) ?: name
                        }
                    }
                    if (!name.lowercase(Locale.US).endsWith(".csv")) {
                        val mime = contentResolver.getType(uri).orEmpty()
                        if (!mime.contains("csv", true) && !mime.contains("text", true)) {
                            throw IllegalArgumentException("Unsupported file type ($name). Please select a .csv file.")
                        }
                    }
                    val raw = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: throw IllegalStateException("Unable to read CSV file.")
                    _bulkProgress.value = 0.65f
                    DeterministicAnalyzers.processBulkCsv(name, raw)
                }
                _bulkProgress.value = 1f
                _bulkState.value = AsyncActionState.Success(summary)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _bulkProgress.value = 0f
                _bulkState.value = AsyncActionState.Error(e.localizedMessage ?: "Bulk CSV processing failed.")
            }
        }
    }

    fun lookupThreatIntel(indicator: String) {
        val clean = InputSanitizer.sanitizeSingleLine(indicator, 300)
        if (clean.isBlank()) {
            _threatIntelLookupState.value = AsyncActionState.Error("Enter a domain, URL, or SHA-256 hash to look up.")
            return
        }
        viewModelScope.launch {
            val prefs = (preferencesState.value as? UiState.Success)?.data
            val baseUrl = prefs?.threatIntelBaseUrl?.takeIf { it.isNotBlank() }
            if (baseUrl == null) {
                _threatIntelLookupState.value = AsyncActionState.Error(
                    "External threat intelligence provider unavailable. Configure an authorized HTTPS Threat Intel endpoint in Settings to query live reputation feeds."
                )
                return@launch
            }
            _threatIntelLookupState.value = AsyncActionState.Loading
            val res = mlClient.queryThreatIntel(baseUrl, clean)
            _threatIntelLookupState.value = res.fold(
                onSuccess = { AsyncActionState.Success(it) },
                onFailure = { AsyncActionState.Error(it.localizedMessage ?: "Lookup failed.") }
            )
        }
    }

    fun createInvestigationFromAnalysis(analysis: EmailAnalysis) {
        viewModelScope.launch {
            val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
            val inv = Investigation(
                userId = currentUserId,
                caseCode = "INV-$stamp",
                analysisId = analysis.id.takeIf { it.isNotBlank() },
                title = "Case: ${analysis.subjectPreview.take(80)}",
                emailSubject = analysis.subjectPreview,
                senderAddress = analysis.senderAddress,
                contentSnippet = analysis.snippet,
                classification = analysis.classification,
                riskLevel = analysis.riskLevel,
                evidenceIndicators = (analysis.phishingIndicators + analysis.urlIndicators).distinct().take(25),
                riskAssessment = analysis.explanation.take(1800),
                notes = "Created from ${analysis.parsedSourceModule.label}.",
                status = InvestigationStatus.OPEN.name,
                timelineEvents = listOf("Opened investigation from ${analysis.parsedSourceModule.label} on $stamp")
            )
            repository.createInvestigation(inv)
                .onSuccess { _snackbarMessage.value = "Investigation ${inv.caseCode} created." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Failed to create investigation." }
        }
    }

    fun updateInvestigation(
        investigation: Investigation,
        title: String,
        notes: String,
        newStatus: InvestigationStatus,
        newEvent: String?
    ) {
        if (investigation.parsedStatus == InvestigationStatus.CLOSED) {
            _snackbarMessage.value = "Closed investigations are locked and cannot be modified."
            return
        }
        viewModelScope.launch {
            val updatedTimeline = if (!newEvent.isNullOrBlank()) {
                (investigation.timelineEvents + newEvent).takeLast(30)
            } else {
                investigation.timelineEvents
            }
            repository.updateInvestigation(
                investigationId = investigation.id,
                title = title,
                notes = notes,
                status = newStatus,
                riskAssessment = investigation.riskAssessment,
                evidenceIndicators = investigation.evidenceIndicators,
                timelineEvents = updatedTimeline
            ).onSuccess {
                _snackbarMessage.value = "Investigation updated."
            }.onFailure {
                _snackbarMessage.value = it.localizedMessage ?: "Failed to update investigation."
            }
        }
    }

    fun deleteInvestigation(id: String) {
        viewModelScope.launch {
            repository.deleteInvestigation(id)
                .onSuccess { _snackbarMessage.value = "Investigation deleted." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Delete failed." }
        }
    }

    fun deleteAnalysis(id: String) {
        viewModelScope.launch {
            repository.deleteAnalysis(id)
                .onSuccess { _snackbarMessage.value = "Analysis deleted." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Delete failed." }
        }
    }

    fun purgeAllAnalyses() {
        viewModelScope.launch {
            repository.purgeAllUserAnalyses()
                .onSuccess { count -> _snackbarMessage.value = "Purged $count analysis record(s)." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Purge failed." }
        }
    }

    fun applyRetentionCleanup(days: Long) {
        viewModelScope.launch {
            repository.purgeExpiredAnalyses(days)
                .onSuccess { count -> _snackbarMessage.value = "Removed $count record(s) older than $days days." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Cleanup failed." }
        }
    }

    fun markNotificationRead(notificationId: String) {
        viewModelScope.launch {
            repository.markNotificationRead(notificationId, true)
        }
    }

    fun testAndSyncMlService(baseUrl: String) {
        viewModelScope.launch {
            _mlConnectionStatus.value = AsyncActionState.Loading
            val testRes = mlClient.testConnection(baseUrl)
            if (testRes.isFailure) {
                _mlConnectionStatus.value = AsyncActionState.Error(
                    testRes.exceptionOrNull()?.localizedMessage ?: "Failed to connect."
                )
                return@launch
            }
            val modelsRes = mlClient.fetchModelsMetadata(baseUrl)
            modelsRes.onSuccess { payload ->
                payload.models.forEach { dto ->
                    repository.upsertModelMetadata(
                        ModelMetadata(
                            userId = currentUserId,
                            modelKey = dto.model_key,
                            displayName = dto.display_name,
                            algorithm = MlAlgorithm.fromRaw(dto.algorithm).name,
                            version = dto.version,
                            endpointUrl = baseUrl.trim().take(300),
                            metricsAvailable = true,
                            lastTrainingDate = dto.last_training_date,
                            datasetName = dto.dataset_name,
                            datasetSize = dto.dataset_size,
                            accuracy = dto.accuracy,
                            precision = dto.precision,
                            recall = dto.recall,
                            f1Score = dto.f1_score,
                            confusionMatrix = dto.confusion_matrix.take(4)
                        )
                    )
                }
                _mlConnectionStatus.value = AsyncActionState.Success("Synced ${payload.models.size} model(s) from Python ML service.")
            }.onFailure { err ->
                _mlConnectionStatus.value = AsyncActionState.Error(err.localizedMessage ?: "Model metadata sync failed.")
            }
        }
    }

    fun savePreferences(prefs: UserPreferences) {
        viewModelScope.launch {
            repository.savePreferences(prefs)
                .onSuccess { _snackbarMessage.value = "Preferences saved." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Failed to save preferences." }
        }
    }

    fun updateDisplayName(name: String) {
        viewModelScope.launch {
            repository.updateUserProfileName(name)
                .onSuccess { _snackbarMessage.value = "Profile updated." }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Failed to update profile." }
        }
    }

    fun deleteAccount(onComplete: () -> Unit) {
        viewModelScope.launch {
            repository.deleteAllUserDataAndAccount()
                .onSuccess { onComplete() }
                .onFailure { _snackbarMessage.value = it.localizedMessage ?: "Account deletion failed (re-authentication may be required)." }
        }
    }
}
