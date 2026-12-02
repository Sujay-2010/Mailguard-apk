package com.example.data.model

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

enum class Classification(val label: String) {
    SPAM("Spam"),
    HAM("Ham (No Threat Indicators)"),
    PHISHING("Phishing"),
    SUSPICIOUS("Suspicious"),
    SCAM("Potential Scam");

    companion object {
        fun fromRaw(raw: String?): Classification =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: SUSPICIOUS
    }
}

enum class RiskLevel(val label: String, val weight: Int) {
    LOW("Low", 1),
    MEDIUM("Medium", 2),
    HIGH("High", 3),
    CRITICAL("Critical", 4);

    companion object {
        fun fromRaw(raw: String?): RiskLevel =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: MEDIUM
    }
}

enum class SourceModule(val label: String) {
    EMAIL_SCANNER("Email Scanner"),
    SPAM_DETECTION("Spam Detection"),
    PHISHING_INTEL("Phishing Intelligence"),
    URL_SCANNER("URL Security Scanner"),
    ATTACHMENT_INSPECTOR("Attachment Inspector"),
    HEADER_ANALYZER("Email Header Analyzer"),
    BULK_ANALYSIS("Bulk Email Analysis");

    companion object {
        fun fromRaw(raw: String?): SourceModule =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: EMAIL_SCANNER
    }
}

enum class InvestigationStatus(val label: String) {
    OPEN("Open"),
    IN_REVIEW("In Review"),
    ESCALATED("Escalated"),
    RESOLVED("Resolved"),
    CLOSED("Closed (Locked)");

    companion object {
        fun fromRaw(raw: String?): InvestigationStatus =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: OPEN
    }
}

enum class NotificationSeverity(val label: String) {
    INFO("Info"),
    WARNING("Warning"),
    CRITICAL("Critical");

    companion object {
        fun fromRaw(raw: String?): NotificationSeverity =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: INFO
    }
}

enum class ThemeMode(val label: String) {
    LIGHT("Light"),
    DARK("Dark"),
    SYSTEM("System");

    companion object {
        fun fromRaw(raw: String?): ThemeMode =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: LIGHT
    }
}

enum class MlAlgorithm(val displayName: String, val key: String) {
    LOGISTIC_REGRESSION("Logistic Regression", "logistic_regression"),
    MULTINOMIAL_NAIVE_BAYES("Multinomial Naive Bayes", "multinomial_naive_bayes"),
    RANDOM_FOREST("Random Forest", "random_forest");

    companion object {
        fun fromRaw(raw: String?): MlAlgorithm =
            entries.firstOrNull {
                it.name.equals(raw, ignoreCase = true) || it.key.equals(raw, ignoreCase = true)
            } ?: LOGISTIC_REGRESSION
    }
}

@Keep
@IgnoreExtraProperties
data class UserProfile(
    val userId: String = "",
    val displayName: String = "",
    val email: String? = null,
    val photoUrl: String? = null,
    val role: String = "ANALYST",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class UserPreferences(
    val userId: String = "",
    val themeMode: String = ThemeMode.LIGHT.name,
    val language: String = "en",
    val notifyHighRisk: Boolean = true,
    val notifyWeeklyDigest: Boolean = false,
    val storeFullEmailBody: Boolean = false,
    val retentionDays: Long = 30L,
    val mlServiceBaseUrl: String? = null,
    val threatIntelBaseUrl: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    val parsedThemeMode: ThemeMode get() = ThemeMode.fromRaw(themeMode)
}

@Keep
@IgnoreExtraProperties
data class EmailAnalysis(
    @DocumentId val id: String = "",
    val userId: String = "",
    val subjectPreview: String = "",
    val senderAddress: String = "",
    val senderDomain: String = "",
    val bodySha256: String = "",
    val snippet: String = "",
    val classification: String = Classification.SUSPICIOUS.name,
    val riskLevel: String = RiskLevel.MEDIUM.name,
    val spamProbability: Double = 0.0,
    val phishingIndicators: List<String> = emptyList(),
    val suspiciousPhrases: List<String> = emptyList(),
    val urlIndicators: List<String> = emptyList(),
    val explanation: String = "",
    val recommendedActions: List<String> = emptyList(),
    val sourceModule: String = SourceModule.EMAIL_SCANNER.name,
    val mlModelUsed: String = "Preliminary Heuristic Estimator",
    val mlPredictionSimulated: Boolean = true,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    val parsedClassification: Classification get() = Classification.fromRaw(classification)
    val parsedRiskLevel: RiskLevel get() = RiskLevel.fromRaw(riskLevel)
    val parsedSourceModule: SourceModule get() = SourceModule.fromRaw(sourceModule)

    fun toCreateMap(): Map<String, Any> = mapOf(
        "userId" to userId,
        "subjectPreview" to subjectPreview.take(200),
        "senderAddress" to senderAddress.take(200),
        "senderDomain" to senderDomain.take(120),
        "bodySha256" to bodySha256.take(128),
        "snippet" to snippet.take(2000),
        "classification" to parsedClassification.name,
        "riskLevel" to parsedRiskLevel.name,
        "spamProbability" to spamProbability.coerceIn(0.0, 1.0),
        "phishingIndicators" to phishingIndicators.take(25),
        "suspiciousPhrases" to suspiciousPhrases.take(25),
        "urlIndicators" to urlIndicators.take(25),
        "explanation" to explanation.ifBlank { "Analysis completed." }.take(5000),
        "recommendedActions" to recommendedActions.take(20),
        "sourceModule" to parsedSourceModule.name,
        "mlModelUsed" to mlModelUsed.take(100),
        "mlPredictionSimulated" to mlPredictionSimulated,
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp()
    )
}

@Keep
@IgnoreExtraProperties
data class Investigation(
    @DocumentId val id: String = "",
    val userId: String = "",
    val caseCode: String = "",
    val analysisId: String? = null,
    val title: String = "",
    val emailSubject: String = "",
    val senderAddress: String = "",
    val contentSnippet: String = "",
    val classification: String = Classification.SUSPICIOUS.name,
    val riskLevel: String = RiskLevel.MEDIUM.name,
    val evidenceIndicators: List<String> = emptyList(),
    val riskAssessment: String = "",
    val notes: String = "",
    val status: String = InvestigationStatus.OPEN.name,
    val timelineEvents: List<String> = emptyList(),
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    val parsedClassification: Classification get() = Classification.fromRaw(classification)
    val parsedRiskLevel: RiskLevel get() = RiskLevel.fromRaw(riskLevel)
    val parsedStatus: InvestigationStatus get() = InvestigationStatus.fromRaw(status)

    @Suppress("UNCHECKED_CAST")
    fun toCreateMap(): Map<String, Any> = mapOf(
        "userId" to userId,
        "caseCode" to caseCode.take(40),
        "analysisId" to analysisId?.takeIf { it.isNotBlank() },
        "title" to title.ifBlank { "Untitled Investigation" }.take(200),
        "emailSubject" to emailSubject.take(200),
        "senderAddress" to senderAddress.take(200),
        "contentSnippet" to contentSnippet.take(2000),
        "classification" to parsedClassification.name,
        "riskLevel" to parsedRiskLevel.name,
        "evidenceIndicators" to evidenceIndicators.take(25),
        "riskAssessment" to riskAssessment.take(2000),
        "notes" to notes.take(4000),
        "status" to parsedStatus.name,
        "timelineEvents" to timelineEvents.take(30),
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp()
    ).filterValues { it != null } as Map<String, Any>
}

@Keep
@IgnoreExtraProperties
data class SecurityNotification(
    @DocumentId val id: String = "",
    val userId: String = "",
    val title: String = "",
    val message: String = "",
    val severity: String = NotificationSeverity.INFO.name,
    val category: String = "THREAT_ALERT",
    val readFlag: Boolean = false,
    val relatedAnalysisId: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    val parsedSeverity: NotificationSeverity get() = NotificationSeverity.fromRaw(severity)

    @Suppress("UNCHECKED_CAST")
    fun toCreateMap(): Map<String, Any> = mapOf(
        "userId" to userId,
        "title" to title.ifBlank { "Security Alert" }.take(150),
        "message" to message.ifBlank { "Review alert details." }.take(1000),
        "severity" to parsedSeverity.name,
        "category" to category,
        "readFlag" to readFlag,
        "relatedAnalysisId" to relatedAnalysisId?.takeIf { it.isNotBlank() },
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp()
    ).filterValues { it != null } as Map<String, Any>
}

@Keep
@IgnoreExtraProperties
data class ModelMetadata(
    @DocumentId val id: String = "",
    val userId: String = "",
    val modelKey: String = "",
    val displayName: String = "",
    val algorithm: String = MlAlgorithm.LOGISTIC_REGRESSION.name,
    val version: String = "",
    val endpointUrl: String = "",
    val metricsAvailable: Boolean = false,
    val lastTrainingDate: String = "Unavailable",
    val datasetName: String = "Not Connected",
    val datasetSize: Long = 0L,
    val accuracy: Double = 0.0,
    val precision: Double = 0.0,
    val recall: Double = 0.0,
    val f1Score: Double = 0.0,
    val confusionMatrix: List<Long> = listOf(0L, 0L, 0L, 0L),
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
) {
    val parsedAlgorithm: MlAlgorithm get() = MlAlgorithm.fromRaw(algorithm)

    fun toCreateMap(): Map<String, Any> = mapOf(
        "userId" to userId,
        "modelKey" to modelKey.take(80),
        "displayName" to displayName.take(100),
        "algorithm" to parsedAlgorithm.name,
        "version" to version.take(50),
        "endpointUrl" to endpointUrl.take(300),
        "metricsAvailable" to metricsAvailable,
        "lastTrainingDate" to lastTrainingDate.take(60),
        "datasetName" to datasetName.take(120),
        "datasetSize" to datasetSize.coerceAtLeast(0L),
        "accuracy" to accuracy.coerceIn(0.0, 1.0),
        "precision" to precision.coerceIn(0.0, 1.0),
        "recall" to recall.coerceIn(0.0, 1.0),
        "f1Score" to f1Score.coerceIn(0.0, 1.0),
        "confusionMatrix" to confusionMatrix.take(4),
        "createdAt" to FieldValue.serverTimestamp(),
        "updatedAt" to FieldValue.serverTimestamp()
    )
}
