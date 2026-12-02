package com.example.data.model

import com.squareup.moshi.JsonClass

data class UrlInspectionResult(
    val rawUrl: String,
    val normalizedHost: String,
    val usesHttps: Boolean,
    val isIpLiteral: Boolean,
    val isPunycode: Boolean,
    val lookalikeTarget: String?,
    val hasRedirectParam: Boolean,
    val hasUserInfoAtSymbol: Boolean,
    val suspiciousTokens: List<String>,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val externalReputationStatus: String,
    val summary: String
)

data class AttachmentInspectionResult(
    val fileName: String,
    val extension: String,
    val doubleExtensionDetected: Boolean,
    val sizeBytes: Long,
    val reportedMimeType: String,
    val magicSignatureMatch: String,
    val sha256: String,
    val riskIndicators: List<String>,
    val riskLevel: RiskLevel,
    val malwareScanStatus: String,
    val explanation: String
)

enum class AuthProtocolResult(val label: String) {
    PASS("PASS"),
    FAIL("FAIL"),
    SOFTFAIL("SOFTFAIL"),
    NEUTRAL("NEUTRAL"),
    NONE("NONE"),
    UNAVAILABLE("UNAVAILABLE (Not in Supplied Headers)")
}

data class EmailHeaderReport(
    val fromHeader: String,
    val replyToHeader: String,
    val returnPathHeader: String,
    val messageIdHeader: String,
    val fromDomain: String,
    val replyToDomain: String,
    val returnPathDomain: String,
    val receivedHops: List<String>,
    val spfResult: AuthProtocolResult,
    val dkimResult: AuthProtocolResult,
    val dmarcResult: AuthProtocolResult,
    val inconsistencies: List<String>,
    val riskLevel: RiskLevel,
    val explanation: String
)

data class BulkEmailRowResult(
    val rowIndex: Int,
    val subject: String,
    val sender: String,
    val classification: Classification,
    val riskLevel: RiskLevel,
    val spamProbability: Double,
    val indicatorSummary: String
)

data class BulkAnalysisSummary(
    val fileName: String,
    val totalRows: Int,
    val spamCount: Int,
    val hamCount: Int,
    val suspiciousOrPhishingCount: Int,
    val rows: List<BulkEmailRowResult>,
    val truncatedMessage: String? = null
)

data class EmailScanReport(
    val subject: String,
    val senderAddress: String,
    val senderDomain: String,
    val bodySha256: String,
    val snippet: String,
    val classification: Classification,
    val riskLevel: RiskLevel,
    val spamProbability: Double,
    val confidenceLabel: String,
    val phishingIndicators: List<String>,
    val suspiciousPhrases: List<String>,
    val urlResults: List<UrlInspectionResult>,
    val keywordMatches: List<Pair<String, Int>>,
    val aiExplanation: String,
    val aiPowered: Boolean,
    val recommendedActions: List<String>,
    val mlModelUsed: String,
    val mlPredictionSimulated: Boolean,
    val savedAnalysisId: String? = null
)

// External Python ML Service DTOs
@JsonClass(generateAdapter = true)
data class MlPredictRequest(
    val subject: String,
    val sender: String,
    val body: String,
    val model: String
)

@JsonClass(generateAdapter = true)
data class MlPredictResponse(
    val predicted_class: String,
    val spam_probability: Double,
    val confidence: Double,
    val model_name: String,
    val model_version: String? = null,
    val top_features: List<String> = emptyList()
)

@JsonClass(generateAdapter = true)
data class MlModelInfoDto(
    val model_key: String,
    val display_name: String,
    val algorithm: String,
    val version: String,
    val last_training_date: String,
    val dataset_name: String,
    val dataset_size: Long,
    val accuracy: Double,
    val precision: Double,
    val recall: Double,
    val f1_score: Double,
    val confusion_matrix: List<Long> = listOf(0, 0, 0, 0)
)

@JsonClass(generateAdapter = true)
data class MlModelsResponse(
    val status: String,
    val models: List<MlModelInfoDto> = emptyList()
)

@JsonClass(generateAdapter = true)
data class ThreatIntelLookupResponse(
    val indicator: String,
    val verdict: String,
    val provider: String,
    val categories: List<String> = emptyList(),
    val confidence: Double? = null,
    val details: String? = null
)
