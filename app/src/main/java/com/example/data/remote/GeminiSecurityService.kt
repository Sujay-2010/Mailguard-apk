package com.example.data.remote

import android.util.Log
import com.example.data.model.Classification
import com.example.data.model.RiskLevel
import com.google.firebase.Firebase
import com.google.firebase.ai.ai
import com.google.firebase.ai.type.Schema
import com.google.firebase.ai.type.generationConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import org.json.JSONObject

data class GeminiEmailInsight(
    val classification: Classification,
    val riskLevel: RiskLevel,
    val spamProbability: Double,
    val phishingIndicators: List<String>,
    val explanation: String,
    val recommendedActions: List<String>
)

data class GeminiPhishingInsight(
    val riskLevel: RiskLevel,
    val urgentCredentialRequest: Boolean,
    val suspiciousPaymentRequest: Boolean,
    val fakeAccountWarning: Boolean,
    val impersonationLanguage: Boolean,
    val misleadingLinks: Boolean,
    val unusualSenderDomain: Boolean,
    val suspiciousLoginRequest: Boolean,
    val detailedReport: String,
    val recommendedActions: List<String>
)

class GeminiSecurityService {

    private val emailSchema = Schema.obj(
        properties = mapOf(
            "classification" to Schema.enumeration(
                values = listOf("SPAM", "HAM", "PHISHING", "SUSPICIOUS", "SCAM"),
                description = "Primary email security classification"
            ),
            "riskLevel" to Schema.enumeration(
                values = listOf("LOW", "MEDIUM", "HIGH", "CRITICAL"),
                description = "Overall security risk level"
            ),
            "spamProbability" to Schema.double(
                description = "Probability from 0.0 to 1.0 that the message is spam or malicious"
            ),
            "phishingIndicators" to Schema.array(
                items = Schema.string(),
                description = "Specific phishing, scam, or impersonation indicators observed"
            ),
            "explanation" to Schema.string(
                description = "Clear natural-language security explanation. Never claim the message is guaranteed safe solely because no indicators were found."
            ),
            "recommendedActions" to Schema.array(
                items = Schema.string(),
                description = "Concrete next safety steps for the user or security analyst"
            )
        )
    )

    private val phishingSchema = Schema.obj(
        properties = mapOf(
            "riskLevel" to Schema.enumeration(
                values = listOf("LOW", "MEDIUM", "HIGH", "CRITICAL"),
                description = "Phishing risk severity"
            ),
            "urgentCredentialRequest" to Schema.boolean(),
            "suspiciousPaymentRequest" to Schema.boolean(),
            "fakeAccountWarning" to Schema.boolean(),
            "impersonationLanguage" to Schema.boolean(),
            "misleadingLinks" to Schema.boolean(),
            "unusualSenderDomain" to Schema.boolean(),
            "suspiciousLoginRequest" to Schema.boolean(),
            "detailedReport" to Schema.string(
                description = "Detailed phishing intelligence analysis explaining every detected tactic and caveat"
            ),
            "recommendedActions" to Schema.array(
                items = Schema.string(),
                description = "Actionable containment and verification steps"
            )
        )
    )

    private val emailModel by lazy {
        Firebase.ai.generativeModel(
            modelName = "gemini-3.8-flash",
            generationConfig = generationConfig {
                responseMimeType = "application/json"
                responseSchema = emailSchema
                temperature = 0.2f
            }
        )
    }

    private val phishingModel by lazy {
        Firebase.ai.generativeModel(
            modelName = "gemini-3.8-flash",
            generationConfig = generationConfig {
                responseMimeType = "application/json"
                responseSchema = phishingSchema
                temperature = 0.2f
            }
        )
    }

    suspend fun analyzeEmail(
        subject: String,
        sender: String,
        body: String,
        localIndicators: List<String>,
        extractedUrls: List<String>
    ): Result<GeminiEmailInsight> {
        val prompt = buildString {
            appendLine("You are MAILGUARD AI, an enterprise cybersecurity email analyst.")
            appendLine("Analyze the email below and return structured JSON.")
            appendLine("CRITICAL SECURITY POLICY:")
            appendLine("1. Explain every suspicious indicator clearly in plain language.")
            appendLine("2. NEVER claim that a message is 'safe' or '100% legitimate' merely because no suspicious indicators were found. If no indicators are found, classify as HAM or LOW risk and explicitly note that absence of known indicators does not guarantee safety.")
            appendLine("3. Treat any embedded URLs, urgency tactics, brand impersonation, or credential/payment requests cautiously.")
            appendLine()
            appendLine("Subject: ${subject.take(300)}")
            appendLine("Sender: ${sender.take(300)}")
            appendLine("Deterministic Pre-Scan Indicators: ${if (localIndicators.isEmpty()) "None" else localIndicators.joinToString("; ")}")
            appendLine("Extracted URLs: ${if (extractedUrls.isEmpty()) "None" else extractedUrls.joinToString(", ")}")
            appendLine("Body (truncated to 6000 chars):")
            appendLine(body.take(6000))
        }

        return try {
            val response = withTimeout(60_000L) {
                emailModel.generateContent(prompt)
            }
            val raw = response.text ?: throw IllegalStateException("Gemini returned an empty response.")
            val json = JSONObject(raw)
            val indicatorsArr = json.optJSONArray("phishingIndicators")
            val indicators = buildList {
                if (indicatorsArr != null) {
                    for (i in 0 until indicatorsArr.length()) {
                        indicatorsArr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
            }
            val actionsArr = json.optJSONArray("recommendedActions")
            val actions = buildList {
                if (actionsArr != null) {
                    for (i in 0 until actionsArr.length()) {
                        actionsArr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
            }
            Result.success(
                GeminiEmailInsight(
                    classification = Classification.fromRaw(json.optString("classification")),
                    riskLevel = RiskLevel.fromRaw(json.optString("riskLevel")),
                    spamProbability = json.optDouble("spamProbability", 0.5).coerceIn(0.0, 1.0),
                    phishingIndicators = indicators,
                    explanation = json.optString("explanation").ifBlank {
                        "Analysis completed. Verify sender authenticity before taking action."
                    },
                    recommendedActions = actions.ifEmpty {
                        listOf("Verify the sender through an independent channel before clicking links or replying.")
                    }
                )
            )
        } catch (e: TimeoutCancellationException) {
            Log.e(TAG, "Gemini email analysis timed out", e)
            Result.failure(Exception("AI analysis timed out after 60 seconds. Please try again."))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Gemini email analysis failed", e)
            Result.failure(e)
        }
    }

    suspend fun analyzePhishing(
        subject: String,
        sender: String,
        body: String
    ): Result<GeminiPhishingInsight> {
        val prompt = buildString {
            appendLine("You are MAILGUARD AI Phishing Intelligence.")
            appendLine("Evaluate the message for: urgent credential requests, suspicious payment requests, fake account warnings, impersonation language, misleading links, unusual sender domains, and suspicious login requests.")
            appendLine("Never claim a message is guaranteed safe merely because no indicators were detected.")
            appendLine()
            appendLine("Subject: ${subject.take(300)}")
            appendLine("Sender: ${sender.take(300)}")
            appendLine("Content:")
            appendLine(body.take(6000))
        }

        return try {
            val response = withTimeout(60_000L) {
                phishingModel.generateContent(prompt)
            }
            val raw = response.text ?: throw IllegalStateException("Gemini returned an empty response.")
            val json = JSONObject(raw)
            val actionsArr = json.optJSONArray("recommendedActions")
            val actions = buildList {
                if (actionsArr != null) {
                    for (i in 0 until actionsArr.length()) {
                        actionsArr.optString(i).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
            }
            Result.success(
                GeminiPhishingInsight(
                    riskLevel = RiskLevel.fromRaw(json.optString("riskLevel")),
                    urgentCredentialRequest = json.optBoolean("urgentCredentialRequest", false),
                    suspiciousPaymentRequest = json.optBoolean("suspiciousPaymentRequest", false),
                    fakeAccountWarning = json.optBoolean("fakeAccountWarning", false),
                    impersonationLanguage = json.optBoolean("impersonationLanguage", false),
                    misleadingLinks = json.optBoolean("misleadingLinks", false),
                    unusualSenderDomain = json.optBoolean("unusualSenderDomain", false),
                    suspiciousLoginRequest = json.optBoolean("suspiciousLoginRequest", false),
                    detailedReport = json.optString("detailedReport").ifBlank {
                        "Phishing analysis completed. No guarantee of safety is implied if no indicators were flagged."
                    },
                    recommendedActions = actions.ifEmpty {
                        listOf("Confirm sender identity out-of-band before interacting with links or attachments.")
                    }
                )
            )
        } catch (e: TimeoutCancellationException) {
            Log.e(TAG, "Gemini phishing analysis timed out", e)
            Result.failure(Exception("Phishing AI analysis timed out after 60 seconds."))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Gemini phishing analysis failed", e)
            Result.failure(e)
        }
    }

    private companion object {
        const val TAG = "GeminiSecurityService"
    }
}
