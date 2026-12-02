package com.example

import com.example.data.model.AuthProtocolResult
import com.example.data.model.Classification
import com.example.data.model.EmailAnalysis
import com.example.data.model.RiskLevel
import com.example.reporting.ReportExporter
import com.example.security.DeterministicAnalyzers
import com.example.security.InputSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class MailGuardSecurityTests {

    @Test
    fun phishingEmailHeuristicDetectsCredentialUrgencyAndLookalikeDomain() {
        val features = DeterministicAnalyzers.analyzeEmailHeuristics(
            subject = "Urgent: Verify your account now",
            sender = "security@paypa1.com",
            body = "Your account has been suspended. Click http://paypa1.com/login to verify your account."
        )
        assertEquals(Classification.PHISHING, features.preliminaryClass)
        assertTrue(features.phishingIndicators.isNotEmpty())
        assertTrue(features.preliminarySpamProb > 0.5)
    }

    @Test
    fun urlScannerFlagsLookalikeAndRedirectParamsWithoutClaimingSafe() {
        val lookalike = DeterministicAnalyzers.inspectUrl(
            "http://paypa1.com/login?redirect=https://evil.tk",
            externalIntelConfigured = false
        )
        assertFalse(lookalike.usesHttps)
        assertEquals("paypal", lookalike.lookalikeTarget)
        assertTrue(lookalike.hasRedirectParam)
        assertTrue(lookalike.riskScore >= 50)

        val cleanUrl = DeterministicAnalyzers.inspectUrl(
            "https://example.org/docs",
            externalIntelConfigured = false
        )
        assertTrue(cleanUrl.usesHttps)
        assertTrue(cleanUrl.externalReputationStatus.contains("Unavailable", ignoreCase = true))
        assertTrue(cleanUrl.summary.contains("does not verify destination safety", ignoreCase = true))
    }

    @Test
    fun attachmentInspectorDetectsMzExecutableDisguisedAsPdfAndComputesSha256() {
        val mzPayload = byteArrayOf(0x4D, 0x5A, 0x90.toByte(), 0x00, 0x03, 0x00)
        val result = DeterministicAnalyzers.inspectAttachmentStream(
            fileName = "invoice.pdf.exe",
            reportedMimeType = "application/pdf",
            reportedSize = mzPayload.size.toLong(),
            inputStream = ByteArrayInputStream(mzPayload)
        )
        assertTrue(result.doubleExtensionDetected)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertEquals(64, result.sha256.length)
        assertTrue(result.malwareScanStatus.contains("Metadata & Hash Only"))
    }

    @Test
    fun headerAnalyzerReportsUnavailableWhenAuthHeadersMissingAndDetectsDomainMismatch() {
        val raw = """
            From: Billing <billing@corp.com>
            Reply-To: attacker@sketchy.xyz
            Return-Path: <bounce@otherdomain.net>
            Received: from mail.otherdomain.net by mx.corp.com; Tue, 2 Dec 2026 10:00:00 +0000
        """.trimIndent()
        val report = DeterministicAnalyzers.analyzeEmailHeaders(raw)
        assertEquals(AuthProtocolResult.UNAVAILABLE, report.spfResult)
        assertEquals(AuthProtocolResult.UNAVAILABLE, report.dkimResult)
        assertEquals(AuthProtocolResult.UNAVAILABLE, report.dmarcResult)
        assertTrue(report.inconsistencies.any { it.contains("Reply-To domain") })
        assertTrue(report.inconsistencies.any { it.contains("Return-Path domain") })
    }

    @Test
    fun headerAnalyzerParsesRealSpfDkimDmarcVerdictsWhenSupplied() {
        val raw = """
            From: noreply@trusted.org
            Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=fail
        """.trimIndent()
        val report = DeterministicAnalyzers.analyzeEmailHeaders(raw)
        assertEquals(AuthProtocolResult.PASS, report.spfResult)
        assertEquals(AuthProtocolResult.PASS, report.dkimResult)
        assertEquals(AuthProtocolResult.FAIL, report.dmarcResult)
        assertEquals(RiskLevel.CRITICAL, report.riskLevel)
    }

    @Test
    fun bulkCsvParserHandlesQuotedFieldsAndSummarizesSpamHamPhishing() {
        val csv = """
            subject,sender,body
            "Hello, team",colleague@company.com,"Quarterly review notes attached."
            "FREE MONEY NOW!",promo@spam.top,"Claim your prize! Click below for 100% free guaranteed cash!"
            "Verify your account",alert@micr0soft.com,"Unusual sign-in detected, reset your password immediately."
        """.trimIndent()
        val summary = DeterministicAnalyzers.processBulkCsv("test.csv", csv)
        assertEquals(3, summary.totalRows)
        assertEquals(1, summary.hamCount)
        assertTrue(summary.spamCount + summary.suspiciousOrPhishingCount == 2)
    }

    @Test
    fun ssrfEndpointValidatorBlocksHttpAndPrivateAddresses() {
        assertTrue(InputSanitizer.validateExternalHttpsEndpoint("http://ml.example.com").isFailure)
        assertTrue(InputSanitizer.validateExternalHttpsEndpoint("https://127.0.0.1/predict").isFailure)
        assertTrue(InputSanitizer.validateExternalHttpsEndpoint("https://169.254.169.254/latest").isFailure)
        assertTrue(InputSanitizer.validateExternalHttpsEndpoint("https://ml.example.com").isSuccess)
    }

    @Test
    fun reportExporterGeneratesValidCsvForAnalysesAndBulkSummaries() {
        val sample = EmailAnalysis(
            id = "test_001",
            subjectPreview = "Security Test",
            senderAddress = "tester@example.com",
            classification = Classification.SUSPICIOUS.name,
            riskLevel = RiskLevel.MEDIUM.name,
            spamProbability = 0.45,
            explanation = "Test explanation",
            recommendedActions = listOf("Verify sender")
        )
        val csv = ReportExporter.analysisToCsv(listOf(sample))
        assertTrue(csv.contains("test_001"))
        assertTrue(csv.contains("Security Test"))
        assertTrue(csv.contains("SUSPICIOUS"))
    }
}
