package com.example.security

import com.example.data.model.AttachmentInspectionResult
import com.example.data.model.AuthProtocolResult
import com.example.data.model.BulkAnalysisSummary
import com.example.data.model.BulkEmailRowResult
import com.example.data.model.Classification
import com.example.data.model.EmailHeaderReport
import com.example.data.model.RiskLevel
import com.example.data.model.UrlInspectionResult
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import kotlin.math.min

object DeterministicAnalyzers {

    private val URL_REGEX = Regex("""https?://[^\s<>"'()]+""", RegexOption.IGNORE_CASE)
    private val EMAIL_REGEX = Regex("""[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})""", RegexOption.IGNORE_CASE)

    private val PROTECTED_BRANDS = listOf(
        "paypal", "microsoft", "google", "apple", "amazon", "netflix",
        "chase", "bankofamerica", "wellsfargo", "citibank", "dhl", "fedex", "linkedin", "github"
    )

    private val SUSPICIOUS_TLDS = setOf(
        "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work", "support", "zip", "mov"
    )

    private val URL_SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
    )

    private val URGENT_CREDENTIAL_PHRASES = listOf(
        "verify your account", "confirm your identity", "update your password", "reset your password",
        "account suspended", "account has been suspended", "unauthorized login", "unusual sign-in",
        "re-enter your credentials", "validate your mailbox", "login immediately"
    )

    private val PAYMENT_SCAM_PHRASES = listOf(
        "wire transfer", "gift card", "crypto wallet", "bitcoin", "overdue invoice",
        "payment failed", "billing problem", "urgent payment", "refund pending", "claim your prize",
        "lottery winner", "inheritance", "bank details"
    )

    private val SPAM_KEYWORDS = listOf(
        "free money", "act now", "limited time", "click below", "guaranteed", "100% free",
        "congratulations", "exclusive offer", "no obligation", "risk free", "winner",
        "unsubscribe", "viagra", "cheap meds", "earn extra cash", "work from home"
    )

    private val EXECUTABLE_EXTENSIONS = setOf(
        "exe", "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "jse", "wsf", "hta", "msi", "apk", "jar", "dll", "sh"
    )

    private val MACRO_OFFICE_EXTENSIONS = setOf("docm", "xlsm", "pptm", "dotm")

    data class LocalEmailFeatures(
        val senderDomain: String,
        val extractedUrls: List<UrlInspectionResult>,
        val phishingIndicators: List<String>,
        val suspiciousPhrases: List<String>,
        val keywordMatches: List<Pair<String, Int>>,
        val preliminarySpamProb: Double,
        val preliminaryClass: Classification,
        val preliminaryRisk: RiskLevel
    )

    fun extractUrlsFromText(text: String): List<String> =
        URL_REGEX.findAll(text).map { it.value.trimEnd('.', ',', ';', ')', ']') }.distinct().take(25).toList()

    fun extractDomain(emailOrHost: String): String {
        val trimmed = emailOrHost.trim().lowercase(Locale.US)
        val atIdx = trimmed.lastIndexOf('@')
        val candidate = if (atIdx >= 0) trimmed.substring(atIdx + 1) else trimmed
        return candidate.replace(Regex("[^a-z0-9.-]"), "").trim('.')
    }

    fun analyzeEmailHeuristics(
        subject: String,
        sender: String,
        body: String
    ): LocalEmailFeatures {
        val combined = "${subject.lowercase(Locale.US)}\n${body.lowercase(Locale.US)}"
        val senderDomain = extractDomain(sender)
        val urls = extractUrlsFromText("$subject\n$body").map { inspectUrl(it, externalIntelConfigured = false) }

        val phishingIndicators = mutableListOf<String>()
        val suspiciousPhrases = mutableListOf<String>()
        val keywordMatches = mutableListOf<Pair<String, Int>>()

        URGENT_CREDENTIAL_PHRASES.forEach { phrase ->
            if (combined.contains(phrase)) {
                suspiciousPhrases.add(phrase)
                phishingIndicators.add("Urgent credential or verification request: \"$phrase\"")
            }
        }
        PAYMENT_SCAM_PHRASES.forEach { phrase ->
            if (combined.contains(phrase)) {
                suspiciousPhrases.add(phrase)
                phishingIndicators.add("Suspicious financial/payment trigger: \"$phrase\"")
            }
        }
        SPAM_KEYWORDS.forEach { kw ->
            val count = Regex("\\b${Regex.escape(kw)}\\b", RegexOption.IGNORE_CASE).findAll(combined).count()
            if (count > 0) {
                keywordMatches.add(kw to count)
            }
        }

        // Brand impersonation check: mentions brand in subject/body while sender domain doesn't match official brand
        if (senderDomain.isNotBlank()) {
            PROTECTED_BRANDS.forEach { brand ->
                if (combined.contains(brand) && !senderDomain.contains("$brand.com") && !senderDomain.endsWith(".$brand.com")) {
                    val lookalike = isLookalikeHost(senderDomain)
                    if (lookalike != null) {
                        phishingIndicators.add("Sender domain \"$senderDomain\" resembles $lookalike (potential spoofing)")
                    } else if (phishingIndicators.isNotEmpty() || urls.any { it.riskScore >= 40 }) {
                        phishingIndicators.add("References \"$brand\" from non-official sender domain \"$senderDomain\"")
                    }
                }
            }
        }

        // URL risk aggregation
        urls.filter { it.riskScore >= 40 }.forEach { urlRes ->
            phishingIndicators.add("High-risk URL (${urlRes.normalizedHost}): ${urlRes.suspiciousTokens.firstOrNull() ?: "Suspicious structure"}")
        }

        // HTML hidden/mismatched link check
        val anchorRegex = Regex("""<a[^>]+href=["'](https?://[^"']+)["'][^>]*>(.*?)</a>""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
        anchorRegex.findAll(body).forEach { match ->
            val href = match.groupValues[1]
            val label = match.groupValues[2].replace(Regex("<[^>]*>"), "").trim()
            if (label.startsWith("http", ignoreCase = true) && !label.equals(href, ignoreCase = true)) {
                phishingIndicators.add("Misleading link text \"$label\" points to \"$href\"")
            }
        }

        var score = 0.05
        score += min(0.45, phishingIndicators.size * 0.16)
        score += min(0.30, keywordMatches.sumOf { it.second } * 0.07)
        score += min(0.25, urls.maxOfOrNull { it.riskScore }?.div(400.0) ?: 0.0)
        val clampedProb = score.coerceIn(0.01, 0.99)

        val preliminaryClass = when {
            phishingIndicators.any { it.contains("credential", true) || it.contains("resembles", true) || it.contains("Misleading link", true) } ->
                Classification.PHISHING
            PAYMENT_SCAM_PHRASES.any { combined.contains(it) } && clampedProb >= 0.45 ->
                Classification.SCAM
            keywordMatches.sumOf { it.second } >= 3 || clampedProb >= 0.65 ->
                Classification.SPAM
            phishingIndicators.isNotEmpty() || clampedProb >= 0.35 ->
                Classification.SUSPICIOUS
            else -> Classification.HAM
        }

        val riskLevel = when {
            clampedProb >= 0.80 || phishingIndicators.size >= 3 -> RiskLevel.CRITICAL
            clampedProb >= 0.55 || phishingIndicators.size >= 2 -> RiskLevel.HIGH
            clampedProb >= 0.30 || phishingIndicators.isNotEmpty() -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        return LocalEmailFeatures(
            senderDomain = senderDomain,
            extractedUrls = urls,
            phishingIndicators = phishingIndicators.distinct().take(25),
            suspiciousPhrases = suspiciousPhrases.distinct().take(25),
            keywordMatches = keywordMatches.sortedByDescending { it.second }.take(15),
            preliminarySpamProb = clampedProb,
            preliminaryClass = preliminaryClass,
            preliminaryRisk = riskLevel
        )
    }

    fun inspectUrl(rawUrl: String, externalIntelConfigured: Boolean, externalStatusOverride: String? = null): UrlInspectionResult {
        val cleaned = InputSanitizer.sanitizeSingleLine(rawUrl, 1000)
        val uri = try {
            URI(if (cleaned.startsWith("http://", true) || cleaned.startsWith("https://", true)) cleaned else "http://$cleaned")
        } catch (_: Exception) {
            null
        }
        val host = uri?.host?.lowercase(Locale.US).orEmpty()
        val usesHttps = cleaned.startsWith("https://", ignoreCase = true)
        val isIpLiteral = Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(host) || host.contains(":")
        val isPunycode = host.contains("xn--")
        val lookalike = isLookalikeHost(host)
        val query = uri?.rawQuery.orEmpty().lowercase(Locale.US)
        val path = uri?.rawPath.orEmpty().lowercase(Locale.US)
        val hasRedirectParam = listOf("redirect=", "url=", "next=", "continue=", "dest=", "target=").any { query.contains(it) }
        val hasUserInfoAtSymbol = cleaned.substringBefore("/", cleaned).contains("@")

        val tokens = mutableListOf<String>()
        var score = 0
        if (!usesHttps) {
            tokens.add("Missing HTTPS transport encryption")
            score += 20
        }
        if (isIpLiteral) {
            tokens.add("Uses raw IP address instead of domain name")
            score += 35
        }
        if (isPunycode) {
            tokens.add("Internationalized Punycode domain (xn-- homograph risk)")
            score += 30
        }
        if (lookalike != null) {
            tokens.add("Potential typosquatting / lookalike of \"$lookalike\"")
            score += 40
        }
        if (hasUserInfoAtSymbol) {
            tokens.add("Contains '@' userinfo obfuscation before host")
            score += 35
        }
        if (hasRedirectParam) {
            tokens.add("Open-redirect style query parameter detected")
            score += 20
        }
        val tld = host.substringAfterLast('.', "")
        if (tld in SUSPICIOUS_TLDS) {
            tokens.add("High-abuse TLD (.$tld)")
            score += 20
        }
        if (host in URL_SHORTENERS) {
            tokens.add("URL shortener obscures final destination")
            score += 20
        }
        if (host.count { it == '.' } >= 4) {
            tokens.add("Excessive subdomain nesting (${host.count { it == '.' } + 1} labels)")
            score += 15
        }
        if (listOf("login", "verify", "signin", "wallet", "secure", "update", "confirm").any { path.contains(it) }) {
            tokens.add("Credential/action path keyword in URL")
            score += 15
        }

        val clampedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            clampedScore >= 75 -> RiskLevel.CRITICAL
            clampedScore >= 50 -> RiskLevel.HIGH
            clampedScore >= 25 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        val repStatus = externalStatusOverride ?: if (externalIntelConfigured) {
            "Pending External Threat Intel Lookup"
        } else {
            "Unavailable — No external threat intelligence provider connected (structural check only)"
        }

        val summary = if (tokens.isEmpty()) {
            "No structural URL anomalies were detected in the supplied URL. Note: absence of structural indicators does not verify destination safety without an active threat intelligence reputation check."
        } else {
            "Detected ${tokens.size} structural risk indicator(s): ${tokens.joinToString("; ")}."
        }

        return UrlInspectionResult(
            rawUrl = cleaned,
            normalizedHost = host.ifBlank { "Unparseable Host" },
            usesHttps = usesHttps,
            isIpLiteral = isIpLiteral,
            isPunycode = isPunycode,
            lookalikeTarget = lookalike,
            hasRedirectParam = hasRedirectParam,
            hasUserInfoAtSymbol = hasUserInfoAtSymbol,
            suspiciousTokens = tokens,
            riskScore = clampedScore,
            riskLevel = riskLevel,
            externalReputationStatus = repStatus,
            summary = summary
        )
    }

    private fun isLookalikeHost(host: String): String? {
        if (host.isBlank()) return null
        val normalized = host
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('5', 's')
            .replace("rn", "m")
        val domainCore = host.substringBeforeLast('.').substringAfterLast('.')
        val normCore = normalized.substringBeforeLast('.').substringAfterLast('.')
        for (brand in PROTECTED_BRANDS) {
            if (host == "$brand.com" || host.endsWith(".$brand.com")) continue
            if (normCore == brand && domainCore != brand) return brand
            if (host.contains(brand) && !host.endsWith("$brand.com")) return brand
            if (levenshtein(domainCore, brand) == 1 && domainCore.length >= 5) return brand
        }
        return null
    }

    private fun levenshtein(a: String, b: String): Int {
        val dp = Array(a.length + 1) { IntArray(b.length + 1) }
        for (i in 0..a.length) dp[i][0] = i
        for (j in 0..b.length) dp[0][j] = j
        for (i in 1..a.length) {
            for (j in 1..b.length) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                dp[i][j] = min(min(dp[i - 1][j] + 1, dp[i][j - 1] + 1), dp[i - 1][j - 1] + cost)
            }
        }
        return dp[a.length][b.length]
    }

    /**
     * Safely inspects an uploaded attachment stream WITHOUT executing it.
     * Enforces a 25MB streaming limit, computes SHA-256, and checks magic bytes.
     */
    fun inspectAttachmentStream(
        fileName: String,
        reportedMimeType: String,
        reportedSize: Long,
        inputStream: InputStream
    ): AttachmentInspectionResult {
        val maxBytes = 25L * 1024L * 1024L
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        var totalBytes = 0L
        var headerBytes = ByteArray(0)

        inputStream.use { stream ->
            var read: Int
            while (stream.read(buffer).also { read = it } != -1) {
                if (headerBytes.size < 16) {
                    val needed = min(read, 16 - headerBytes.size)
                    headerBytes += buffer.copyOf(needed)
                }
                totalBytes += read
                if (totalBytes > maxBytes) {
                    throw IllegalArgumentException("Attachment exceeds maximum inspection limit of 25 MB.")
                }
                digest.update(buffer, 0, read)
            }
        }

        val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
        val cleanName = InputSanitizer.sanitizeSingleLine(fileName, 200)
        val parts = cleanName.split('.').filter { it.isNotBlank() }
        val ext = if (parts.size >= 2) parts.last().lowercase(Locale.US) else ""
        val prevExt = if (parts.size >= 3) parts[parts.size - 2].lowercase(Locale.US) else ""
        val doubleExtension = prevExt in setOf("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt") &&
            (ext in EXECUTABLE_EXTENSIONS || ext in MACRO_OFFICE_EXTENSIONS)

        val magic = detectMagicSignature(headerBytes)
        val indicators = mutableListOf<String>()

        if (ext in EXECUTABLE_EXTENSIONS) {
            indicators.add("Executable or script file extension (.$ext)")
        }
        if (ext in MACRO_OFFICE_EXTENSIONS) {
            indicators.add("Macro-enabled Office document extension (.$ext)")
        }
        if (doubleExtension) {
            indicators.add("Double extension spoofing detected (.$prevExt.$ext)")
        }
        if (magic.contains("Executable", ignoreCase = true) && ext !in EXECUTABLE_EXTENSIONS) {
            indicators.add("Header magic bytes indicate executable payload despite .$ext extension")
        }
        if (magic.contains("PDF", ignoreCase = true) && ext != "pdf") {
            indicators.add("Magic signature is PDF while extension is .$ext")
        }
        if (magic.contains("ZIP / OOXML", ignoreCase = true) && ext == "txt") {
            indicators.add("Archive/ZIP signature disguised as .txt")
        }

        val riskLevel = when {
            doubleExtension || (magic.contains("Executable", true)) || ext in setOf("exe", "scr", "ps1", "bat", "vbs") ->
                RiskLevel.CRITICAL
            ext in EXECUTABLE_EXTENSIONS || ext in MACRO_OFFICE_EXTENSIONS || indicators.isNotEmpty() ->
                RiskLevel.HIGH
            ext in setOf("zip", "rar", "7z", "iso", "img", "html", "htm", "svg") ->
                RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        val explanation = if (indicators.isEmpty()) {
            "Metadata and magic-byte inspection found no executable spoofing or high-risk file extensions. IMPORTANT: Local metadata inspection does NOT scan for embedded malware or zero-day exploits; connect an authorized malware scanning engine before opening untrusted files."
        } else {
            "Flagged ${indicators.size} structural risk indicator(s): ${indicators.joinToString("; ")}. File was NOT executed. Treat as untrusted."
        }

        return AttachmentInspectionResult(
            fileName = cleanName,
            extension = ext.ifBlank { "(none)" },
            doubleExtensionDetected = doubleExtension,
            sizeBytes = if (totalBytes > 0) totalBytes else reportedSize,
            reportedMimeType = reportedMimeType.ifBlank { "application/octet-stream" },
            magicSignatureMatch = magic,
            sha256 = sha256,
            riskIndicators = indicators,
            riskLevel = riskLevel,
            malwareScanStatus = "Metadata & Hash Only — No external AV/Malware scanner API connected",
            explanation = explanation
        )
    }

    private fun detectMagicSignature(bytes: ByteArray): String {
        if (bytes.size >= 2 && bytes[0] == 0x4D.toByte() && bytes[1] == 0x5A.toByte()) {
            return "Windows PE Executable (MZ)"
        }
        if (bytes.size >= 4 && bytes[0] == 0x7F.toByte() && bytes[1] == 0x45.toByte() &&
            bytes[2] == 0x4C.toByte() && bytes[3] == 0x46.toByte()
        ) {
            return "Linux ELF Executable"
        }
        if (bytes.size >= 4 && bytes[0] == 0x25.toByte() && bytes[1] == 0x50.toByte() &&
            bytes[2] == 0x44.toByte() && bytes[3] == 0x46.toByte()
        ) {
            return "PDF Document (%PDF)"
        }
        if (bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte() &&
            bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()
        ) {
            return "ZIP / OOXML Archive (PK)"
        }
        val ascii = String(bytes, Charsets.US_ASCII)
        if (ascii.startsWith("#!")) return "Script Shebang (#!)"
        if (ascii.trimStart().startsWith("<html", true) || ascii.trimStart().startsWith("<!DOCTYPE", true)) {
            return "HTML Document"
        }
        return "Unclassified / Plain Data"
    }

    /**
     * Parses raw RFC-5322 email headers faithfully. Never fabricates SPF/DKIM/DMARC results
     * when Authentication-Results or Received-SPF headers are absent.
     */
    fun analyzeEmailHeaders(rawHeaders: String): EmailHeaderReport {
        val unfolded = rawHeaders
            .replace("\r\n", "\n")
            .replace(Regex("\n[ \t]+"), " ")

        val headerLines = unfolded.lines().filter { it.contains(":") }
        val map = mutableMapOf<String, MutableList<String>>()
        for (line in headerLines) {
            val idx = line.indexOf(':')
            if (idx > 0) {
                val key = line.substring(0, idx).trim().lowercase(Locale.US)
                val value = line.substring(idx + 1).trim()
                map.getOrPut(key) { mutableListOf() }.add(value)
            }
        }

        val fromHeader = map["from"]?.firstOrNull().orEmpty().ifBlank { "Not supplied" }
        val replyToHeader = map["reply-to"]?.firstOrNull().orEmpty().ifBlank { "Not supplied" }
        val returnPathHeader = map["return-path"]?.firstOrNull().orEmpty().ifBlank { "Not supplied" }
        val messageIdHeader = map["message-id"]?.firstOrNull().orEmpty().ifBlank { "Not supplied" }
        val receivedHops = map["received"]?.toList().orEmpty()

        val fromDomain = EMAIL_REGEX.find(fromHeader)?.groupValues?.get(1)?.lowercase(Locale.US).orEmpty()
        val replyToDomain = EMAIL_REGEX.find(replyToHeader)?.groupValues?.get(1)?.lowercase(Locale.US).orEmpty()
        val returnPathDomain = EMAIL_REGEX.find(returnPathHeader)?.groupValues?.get(1)?.lowercase(Locale.US).orEmpty()

        val authResultsJoined = map["authentication-results"]?.joinToString(" ; ").orEmpty()
        val receivedSpfJoined = map["received-spf"]?.joinToString(" ; ").orEmpty()
        val hasDkimSigHeader = !map["dkim-signature"].isNullOrEmpty()

        val spfResult = parseAuthToken(authResultsJoined, "spf")
            ?: parseReceivedSpf(receivedSpfJoined)
            ?: AuthProtocolResult.UNAVAILABLE

        val dkimResult = parseAuthToken(authResultsJoined, "dkim")
            ?: if (hasDkimSigHeader) AuthProtocolResult.UNAVAILABLE else AuthProtocolResult.UNAVAILABLE

        val dmarcResult = parseAuthToken(authResultsJoined, "dmarc")
            ?: AuthProtocolResult.UNAVAILABLE

        val inconsistencies = mutableListOf<String>()
        if (fromDomain.isNotBlank() && replyToDomain.isNotBlank() && !domainsAligned(fromDomain, replyToDomain)) {
            inconsistencies.add("Reply-To domain ($replyToDomain) differs from From domain ($fromDomain)")
        }
        if (fromDomain.isNotBlank() && returnPathDomain.isNotBlank() && !domainsAligned(fromDomain, returnPathDomain)) {
            inconsistencies.add("Return-Path domain ($returnPathDomain) differs from From domain ($fromDomain)")
        }
        if (spfResult == AuthProtocolResult.FAIL || spfResult == AuthProtocolResult.SOFTFAIL) {
            inconsistencies.add("SPF authentication reported ${spfResult.label}")
        }
        if (dkimResult == AuthProtocolResult.FAIL) {
            inconsistencies.add("DKIM signature verification failed")
        }
        if (dmarcResult == AuthProtocolResult.FAIL) {
            inconsistencies.add("DMARC policy check failed")
        }
        if (hasDkimSigHeader && dkimResult == AuthProtocolResult.UNAVAILABLE) {
            inconsistencies.add("DKIM-Signature header is present, but no Authentication-Results verification verdict was supplied")
        }
        if (spfResult == AuthProtocolResult.UNAVAILABLE && dkimResult == AuthProtocolResult.UNAVAILABLE && dmarcResult == AuthProtocolResult.UNAVAILABLE) {
            inconsistencies.add("Authentication-Results headers are missing; SPF/DKIM/DMARC cannot be verified from supplied input")
        }

        val riskLevel = when {
            spfResult == AuthProtocolResult.FAIL || dkimResult == AuthProtocolResult.FAIL || dmarcResult == AuthProtocolResult.FAIL ->
                RiskLevel.CRITICAL
            inconsistencies.any { it.contains("differs from From domain") } ->
                RiskLevel.HIGH
            inconsistencies.isNotEmpty() ->
                RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }

        val explanation = buildString {
            append("Parsed ${headerLines.size} header field(s) across ${receivedHops.size} Received hop(s). ")
            if (inconsistencies.isEmpty()) {
                append("No header alignment inconsistencies detected; verify sender trust independently.")
            } else {
                append("Findings: ${inconsistencies.joinToString("; ")}.")
            }
        }

        return EmailHeaderReport(
            fromHeader = fromHeader,
            replyToHeader = replyToHeader,
            returnPathHeader = returnPathHeader,
            messageIdHeader = messageIdHeader,
            fromDomain = fromDomain.ifBlank { "Unknown" },
            replyToDomain = replyToDomain.ifBlank { "Not present" },
            returnPathDomain = returnPathDomain.ifBlank { "Not present" },
            receivedHops = receivedHops,
            spfResult = spfResult,
            dkimResult = dkimResult,
            dmarcResult = dmarcResult,
            inconsistencies = inconsistencies,
            riskLevel = riskLevel,
            explanation = explanation
        )
    }

    private fun domainsAligned(a: String, b: String): Boolean =
        a == b || a.endsWith(".$b") || b.endsWith(".$a")

    private fun parseAuthToken(authResults: String, protocol: String): AuthProtocolResult? {
        if (authResults.isBlank()) return null
        val match = Regex("""\b$protocol\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b""", RegexOption.IGNORE_CASE)
            .find(authResults) ?: return null
        return when (match.groupValues[1].lowercase(Locale.US)) {
            "pass" -> AuthProtocolResult.PASS
            "fail" -> AuthProtocolResult.FAIL
            "softfail" -> AuthProtocolResult.SOFTFAIL
            "neutral" -> AuthProtocolResult.NEUTRAL
            "none" -> AuthProtocolResult.NONE
            else -> AuthProtocolResult.UNAVAILABLE
        }
    }

    private fun parseReceivedSpf(receivedSpf: String): AuthProtocolResult? {
        if (receivedSpf.isBlank()) return null
        val lower = receivedSpf.lowercase(Locale.US).trim()
        return when {
            lower.startsWith("pass") -> AuthProtocolResult.PASS
            lower.startsWith("fail") -> AuthProtocolResult.FAIL
            lower.startsWith("softfail") -> AuthProtocolResult.SOFTFAIL
            lower.startsWith("neutral") -> AuthProtocolResult.NEUTRAL
            lower.startsWith("none") -> AuthProtocolResult.NONE
            else -> null
        }
    }

    /**
     * Parses a .eml file into (subject, sender, headers, body).
     */
    fun parseEmlContent(rawEml: String): ParsedEml {
        val normalized = rawEml.replace("\r\n", "\n")
        val splitIdx = normalized.indexOf("\n\n")
        val headerSection = if (splitIdx >= 0) normalized.substring(0, splitIdx) else normalized
        val bodySection = if (splitIdx >= 0) normalized.substring(splitIdx + 2) else ""
        val unfolded = headerSection.replace(Regex("\n[ \t]+"), " ")
        var subject = ""
        var sender = ""
        for (line in unfolded.lines()) {
            when {
                line.startsWith("Subject:", ignoreCase = true) ->
                    subject = line.substringAfter(":").trim()
                line.startsWith("From:", ignoreCase = true) ->
                    sender = line.substringAfter(":").trim()
            }
        }
        return ParsedEml(
            subject = InputSanitizer.sanitizeSingleLine(subject, 200),
            sender = InputSanitizer.sanitizeSingleLine(sender, 200),
            rawHeaders = headerSection,
            body = InputSanitizer.sanitizeText(bodySection, 20_000)
        )
    }

    data class ParsedEml(
        val subject: String,
        val sender: String,
        val rawHeaders: String,
        val body: String
    )

    /**
     * Parses RFC-4180 CSV content for Bulk Email Analysis (max 500 records, 5MB limit).
     */
    fun processBulkCsv(fileName: String, rawCsv: String, maxRows: Int = 500): BulkAnalysisSummary {
        if (rawCsv.length > 5 * 1024 * 1024) {
            throw IllegalArgumentException("CSV file exceeds 5 MB limit.")
        }
        val records = parseCsvRecords(rawCsv)
        if (records.isEmpty()) {
            throw IllegalArgumentException("CSV file contains no records.")
        }

        val header = records.first().map { it.trim().lowercase(Locale.US) }
        val hasHeader = header.any { it in setOf("subject", "sender", "from", "body", "content", "text", "message", "email") }
        val dataRows = if (hasHeader) records.drop(1) else records

        val subjIdx = header.indexOfFirst { it in setOf("subject", "title") }.takeIf { it >= 0 } ?: 0
        val senderIdx = header.indexOfFirst { it in setOf("sender", "from", "email_from") }.takeIf { it >= 0 } ?: 1
        val bodyIdx = header.indexOfFirst { it in setOf("body", "content", "text", "message", "email") }.takeIf { it >= 0 } ?: 2

        val limitedRows = dataRows.take(maxRows)
        val truncatedMsg = if (dataRows.size > maxRows) {
            "Processed first $maxRows of ${dataRows.size} records (maximum batch limit reached)."
        } else null

        val results = limitedRows.mapIndexed { idx, cols ->
            val subject = cols.getOrNull(subjIdx).orEmpty()
            val sender = cols.getOrNull(senderIdx).orEmpty()
            val body = cols.getOrNull(bodyIdx) ?: cols.joinToString(" ")
            val features = analyzeEmailHeuristics(subject, sender, body)
            BulkEmailRowResult(
                rowIndex = idx + 1,
                subject = InputSanitizer.sanitizeSingleLine(subject, 120).ifBlank { "(No Subject)" },
                sender = InputSanitizer.sanitizeSingleLine(sender, 120).ifBlank { "(Unknown)" },
                classification = features.preliminaryClass,
                riskLevel = features.preliminaryRisk,
                spamProbability = features.preliminarySpamProb,
                indicatorSummary = features.phishingIndicators.firstOrNull()
                    ?: features.keywordMatches.firstOrNull()?.let { "Keyword: ${it.first}" }
                    ?: "No indicators found (unverified)"
            )
        }

        return BulkAnalysisSummary(
            fileName = fileName,
            totalRows = results.size,
            spamCount = results.count { it.classification == Classification.SPAM },
            hamCount = results.count { it.classification == Classification.HAM },
            suspiciousOrPhishingCount = results.count {
                it.classification == Classification.PHISHING ||
                    it.classification == Classification.SUSPICIOUS ||
                    it.classification == Classification.SCAM
            },
            rows = results,
            truncatedMessage = truncatedMsg
        )
    }

    private fun parseCsvRecords(input: String): List<List<String>> {
        val rows = mutableListOf<List<String>>()
        var currentRow = mutableListOf<String>()
        val field = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < input.length) {
            val ch = input[i]
            when {
                inQuotes -> {
                    if (ch == '"') {
                        if (i + 1 < input.length && input[i + 1] == '"') {
                            field.append('"')
                            i++
                        } else {
                            inQuotes = false
                        }
                    } else {
                        field.append(ch)
                    }
                }
                ch == '"' -> inQuotes = true
                ch == ',' -> {
                    currentRow.add(field.toString())
                    field.clear()
                }
                ch == '\r' -> {}
                ch == '\n' -> {
                    currentRow.add(field.toString())
                    field.clear()
                    if (currentRow.any { it.isNotBlank() }) rows.add(currentRow)
                    currentRow = mutableListOf()
                }
                else -> field.append(ch)
            }
            i++
        }
        if (field.isNotEmpty() || currentRow.isNotEmpty()) {
            currentRow.add(field.toString())
            if (currentRow.any { it.isNotBlank() }) rows.add(currentRow)
        }
        return rows
    }
}
