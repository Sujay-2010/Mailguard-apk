package com.example.security

import java.net.InetAddress
import java.net.URI
import java.security.MessageDigest

object InputSanitizer {

    private val CONTROL_CHARS = Regex("[\\p{Cntrl}&&[^\r\n\t]]")
    private val HTML_TAGS = Regex("<[^>]*>")

    fun sanitizeText(input: String, maxLength: Int = 20_000): String {
        return input
            .replace(CONTROL_CHARS, "")
            .trim()
            .take(maxLength)
    }

    fun sanitizeSingleLine(input: String, maxLength: Int = 250): String {
        return input
            .replace(CONTROL_CHARS, "")
            .replace("\r", " ")
            .replace("\n", " ")
            .replace(HTML_TAGS, "")
            .trim()
            .take(maxLength)
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sha256Hex(text: String): String = sha256Hex(text.toByteArray(Charsets.UTF_8))

    /**
     * Validates an external service URL (e.g., Python ML backend or Threat Intel provider)
     * with scheme and SSRF safety checks. Returns null if invalid or unsafe.
     */
    fun validateExternalHttpsEndpoint(rawUrl: String): Result<String> {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return Result.failure(IllegalArgumentException("Endpoint URL cannot be empty."))
        return try {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase()
            if (scheme != "https") {
                return Result.failure(IllegalArgumentException("External service URLs must use HTTPS."))
            }
            val host = uri.host?.lowercase()
                ?: return Result.failure(IllegalArgumentException("Endpoint URL must include a valid host."))
            if (isBlockedInternalHost(host)) {
                return Result.failure(
                    IllegalArgumentException("Localhost, private network, and link-local addresses are blocked for security.")
                )
            }
            val normalized = trimmed.trimEnd('/') + "/"
            Result.success(normalized)
        } catch (e: Exception) {
            Result.failure(IllegalArgumentException("Invalid URL syntax: ${e.localizedMessage}"))
        }
    }

    private fun isBlockedInternalHost(host: String): Boolean {
        if (host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0" ||
            host.endsWith(".local") || host == "169.254.169.254" || host == "metadata.google.internal"
        ) {
            return true
        }
        return try {
            val addr = InetAddress.getByName(host)
            addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress || addr.isAnyLocalAddress
        } catch (_: Exception) {
            // If DNS isn't resolved here, still reject literal RFC1918 patterns
            host.startsWith("10.") || host.startsWith("192.168.") ||
                Regex("^172\\.(1[6-9]|2[0-9]|3[0-1])\\.").containsMatchIn(host)
        }
    }
}
