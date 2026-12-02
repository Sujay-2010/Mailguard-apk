package com.example.data.repository

import android.content.Context
import com.example.R
import com.example.data.model.EmailAnalysis
import com.example.data.model.Investigation
import com.example.data.model.InvestigationStatus
import com.example.data.model.ModelMetadata
import com.example.data.model.SecurityNotification
import com.example.data.model.ThemeMode
import com.example.data.model.UserPreferences
import com.example.data.model.UserProfile
import com.google.firebase.Firebase
import com.google.firebase.Timestamp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseUser
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.Query
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await
import java.util.Date
import java.util.concurrent.TimeUnit

class MailGuardRepository(
    private val db: FirebaseFirestore,
    private val auth: FirebaseAuth = Firebase.auth
) {
    constructor(context: Context) : this(
        FirebaseFirestore.getInstance(
            context.applicationContext.getString(R.string.firestore_database_id)
        )
    )

    private fun requireUserId(): String {
        return auth.currentUser?.uid?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
    }

    private fun <T> Flow<T>.guardFirestoreErrors(operationType: OperationType, path: String, uid: String): Flow<T> =
        catch { error ->
            val firestoreError = generateSequence(error) { it.cause }
                .filterIsInstance<FirebaseFirestoreException>()
                .firstOrNull()
            if (firestoreError == null && error is CancellationException) throw error
            val exceptionToLog = firestoreError ?: (error as? Exception)
            if (exceptionToLog != null && auth.currentUser?.uid == uid) {
                handleFirestoreError(exceptionToLog, operationType, path)
            }
            throw error
        }

    fun observeUserProfile(userId: String): Flow<UserProfile?> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "users/$uid"
        emitAll(
            db.collection("users").document(uid)
                .snapshots()
                .map { it.toObject(UserProfile::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE) }
                .guardFirestoreErrors(OperationType.GET, path, uid)
        )
    }

    fun observePreferences(userId: String): Flow<UserPreferences?> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "user_preferences/$uid"
        emitAll(
            db.collection("user_preferences").document(uid)
                .snapshots()
                .map { it.toObject(UserPreferences::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE) }
                .guardFirestoreErrors(OperationType.GET, path, uid)
        )
    }

    fun observeAnalyses(userId: String): Flow<List<EmailAnalysis>> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "analyses"
        emitAll(
            db.collection("analyses")
                .whereEqualTo("userId", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(EmailAnalysis::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.createdAt ?: Timestamp(0, 0) }
                }
                .guardFirestoreErrors(OperationType.LIST, path, uid)
        )
    }

    fun observeInvestigations(userId: String): Flow<List<Investigation>> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "investigations"
        emitAll(
            db.collection("investigations")
                .whereEqualTo("userId", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(Investigation::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.updatedAt ?: it.createdAt ?: Timestamp(0, 0) }
                }
                .guardFirestoreErrors(OperationType.LIST, path, uid)
        )
    }

    fun observeNotifications(userId: String): Flow<List<SecurityNotification>> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "notifications"
        emitAll(
            db.collection("notifications")
                .whereEqualTo("userId", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(SecurityNotification::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.createdAt ?: Timestamp(0, 0) }
                }
                .guardFirestoreErrors(OperationType.LIST, path, uid)
        )
    }

    fun observeModelMetadata(userId: String): Flow<List<ModelMetadata>> = flow {
        val uid = requireUserId()
        check(uid == userId) { "Authenticated user mismatch." }
        val path = "model_metadata"
        emitAll(
            db.collection("model_metadata")
                .whereEqualTo("userId", uid)
                .snapshots()
                .map { snap ->
                    snap.toObjects(ModelMetadata::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedBy { it.algorithm }
                }
                .guardFirestoreErrors(OperationType.LIST, path, uid)
        )
    }

    suspend fun ensureUserInitialized(firebaseUser: FirebaseUser): Result<Unit> {
        val uid = firebaseUser.uid
        val userPath = "users/$uid"
        val prefsPath = "user_preferences/$uid"
        return try {
            val currentUid = requireUserId()
            check(currentUid == uid)
            val userDocRef = db.collection("users").document(uid)
            val existingUser = userDocRef.get().await()
            val displayName = (firebaseUser.displayName?.takeIf { it.isNotBlank() }
                ?: firebaseUser.email?.substringBefore("@")
                ?: "Security Analyst").take(100)
            val email = firebaseUser.email?.take(200)
            val photoUrl = firebaseUser.photoUrl?.toString()?.take(500)

            if (!existingUser.exists()) {
                @Suppress("UNCHECKED_CAST")
                val payload = mapOf(
                    "userId" to uid,
                    "displayName" to displayName,
                    "email" to email,
                    "photoUrl" to photoUrl,
                    "role" to "ANALYST",
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                ).filterValues { it != null } as Map<String, Any>
                userDocRef.set(payload).await()
            }

            val prefsDocRef = db.collection("user_preferences").document(uid)
            if (!prefsDocRef.get().await().exists()) {
                val prefsPayload = mapOf(
                    "userId" to uid,
                    "themeMode" to ThemeMode.LIGHT.name,
                    "language" to "en",
                    "notifyHighRisk" to true,
                    "notifyWeeklyDigest" to false,
                    "storeFullEmailBody" to false,
                    "retentionDays" to 30L,
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                prefsDocRef.set(prefsPayload).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, "$userPath | $prefsPath")
            Result.failure(e)
        }
    }

    suspend fun updateUserProfileName(displayName: String): Result<Unit> {
        val uid = auth.currentUser?.uid ?: "unauthenticated"
        val path = "users/$uid"
        return try {
            val verifiedUid = requireUserId()
            val cleanName = displayName.trim().take(100)
            require(cleanName.isNotEmpty()) { "Display name cannot be empty." }
            db.collection("users").document(verifiedUid)
                .update(
                    mapOf(
                        "displayName" to cleanName,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun savePreferences(prefs: UserPreferences): Result<Unit> {
        val uid = auth.currentUser?.uid ?: "unauthenticated"
        val path = "user_preferences/$uid"
        return try {
            val verifiedUid = requireUserId()
            val cleanRetention = prefs.retentionDays.coerceIn(7L, 365L)
            val cleanLang = if (prefs.language in listOf("en", "es", "fr", "de")) prefs.language else "en"
            @Suppress("UNCHECKED_CAST")
            val updates = mapOf(
                "themeMode" to ThemeMode.fromRaw(prefs.themeMode).name,
                "language" to cleanLang,
                "notifyHighRisk" to prefs.notifyHighRisk,
                "notifyWeeklyDigest" to prefs.notifyWeeklyDigest,
                "storeFullEmailBody" to prefs.storeFullEmailBody,
                "retentionDays" to cleanRetention,
                "mlServiceBaseUrl" to prefs.mlServiceBaseUrl?.trim()?.take(300)?.takeIf { it.isNotEmpty() },
                "threatIntelBaseUrl" to prefs.threatIntelBaseUrl?.trim()?.take(300)?.takeIf { it.isNotEmpty() },
                "updatedAt" to FieldValue.serverTimestamp()
            ).filterValues { it != null } as Map<String, Any>
            db.collection("user_preferences").document(verifiedUid).update(updates).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun saveAnalysis(analysis: EmailAnalysis): Result<String> {
        var path = "analyses"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("analyses").document()
            path = docRef.path
            val payload = analysis.copy(userId = uid).toCreateMap()
            docRef.set(payload).await()
            Result.success(docRef.id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    suspend fun deleteAnalysis(analysisId: String): Result<Unit> {
        val path = "analyses/$analysisId"
        return try {
            requireUserId()
            require(analysisId.isNotBlank()) { "Analysis ID cannot be blank." }
            db.collection("analyses").document(analysisId).delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    suspend fun purgeAllUserAnalyses(): Result<Int> {
        val path = "analyses"
        return try {
            val uid = requireUserId()
            val snap = db.collection("analyses").whereEqualTo("userId", uid).get().await()
            var count = 0
            snap.documents.chunked(400).forEach { chunk ->
                val batch = db.batch()
                chunk.forEach { doc ->
                    batch.delete(doc.reference)
                    count++
                }
                batch.commit().await()
            }
            Result.success(count)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    suspend fun purgeExpiredAnalyses(retentionDays: Long): Result<Int> {
        val path = "analyses"
        return try {
            val uid = requireUserId()
            val cutoff = Timestamp(Date(System.currentTimeMillis() - TimeUnit.DAYS.toMillis(retentionDays.coerceIn(7L, 365L))))
            val snap = db.collection("analyses").whereEqualTo("userId", uid).get().await()
            val expired = snap.documents.filter { doc ->
                val created = doc.getTimestamp("createdAt")
                created != null && created < cutoff
            }
            expired.chunked(400).forEach { chunk ->
                val batch = db.batch()
                chunk.forEach { batch.delete(it.reference) }
                batch.commit().await()
            }
            Result.success(expired.size)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    suspend fun createInvestigation(investigation: Investigation): Result<String> {
        var path = "investigations"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("investigations").document()
            path = docRef.path
            val payload = investigation.copy(userId = uid).toCreateMap()
            docRef.set(payload).await()
            Result.success(docRef.id)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    suspend fun updateInvestigation(
        investigationId: String,
        title: String,
        notes: String,
        status: InvestigationStatus,
        riskAssessment: String,
        evidenceIndicators: List<String>,
        timelineEvents: List<String>
    ): Result<Unit> {
        val path = "investigations/$investigationId"
        return try {
            requireUserId()
            require(investigationId.isNotBlank()) { "Investigation ID is required." }
            db.collection("investigations").document(investigationId)
                .update(
                    mapOf(
                        "title" to title.ifBlank { "Untitled Investigation" }.take(200),
                        "notes" to notes.take(4000),
                        "status" to status.name,
                        "riskAssessment" to riskAssessment.take(2000),
                        "evidenceIndicators" to evidenceIndicators.take(25),
                        "timelineEvents" to timelineEvents.take(30),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun deleteInvestigation(investigationId: String): Result<Unit> {
        val path = "investigations/$investigationId"
        return try {
            requireUserId()
            db.collection("investigations").document(investigationId).delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    suspend fun createNotification(notification: SecurityNotification): Result<Unit> {
        var path = "notifications"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("notifications").document()
            path = docRef.path
            docRef.set(notification.copy(userId = uid).toCreateMap()).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    suspend fun markNotificationRead(notificationId: String, read: Boolean = true): Result<Unit> {
        val path = "notifications/$notificationId"
        return try {
            requireUserId()
            db.collection("notifications").document(notificationId)
                .update(
                    mapOf(
                        "readFlag" to read,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun upsertModelMetadata(metadata: ModelMetadata): Result<Unit> {
        val docId = "${metadata.userId}_${metadata.modelKey}".replace(Regex("[^a-zA-Z0-9_\\-]"), "_").take(120)
        val path = "model_metadata/$docId"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("model_metadata").document(docId)
            val existing = docRef.get().await()
            if (existing.exists()) {
                docRef.update(
                    mapOf(
                        "displayName" to metadata.displayName.take(100),
                        "version" to metadata.version.take(50),
                        "endpointUrl" to metadata.endpointUrl.take(300),
                        "metricsAvailable" to metadata.metricsAvailable,
                        "lastTrainingDate" to metadata.lastTrainingDate.take(60),
                        "datasetName" to metadata.datasetName.take(120),
                        "datasetSize" to metadata.datasetSize.coerceAtLeast(0L),
                        "accuracy" to metadata.accuracy.coerceIn(0.0, 1.0),
                        "precision" to metadata.precision.coerceIn(0.0, 1.0),
                        "recall" to metadata.recall.coerceIn(0.0, 1.0),
                        "f1Score" to metadata.f1Score.coerceIn(0.0, 1.0),
                        "confusionMatrix" to metadata.confusionMatrix.take(4),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            } else {
                docRef.set(metadata.copy(userId = uid).toCreateMap()).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    suspend fun deleteAllUserDataAndAccount(): Result<Unit> {
        val uid = auth.currentUser?.uid ?: "unauthenticated"
        return try {
            val verifiedUid = requireUserId()
            val collections = listOf("analyses", "investigations", "notifications", "model_metadata")
            for (col in collections) {
                val snap = db.collection(col).whereEqualTo("userId", verifiedUid).get().await()
                snap.documents.chunked(400).forEach { chunk ->
                    val batch = db.batch()
                    chunk.forEach { batch.delete(it.reference) }
                    batch.commit().await()
                }
            }
            db.collection("user_preferences").document(verifiedUid).delete().await()
            db.collection("users").document(verifiedUid).delete().await()
            auth.currentUser?.delete()?.await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, "users/$uid")
            Result.failure(e)
        }
    }
}
