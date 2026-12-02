package com.example.data.remote

import com.example.data.model.MlAlgorithm
import com.example.data.model.MlModelsResponse
import com.example.data.model.MlPredictRequest
import com.example.data.model.MlPredictResponse
import com.example.data.model.ThreatIntelLookupResponse
import com.example.security.InputSanitizer
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.moshi.MoshiConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.POST
import retrofit2.http.Query
import java.util.concurrent.TimeUnit

interface ExternalMlApi {
    @GET("health")
    suspend fun healthCheck(): Response<Map<String, Any>>

    @GET("models/metadata")
    suspend fun getModelsMetadata(): Response<MlModelsResponse>

    @POST("predict")
    suspend fun predictSpam(@Body request: MlPredictRequest): Response<MlPredictResponse>
}

interface ExternalThreatIntelApi {
    @GET("lookup")
    suspend fun lookupIndicator(@Query("indicator") indicator: String): Response<ThreatIntelLookupResponse>
}

class PythonMlServiceClient {

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val okHttpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .addInterceptor(
            HttpLoggingInterceptor().apply {
                level = HttpLoggingInterceptor.Level.BASIC
            }
        )
        .build()

    private fun buildRetrofit(baseUrl: String): Result<Retrofit> {
        val validated = InputSanitizer.validateExternalHttpsEndpoint(baseUrl)
        return validated.map { safeBaseUrl ->
            Retrofit.Builder()
                .baseUrl(safeBaseUrl)
                .client(okHttpClient)
                .addConverterFactory(MoshiConverterFactory.create(moshi))
                .build()
        }
    }

    suspend fun testConnection(baseUrl: String): Result<String> {
        return try {
            val retrofit = buildRetrofit(baseUrl).getOrElse { return Result.failure(it) }
            val resp = retrofit.create(ExternalMlApi::class.java).healthCheck()
            if (resp.isSuccessful) {
                Result.success("Connected (HTTP ${resp.code()})")
            } else {
                Result.failure(Exception("ML service returned HTTP ${resp.code()}"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Connection failed: ${e.localizedMessage ?: "Network error"}"))
        }
    }

    suspend fun fetchModelsMetadata(baseUrl: String): Result<MlModelsResponse> {
        return try {
            val retrofit = buildRetrofit(baseUrl).getOrElse { return Result.failure(it) }
            val resp = retrofit.create(ExternalMlApi::class.java).getModelsMetadata()
            val body = resp.body()
            if (resp.isSuccessful && body != null) {
                Result.success(body)
            } else {
                Result.failure(Exception("Failed to fetch model metadata (HTTP ${resp.code()})"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Unable to reach Python ML service: ${e.localizedMessage ?: "Network error"}"))
        }
    }

    suspend fun predictWithModel(
        baseUrl: String,
        algorithm: MlAlgorithm,
        subject: String,
        sender: String,
        body: String
    ): Result<MlPredictResponse> {
        return try {
            val retrofit = buildRetrofit(baseUrl).getOrElse { return Result.failure(it) }
            val api = retrofit.create(ExternalMlApi::class.java)
            val resp = api.predictSpam(
                MlPredictRequest(
                    subject = subject.take(500),
                    sender = sender.take(300),
                    body = body.take(15_000),
                    model = algorithm.key
                )
            )
            val payload = resp.body()
            if (resp.isSuccessful && payload != null) {
                Result.success(payload)
            } else {
                Result.failure(Exception("ML prediction failed with HTTP ${resp.code()}"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("ML inference request failed: ${e.localizedMessage ?: "Network error"}"))
        }
    }

    suspend fun queryThreatIntel(
        baseUrl: String,
        indicator: String
    ): Result<ThreatIntelLookupResponse> {
        return try {
            val retrofit = buildRetrofit(baseUrl).getOrElse { return Result.failure(it) }
            val api = retrofit.create(ExternalThreatIntelApi::class.java)
            val resp = api.lookupIndicator(indicator.take(500))
            val payload = resp.body()
            if (resp.isSuccessful && payload != null) {
                Result.success(payload)
            } else {
                Result.failure(Exception("Threat intel provider returned HTTP ${resp.code()}"))
            }
        } catch (e: Exception) {
            Result.failure(Exception("Threat intel lookup failed: ${e.localizedMessage ?: "Network error"}"))
        }
    }
}
