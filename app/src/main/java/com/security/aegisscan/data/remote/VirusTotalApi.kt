package com.security.aegisscan.data.remote

import com.security.aegisscan.data.model.VirusTotalResponse
import okhttp3.OkHttpClient
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Path
import java.util.concurrent.TimeUnit

interface VirusTotalApi {

    @GET("api/v3/files/{hash}")
    suspend fun getFileReport(
        @Path("hash") hash: String,
        @Header("x-apikey") apiKey: String
    ): Response<VirusTotalResponse>

    companion object {
        private const val BASE_URL = "https://www.virustotal.com/"

        val instance: VirusTotalApi by lazy {
            val logging = HttpLoggingInterceptor().apply {
                level = HttpLoggingInterceptor.Level.BASIC
                redactHeader("x-apikey") // jangan pernah mencatat API key
            }
            val client = OkHttpClient.Builder()
                .addInterceptor(logging)
                .connectTimeout(20, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .build()

            Retrofit.Builder()
                .baseUrl(BASE_URL)
                .client(client)
                .addConverterFactory(GsonConverterFactory.create())
                .build()
                .create(VirusTotalApi::class.java)
        }
    }
}
