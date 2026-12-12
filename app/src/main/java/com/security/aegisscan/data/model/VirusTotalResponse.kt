package com.security.aegisscan.data.model

import com.google.gson.annotations.SerializedName

/** Respons endpoint `GET /api/v3/files/{hash}` (hanya field yang dibutuhkan). */
data class VirusTotalResponse(
    @SerializedName("data") val data: VirusTotalData? = null
)

data class VirusTotalData(
    @SerializedName("id") val id: String? = null,
    @SerializedName("type") val type: String? = null,
    @SerializedName("attributes") val attributes: VirusTotalAttributes? = null
)

data class VirusTotalAttributes(
    @SerializedName("last_analysis_stats") val lastAnalysisStats: LastAnalysisStats? = null
)

data class LastAnalysisStats(
    @SerializedName("malicious") val malicious: Int = 0,
    @SerializedName("suspicious") val suspicious: Int = 0,
    @SerializedName("undetected") val undetected: Int = 0,
    @SerializedName("harmless") val harmless: Int = 0
) {
    /** Total vendor yang menghasilkan verdict. */
    val totalVendors: Int get() = malicious + suspicious + undetected + harmless
}
