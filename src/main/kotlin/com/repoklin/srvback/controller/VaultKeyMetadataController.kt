package com.repoklin.srvback.controller

import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.VaultKeyMetadataService
import jakarta.validation.Valid
import jakarta.validation.constraints.Pattern
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

data class RegisterVaultKeyRequest(
    @field:Pattern(regexp = "[a-f0-9]{64}") val keyFingerprint: String,
    val schemaVersion: Int
)

data class VaultKeyMetadataResponse(
    val keyFingerprint: String,
    val schemaVersion: Int,
    val createdAt: String
)

@RestController
@RequestMapping("/api/vault/key")
class VaultKeyMetadataController(
    private val service: VaultKeyMetadataService
) {
    @PostMapping("/initialize")
    fun initialize(
        @AuthenticationPrincipal user: AuthenticatedUser,
        @Valid @RequestBody request: RegisterVaultKeyRequest
    ): ResponseEntity<VaultKeyMetadataResponse> {
        val metadata = service.registerOrVerify(
            uid = user.uid,
            fingerprint = request.keyFingerprint,
            schemaVersion = request.schemaVersion
        )
        return ResponseEntity.ok(
            VaultKeyMetadataResponse(
                keyFingerprint = metadata.keyFingerprint,
                schemaVersion = metadata.schemaVersion,
                createdAt = metadata.createdAt.toString()
            )
        )
    }
}
