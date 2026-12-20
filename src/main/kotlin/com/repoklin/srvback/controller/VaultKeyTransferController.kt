package com.repoklin.srvback.controller

import com.repoklin.srvback.model.VaultKeyTransfer
import com.repoklin.srvback.service.AuthenticatedUser
import com.repoklin.srvback.service.VaultKeyTransferService
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

data class CreateVaultKeyTransferRequest(
    @field:Pattern(regexp = "[a-f0-9]{32}") val id: String,
    @field:Pattern(regexp = "AES-256-GCM") val algorithm: String,
    val schemaVersion: Int,
    @field:NotBlank val nonce: String,
    @field:NotBlank val ciphertext: String
)

data class VaultKeyTransferResponse(
    val id: String,
    val algorithm: String,
    val schemaVersion: Int,
    val nonce: String,
    val ciphertext: String,
    val expiresAt: String
)

@RestController
@RequestMapping("/api/vault/key-transfers")
class VaultKeyTransferController(
    private val service: VaultKeyTransferService
) {
    @PostMapping
    fun create(
        @AuthenticationPrincipal user: AuthenticatedUser,
        @Valid @RequestBody request: CreateVaultKeyTransferRequest
    ): ResponseEntity<VaultKeyTransferResponse> =
        ResponseEntity.ok(
            service.create(
                uid = user.uid,
                id = request.id,
                algorithm = request.algorithm,
                schemaVersion = request.schemaVersion,
                nonce = request.nonce,
                ciphertext = request.ciphertext
            ).toResponse()
        )

    @PostMapping("/{id}/claim")
    fun claim(
        @PathVariable id: String,
        @AuthenticationPrincipal user: AuthenticatedUser
    ): ResponseEntity<VaultKeyTransferResponse> =
        ResponseEntity.ok(service.claim(user.uid, id).toResponse())

    private fun VaultKeyTransfer.toResponse() = VaultKeyTransferResponse(
        id = id,
        algorithm = algorithm,
        schemaVersion = schemaVersion,
        nonce = nonce,
        ciphertext = ciphertext,
        expiresAt = expiresAt.toString()
    )
}
