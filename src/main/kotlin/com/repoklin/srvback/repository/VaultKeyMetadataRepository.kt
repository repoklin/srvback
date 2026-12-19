package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.repoklin.srvback.exception.VaultKeyConflictException
import com.repoklin.srvback.model.VaultKeyMetadata
import org.springframework.stereotype.Repository
import java.time.Instant
import java.util.concurrent.ExecutionException

@Repository
class VaultKeyMetadataRepository(private val firestore: Firestore) {
    fun registerOrVerify(uid: String, fingerprint: String, schemaVersion: Int): VaultKeyMetadata {
        val metadataRef = firestore.collection("users").document(uid)
            .collection("vaultMetadata").document("current")

        return try {
            firestore.runTransaction<VaultKeyMetadata> { transaction ->
            val current = transaction.get(metadataRef).get()

            if (current.exists()) {
                val existingFingerprint = current.getString("keyFingerprint")
                val existingVersion = current.getLong("schemaVersion")?.toInt()
                if (existingFingerprint != fingerprint || existingVersion != schemaVersion) {
                    throw VaultKeyConflictException(
                        "This vault is already initialized with a different key. Recover it from a trusted device."
                    )
                }
                return@runTransaction VaultKeyMetadata(
                    uid = uid,
                    keyFingerprint = fingerprint,
                    schemaVersion = schemaVersion,
                    createdAt = Instant.parse(current.getString("createdAt") ?: Instant.EPOCH.toString())
                )
            }

            val createdAt = Instant.now()
            transaction.set(
                metadataRef,
                mapOf(
                    "keyFingerprint" to fingerprint,
                    "schemaVersion" to schemaVersion,
                    "createdAt" to createdAt.toString()
                )
            )
            VaultKeyMetadata(
                uid = uid,
                keyFingerprint = fingerprint,
                schemaVersion = schemaVersion,
                createdAt = createdAt
            )
            }.get()
        } catch (error: ExecutionException) {
            throw (error.cause as? RuntimeException) ?: IllegalStateException("Vault key registration failed", error.cause ?: error)
        }
    }
}
