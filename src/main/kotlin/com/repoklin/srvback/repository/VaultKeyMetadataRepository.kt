package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.repoklin.srvback.exception.VaultKeyConflictException
import com.repoklin.srvback.model.VaultKeyMetadata
import org.springframework.stereotype.Repository
import java.time.Instant

@Repository
class VaultKeyMetadataRepository(private val firestore: Firestore) {
    fun registerOrVerify(uid: String, fingerprint: String, schemaVersion: Int): VaultKeyMetadata {
        val user = firestore.collection("users").document(uid)
        val metadataRef = user.collection("vaultMetadata").document("current")
        val entriesQuery = user.collection("vaultEntries").limit(1)

        return firestore.runTransaction<VaultKeyMetadata> { transaction ->
            // Read all transactional documents before performing any writes.
            val current = transaction.get(metadataRef).get()
            val hasVaultEntries = transaction.get(entriesQuery).get().documents.isNotEmpty()

            if (current.exists()) {
                val existingFingerprint = current.getString("keyFingerprint")
                val existingVersion = current.getLong("schemaVersion")?.toInt()
                if (existingFingerprint == fingerprint && existingVersion == schemaVersion) {
                    return@runTransaction VaultKeyMetadata(
                        uid = uid,
                        keyFingerprint = fingerprint,
                        schemaVersion = schemaVersion,
                        createdAt = Instant.parse(current.getString("createdAt") ?: Instant.EPOCH.toString())
                    )
                }

                if (hasVaultEntries) {
                    throw VaultKeyConflictException(
                        "This vault is already initialized with a different key. Recover it from a trusted device."
                    )
                }
            } else if (hasVaultEntries) {
                throw VaultKeyConflictException(
                    "Existing vault records have no registered encryption key. Complete the legacy migration before writing."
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
    }
}
