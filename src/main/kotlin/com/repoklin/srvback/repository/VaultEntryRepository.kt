package com.repoklin.srvback.repository

import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.FieldPath
import com.google.cloud.firestore.Query
import com.repoklin.srvback.exception.VaultKeyConflictException
import com.repoklin.srvback.model.VaultEntry
import com.repoklin.srvback.model.VaultKind
import org.springframework.stereotype.Repository
import java.time.Instant
import java.util.concurrent.ExecutionException

private val VAULT_DOCUMENT_ID = Regex("[a-f0-9]{32}")

data class VaultEntryPage(
    val entries: List<VaultEntry>,
    val nextCursor: String?
)

@Repository
class VaultEntryRepository(private val firestore: Firestore) {
    private fun collection(uid: String) =
        firestore.collection("users").document(uid).collection("vaultEntries")

    private fun keyMetadata(uid: String) =
        firestore.collection("users").document(uid)
            .collection("vaultMetadata").document("current")

    fun findAllByUid(uid: String): List<VaultEntry> =
        collection(uid).get().get().documents.mapNotNull { doc -> fromMap(doc.id, uid, doc.data) }
            .sortedWith(compareByDescending<VaultEntry> { it.favorite }.thenByDescending { it.updatedAt })

    /**
     * Reads a bounded slice of a user's vault in stable document-ID order.
     *
     * The cursor is an opaque continuation value containing only the last document ID.
     * UID is always taken from the verified principal by the service/controller and is
     * never accepted from the cursor or request body.
     */
    fun findPageByUid(uid: String, limit: Int, cursor: String?): VaultEntryPage {
        require(uid.isNotBlank()) { "Authenticated Firebase UID is required" }
        require(limit in 1..100) { "Page size must be between 1 and 100" }
        if (cursor != null) {
            require(VAULT_DOCUMENT_ID.matches(cursor)) { "Invalid vault page cursor" }
        }

        val ownerCollection = collection(uid)
        val baseQuery = ownerCollection
            .orderBy(FieldPath.documentId(), Query.Direction.ASCENDING)
        val anchor = cursor?.let { id ->
            val snapshot = ownerCollection.document(id).get().get()
            require(snapshot.exists()) { "Vault page cursor no longer exists" }
            snapshot
        }
        val pagedQuery = (if (anchor == null) baseQuery else baseQuery.startAfter(anchor))
            .limit(limit + 1)
        val snapshots = pagedQuery.get().get().documents
        val hasMore = snapshots.size > limit
        val pageDocuments = snapshots.take(limit)
        val entries = pageDocuments.mapNotNull { doc -> fromMap(doc.id, uid, doc.data) }
        val nextCursor = if (hasMore) pageDocuments.lastOrNull()?.id else null
        return VaultEntryPage(entries = entries, nextCursor = nextCursor)
    }

    /**
     * Compares the key fingerprint and creates the first entry inside one Firestore
     * transaction. This closes the race where two empty-vault devices initialize
     * different keys between a separate check and write.
     */
    fun create(entry: VaultEntry): VaultEntry {
        val now = Instant.now()
        val created = entry.copy(createdAt = now, updatedAt = now)
        val metadataRef = keyMetadata(entry.uid)
        val entryRef = collection(entry.uid).document(entry.id)

        return try {
            firestore.runTransaction<VaultEntry> { transaction ->
                val metadata = transaction.get(metadataRef).get()
                val existing = transaction.get(entryRef).get()

                verifyFingerprint(metadata.getString("keyFingerprint"), entry.keyFingerprint)
                if (existing.exists()) {
                    throw IllegalArgumentException("A vault entry with this ID already exists")
                }

                transaction.set(entryRef, toMap(created))
                created
            }.get()
        } catch (error: ExecutionException) {
            throw (error.cause as? RuntimeException) ?: IllegalStateException("Vault write failed", error.cause ?: error)
        }
    }

    /**
     * Verifies key ownership and record existence in the same transaction as the update.
     * A stale device key can never write a ciphertext under a different registered key.
     */
    fun save(entry: VaultEntry): VaultEntry {
        val saved = entry.copy(updatedAt = Instant.now())
        val metadataRef = keyMetadata(entry.uid)
        val entryRef = collection(entry.uid).document(entry.id)

        return try {
            firestore.runTransaction<VaultEntry> { transaction ->
                val metadata = transaction.get(metadataRef).get()
                val existing = transaction.get(entryRef).get()

                verifyFingerprint(metadata.getString("keyFingerprint"), entry.keyFingerprint)
                if (!existing.exists()) throw NoSuchElementException("Vault entry not found")

                transaction.set(entryRef, toMap(saved))
                saved
            }.get()
        } catch (error: ExecutionException) {
            throw (error.cause as? RuntimeException)
                ?: IllegalStateException("Vault update failed", error.cause ?: error)
        }
    }

    fun findById(uid: String, id: String): VaultEntry? {
        val snapshot = collection(uid).document(id).get().get()
        return if (snapshot.exists()) fromMap(snapshot.id, uid, snapshot.data) else null
    }

    fun delete(uid: String, id: String, keyFingerprint: String): Boolean {
        val metadataRef = keyMetadata(uid)
        val entryRef = collection(uid).document(id)
        return try {
            firestore.runTransaction<Boolean> { transaction ->
                val metadata = transaction.get(metadataRef).get()
                val entry = transaction.get(entryRef).get()
                verifyFingerprint(metadata.getString("keyFingerprint"), keyFingerprint)
                if (!entry.exists()) {
                    return@runTransaction false
                }
                transaction.delete(entryRef)
                true
            }.get()
        } catch (error: ExecutionException) {
            throw (error.cause as? RuntimeException)
                ?: IllegalStateException("Vault delete failed", error.cause ?: error)
        }
    }

    private fun verifyFingerprint(registered: String?, submitted: String) {
        if (registered.isNullOrBlank() || registered != submitted) {
            throw VaultKeyConflictException(
                "This device is not using the currently registered vault key. Pair a trusted device and try again."
            )
        }
    }

    private fun toMap(entry: VaultEntry) = mapOf(
        "keyFingerprint" to entry.keyFingerprint,
        "kind" to entry.kind.name,
        "title" to entry.title,
        "algorithm" to entry.algorithm,
        "schemaVersion" to entry.schemaVersion,
        "nonce" to entry.nonce,
        "ciphertext" to entry.ciphertext,
        "favorite" to entry.favorite,
        "createdAt" to entry.createdAt.toString(),
        "updatedAt" to entry.updatedAt.toString()
    )

    private fun fromMap(id: String, uid: String, data: Map<String, Any>?): VaultEntry? {
        data ?: return null
        return try {
            VaultEntry(
                id = id,
                uid = uid,
                keyFingerprint = data["keyFingerprint"] as String,
                kind = VaultKind.valueOf(data["kind"] as String),
                title = data["title"] as String,
                algorithm = data["algorithm"] as String,
                schemaVersion = (data["schemaVersion"] as Number).toInt(),
                nonce = data["nonce"] as String,
                ciphertext = data["ciphertext"] as String,
                favorite = data["favorite"] as? Boolean ?: false,
                createdAt = Instant.parse(data["createdAt"] as String),
                updatedAt = Instant.parse(data["updatedAt"] as String)
            )
        } catch (_: Exception) { null }
    }
}
