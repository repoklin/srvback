# Kripta backend

This submodule contains the Spring Boot API. The root repository tracks it as the
`srvback` Git submodule. Backend changes are developed and merged here before
updating the root submodule pointer.

## Architecture

- Spring Boot/Kotlin is the API and business-rule boundary.
- Firebase Authentication with Google is the only account identity provider.
- The client sends its Firebase ID token as `Authorization: Bearer <token>`.
- The API verifies ID tokens with Firebase Admin SDK and uses the verified Firebase UID.
- Cloud Firestore stores vault documents under `users/{uid}/vaultEntries/{entryId}`.
- AES-256-GCM client encryption protects vault entry fields. The backend stores only the versioned opaque envelope and generic metadata.
- A random client-side key fingerprint is registered once per Firebase UID; vault writes atomically verify it inside Firestore transactions.
- Trusted-device key transfer uses a five-minute, single-use AES-GCM envelope. The wrapping secret is shared out-of-band and never sent to the backend.
- PostgreSQL, JPA, custom application JWTs, and email/password authentication are not part of this backend.

## Firebase configuration

Set the Firebase project and Firestore database identifiers:

```sh
export FIREBASE_PROJECT_ID="your-firebase-project-id"
export FIREBASE_DATABASE_ID="(default)"
```

For local development, authenticate with Google Application Default Credentials:

```sh
gcloud auth application-default login
gcloud config set project "$FIREBASE_PROJECT_ID"
```

For deployed environments, attach a dedicated service identity with only the Firestore permissions required by the API. Do not commit service-account JSON files or bake credentials into the container.

Enable the Google provider in Firebase Authentication. The API rejects ID tokens that are invalid, expired/revoked, not from the configured Firebase project, not Google sign-ins, or do not have a verified email.

Configure browser origins explicitly with `APP_CORS_ALLOWED_ORIGINS` (comma-separated). Do not use wildcard origins in production.

## Firestore data model

```
users/{firebaseUid}/vaultEntries/{entryId}
```

The UID comes exclusively from the verified Firebase ID token, never from a request field. Every list, update, and delete is scoped to this UID. Firestore Admin SDK calls bypass Firestore Security Rules, so backend authorization and IAM are mandatory. If clients use only this API, Firestore Rules should deny direct client access.

## API

- `POST /api/auth/firebase` accepts an ID token for a sign-in verification/bootstrap response.
- `GET /api/vault` lists the current user's records (legacy, unbounded response retained for existing clients).
- `GET /api/vault/page?limit=50&cursor=<nextCursor>` returns a bounded page (1–100 records) and an opaque continuation cursor. The authenticated Firebase UID scopes every page; cursors cannot change the owner.
- `POST /api/vault` creates a record.
- `PUT /api/vault/{id}` updates a record.
- `DELETE /api/vault/{id}` deletes a record.
- `POST /api/vault/key/initialize` registers/verifies the immutable SHA-256 fingerprint of the client's random vault key.
- `POST /api/vault/key-transfers` creates a five-minute encrypted device-key transfer.
- `POST /api/vault/key-transfers/{id}/claim` atomically claims a transfer once.
- `GET /actuator/health` reports service health.

Protected endpoints require the Firebase ID token directly as a Bearer token. No secondary application JWT is issued.

## API rate limits

The application applies a first-line per-instance fixed-window limiter after Firebase authentication:

- `POST /api/auth/firebase`: 10 requests/minute per direct remote IP.
- Key-transfer creation/claim: 10 requests/minute per verified Firebase UID.
- Vault writes: 120 requests/minute per verified Firebase UID.
- Vault reads/page queries: 240 requests/minute per verified Firebase UID.

Limits can be tuned with `API_RATE_LIMIT_AUTH_PER_MINUTE`, `API_RATE_LIMIT_TRANSFERS_PER_MINUTE`, `API_RATE_LIMIT_VAULT_WRITES_PER_MINUTE`, and `API_RATE_LIMIT_VAULT_READS_PER_MINUTE`. Rejections return HTTP 429 and a `Retry-After` header. The in-memory key store is bounded and periodically expires old windows.

These limits are defense-in-depth only and are local to one JVM. Production deployments with multiple replicas must enforce shared/distributed rate limits at the trusted gateway/WAF. The application ignores forwarded headers unless the direct peer belongs to an explicitly configured trusted proxy CIDR. Set `TRUSTED_PROXY_CIDRS` to a comma-separated list of proxy IPs/CIDRs only when the hosting proxy is configured to append the real client address to `X-Forwarded-For`. The filter walks that chain from the trusted side and ignores client-supplied prefixes. Leave the setting empty when the API is not behind a trusted proxy; never trust arbitrary forwarded headers.

## Run and test

```sh
./gradlew test
./gradlew bootJar
```

Use the Firestore and Authentication Emulators for integration tests and local data. The repository includes a Firebase Emulator configuration.

```sh
firebase emulators:start --only firestore,auth --project kripta-test
```

In another shell, set the emulator environment and run the suite:

```sh
export FIRESTORE_EMULATOR_HOST="127.0.0.1:8080"
export FIREBASE_AUTH_EMULATOR_HOST="127.0.0.1:9099"
./gradlew test bootJar --no-daemon
```

CI starts both emulators, waits for readiness, exports the same variables, and then runs Gradle. Integration tests cover Firestore CRUD, owner isolation, atomic key-fingerprint checks, one-time device transfers, and Firebase Auth token verification for Google/non-Google providers, verified email, expiry, revocation, and wrong-project claims. Emulator-issued tokens are accepted only while the emulator environment variable is set; never set it in production.

## Security notes

The backend is intentionally unable to decrypt vault data. Never log ID tokens, App Check tokens, encrypted payloads, passwords, seed phrases, or personal secret fields. Protected endpoints verify both Firebase ID tokens and Firebase App Check tokens. Local emulator bypass is explicit and test-only. App Check must remain enabled in production, with provider setup completed for each shipped client. Desktop production attestation is not implemented yet, so Desktop is not a production-supported target while App Check is enforced.


## Production security deployment

Before production deployment, follow [docs/FIRESTORE_SECURITY_DEPLOYMENT.md](docs/FIRESTORE_SECURITY_DEPLOYMENT.md)
for workload identity, least-privilege IAM, deny-by-default Firestore Rules,
Firebase Authentication/App Check, device-key metadata, TTL cleanup and
gateway rate limiting. Firestore Rules do not constrain the Admin SDK; all
ownership checks remain mandatory in the backend.
