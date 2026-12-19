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
- Sensitive payloads must be encrypted by the client. The backend stores opaque ciphertext and nonce metadata; it must never decrypt vault contents.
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
- `GET /api/vault` lists the current user's records.
- `POST /api/vault` creates a record.
- `PUT /api/vault/{id}` updates a record.
- `DELETE /api/vault/{id}` deletes a record.
- `GET /actuator/health` reports service health.

Protected endpoints require the Firebase ID token directly as a Bearer token. No secondary application JWT is issued.

## Run and test

```sh
./gradlew test
./gradlew bootJar
```

Use the Firestore Emulator for integration tests and local data. The repository includes a Firebase Emulator configuration. CI installs the Firebase CLI and runs:

```sh
firebase emulators:exec --only firestore --project kripta-test "./gradlew test bootJar --no-daemon"
```

The repository integration test exercises owner isolation and CRUD against the emulator. Production credentials must not be used in CI. Configure the Firebase Auth Emulator separately for token integration tests.

## Security notes

The backend is intentionally unable to decrypt vault data. Never log ID tokens, App Check tokens, encrypted payloads, passwords, seed phrases, or personal secret fields. App Check enforcement must be enabled once the corresponding platform attestation providers are configured for all supported clients.
