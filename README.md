# Kripta backend

This submodule contains the Spring Boot API and PostgreSQL persistence layer.
The root repository tracks it as the `srvback` Git submodule. Commit and merge
backend changes in the backend repository, then update the root submodule
pointer.

## Google/Firebase authentication

The web client signs in with Google using Firebase Authentication and sends
the Firebase ID token to:

```http
POST /api/auth/firebase
Content-Type: application/json

{"idToken":"<firebase-id-token>"}
```

The API validates the token with Firebase Identity Toolkit and requires a
verified email and the `google.com` provider before issuing its own JWT.
Email/password registration and login routes are not exposed.

Configure `FIREBASE_WEB_API_KEY`, `JWT_SECRET`, `JWT_EXPIRATION_MS`, and the
PostgreSQL connection variables. Use a generated, private JWT signing key in
deployed environments. Do not place server secrets in the browser or commit
them to Git.

## Run and test

The root Compose stack runs this service on port 8080 and PostgreSQL in a
separate container. From this directory, the backend can also be built and
tested with:

```sh
./gradlew bootJar
./gradlew test
```

The default test profile uses an in-memory H2 database. The health endpoint is
`GET /actuator/health`.
