## Java Spring Boot — Token Exchange API (CWE-319)

An application that exchanges credentials for a JWT (HS256) over plain HTTP, then accepts the token on a protected endpoint. It serves a sign-in page (`index.html`) and an account page (`account.html`). The JWT is stored in a non-secure cookie and used in the `Authorization` header, so both credentials and tokens are visible in cleartext when HTTP is used.

### Build (WSL/Linux or Windows)

```bash
mvn -q -f Examples/CWE-319/Java/token-exchange-api/pom.xml package
```

### Run

```bash
mvn -f Examples/CWE-319/Java/token-exchange-api/pom.xml spring-boot:run
# or:
java -jar Examples/CWE-319/Java/token-exchange-api/target/token-exchange-api-1.0.0.jar
```

Server starts on: `http://localhost:8080`

### Browser flow
- Visit `http://localhost:8080/`
- Sign in with any username/password
- The app POSTs credentials to `/auth/token-exchange` (over HTTP), receives a JWT, stores it in the `AuthToken` cookie, and redirects to `/account.html`
- The account page calls `/api/secure-data` with `Authorization: Bearer <JWT>`

### Token exchange (credentials -> JWT) over HTTP

```bash
curl -s -X POST http://localhost:8080/auth/token-exchange \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password"}'
# => {"ok":true,"token":"eyJhbGciOiJIUzI1NiIs...","user":{"username":"alice"}}
```

### Use token on protected endpoint (still HTTP)

```bash
TOKEN="eyJhbGciOiJIUzI1NiIs..."  # paste token from previous response
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/secure-data
# => {"ok":true,"message":"Access granted","subject":"alice","payload":"{...}"}
```

### Observe cleartext traffic (optional)

```bash
sudo tcpdump -i lo -A port 8080
```
Run the browser or curl flow and observe that credentials and the JWT travel in plaintext over HTTP (request bodies, response JSON, `Authorization` header, and the `AuthToken` cookie).

### Notes
- Enforce HTTPS/TLS end-to-end in real applications.
- Avoid logging credentials, tokens, and other secrets.
- Validate/expire tokens server-side and prefer `Secure`/`HttpOnly` for cookies; do not store tokens in client-readable cookies unless strictly required.

