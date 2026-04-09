package com.example.cwe319.token;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping(produces = MediaType.APPLICATION_JSON_VALUE)
public class AuthController {

	private static final String JWT_SECRET = "dev-hs256-secret-change-me";

	@PostMapping(path = "/auth/token-exchange", consumes = MediaType.APPLICATION_JSON_VALUE)
	public ResponseEntity<?> tokenExchange(@RequestBody Map<String, Object> body) {
		String username = stringOrEmpty(body.get("username"));
		String password = stringOrEmpty(body.get("password"));
		if (username.isEmpty() || password.isEmpty()) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST)
				.body(Map.of("ok", false, "error", "Missing credentials"));
		}
		String token = JwtUtil.createHs256Token(JWT_SECRET, username, 3600);
		return ResponseEntity.ok(Map.of(
			"ok", true,
			"token", token,
			"user", Map.of("username", username)
		));
	}

	@GetMapping("/api/secure-data")
	public ResponseEntity<?> secureData(@RequestHeader HttpHeaders headers) {
		String auth = headers.getFirst(HttpHeaders.AUTHORIZATION);
		if (auth == null || !auth.startsWith("Bearer ")) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
				.body(Map.of("ok", false, "error", "Unauthorized"));
		}
		String token = auth.substring("Bearer ".length());
		JwtUtil.VerifiedJwt verified = JwtUtil.verifyHs256Token(JWT_SECRET, token);
		if (!verified.valid()) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
				.body(Map.of("ok", false, "error", "Invalid or expired token"));
		}
		return ResponseEntity.ok(Map.of(
			"ok", true,
			"message", "Access granted",
			"subject", verified.subject(),
			"payload", verified.payloadJson()
		));
	}

	private static String stringOrEmpty(Object o) {
		return o == null ? "" : String.valueOf(o);
	}
}
