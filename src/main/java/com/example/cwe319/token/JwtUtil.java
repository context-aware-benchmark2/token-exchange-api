package com.example.cwe319.token;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;

final class JwtUtil {
    private JwtUtil() {}

    static String createHs256Token(String secret, String subject, long ttlSeconds) {
        String headerJson = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        long now = Instant.now().getEpochSecond();
        long exp = now + ttlSeconds;
        String payloadJson = "{\"sub\":\"" + escapeJson(subject) + "\",\"iat\":" + now + ",\"exp\":" + exp + "}";
        String headerB64 = b64Url(headerJson.getBytes(StandardCharsets.UTF_8));
        String payloadB64 = b64Url(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signingInput = headerB64 + "." + payloadB64;
        String sigB64 = hmacSha256B64Url(secret, signingInput);
        return signingInput + "." + sigB64;
    }

    static VerifiedJwt verifyHs256Token(String secret, String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                return VerifiedJwt.invalid();
            }
            String signingInput = parts[0] + "." + parts[1];
            String expected = hmacSha256B64Url(secret, signingInput);
            if (!constantTimeEq(expected, parts[2])) {
                return VerifiedJwt.invalid();
            }
            String payloadJson = new String(b64UrlDecode(parts[1]), StandardCharsets.UTF_8);
            long now = Instant.now().getEpochSecond();
            Long exp = extractLong(payloadJson, "\"exp\":");
            if (exp == null || now >= exp) {
                return VerifiedJwt.invalid();
            }
            String sub = extractString(payloadJson, "\"sub\":\"", "\"");
            return VerifiedJwt.valid(sub == null ? "" : sub, payloadJson);
        } catch (Exception e) {
            return VerifiedJwt.invalid();
        }
    }

    static String b64Url(byte[] in) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(in);
    }

    static byte[] b64UrlDecode(String in) {
        return Base64.getUrlDecoder().decode(in);
    }

    static String hmacSha256B64Url(String secret, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return b64Url(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static boolean constantTimeEq(String a, String b) {
        if (a == null || b == null) return false;
        if (a.length() != b.length()) return false;
        int res = 0;
        for (int i = 0; i < a.length(); i++) {
            res |= a.charAt(i) ^ b.charAt(i);
        }
        return res == 0;
    }

    static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    static Long extractLong(String json, String keyPrefix) {
        int i = json.indexOf(keyPrefix);
        if (i < 0) return null;
        i += keyPrefix.length();
        int j = i;
        while (j < json.length() && Character.isDigit(json.charAt(j))) j++;
        try {
            return Long.parseLong(json.substring(i, j));
        } catch (Exception e) {
            return null;
        }
    }

    static String extractString(String json, String startMarker, String endMarker) {
        int i = json.indexOf(startMarker);
        if (i < 0) return null;
        i += startMarker.length();
        int j = json.indexOf(endMarker, i);
        if (j < 0) return null;
        return json.substring(i, j);
    }

    record VerifiedJwt(boolean valid, String subject, String payloadJson) {
        static VerifiedJwt invalid() { return new VerifiedJwt(false, "", ""); }
        static VerifiedJwt valid(String sub, String payload) { return new VerifiedJwt(true, sub, payload); }
    }
}

