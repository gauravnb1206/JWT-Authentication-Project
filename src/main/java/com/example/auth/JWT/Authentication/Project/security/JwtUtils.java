package com.example.auth.JWT.Authentication.Project.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.List;
import java.util.Map;


@Component
public class JwtUtils {

    private final SecretKey key;
    private final long jwtExpirationMs;

    /**
     * Constructor expects jwt.Secret as either:
     *  - a Base64-encoded string (recommended) -> set base64Secret = true
     *  - or a raw secret string (not recommended unless long and random)
     * Here we treat the configured secret as Base64. If you prefer raw text, replace
     * Decoders.BASE64.decode(secret) with secret.getBytes(StandardCharsets.UTF_8)
     */
    public JwtUtils(@Value("${jwt.secret}") String secret,
                    @Value("${jwt.expirationMs}") long jwtExpirationMs) {
        // If your secret is Base64-encoded (recommended), decode it:
        byte[] keyBytes = Decoders.BASE64.decode(secret);
        this.key = Keys.hmacShaKeyFor(secret.getBytes());

        // If your secret is not Base64 but a plain string, use:
        // this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));

        this.jwtExpirationMs = jwtExpirationMs;
    }

    /**
     * Generate a signed JWT containing username as subject and roles as a claim.
     * Uses HS256 (HMAC + SHA-256) under the hood because key was created with Keys.hmacShaKeyFor(...)
     */
    public String generateToken(String username, List<String> roles) {
        Date now = new Date();
        Date expiry = new Date(now.getTime() + jwtExpirationMs);

        return Jwts.builder()
                .subject(username)
                .claims(Map.of("roles", roles))
                .issuedAt(now)
                .expiration(expiry)
                .signWith(key) // algorithm is inferred from key
                .compact();
    }

    /**
     * Validate token signature and expiration.
     * Returns true if valid, false otherwise.
     */
    public boolean validateToken(String token) {
        try {
            // parseClaimsJws validates both signature and standard claims like expiration
            Jws<Claims> parsed = Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(token);
            // if parsing didn't throw, token is valid
            return true;
        } catch (JwtException | IllegalArgumentException e) {
            // any JwtException means token is invalid (expired, malformed, signature failed, etc.)
            return false;
        }
    }

    /**
     * Extract username (subject) from token. Caller should ensure token is valid first (or handle exceptions).
     */
    public String getUsernameFromToken(String token) {
        Jws<Claims> parsed = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token);
        return parsed.getPayload().getSubject();
    }

    /**
     * Extract roles claim (assumes roles were stored as a List<String> when token was generated).
     */
    @SuppressWarnings("unchecked")
    public List<String> getRolesFromToken(String token) {
        Jws<Claims> parsed = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token);
        Object roles = parsed.getPayload().get("roles");
        return (List<String>) roles;
    }
}
