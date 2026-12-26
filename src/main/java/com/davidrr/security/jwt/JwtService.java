package com.davidrr.security.jwt;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.math.BigDecimal;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.time.Instant;
import java.util.Collection;

@Service
public class JwtService {

    private static final AccountStatusUserDetailsChecker ACCOUNT_STATUS = new AccountStatusUserDetailsChecker();

    @Value("${security.jwt.secret-key}")
    private String secretKeyValue;

    @Value("${security.jwt.expiration:900000}")
    private long jwtExpirationMs;

    @Value("${security.jwt.issuer:code-diary}")
    private String issuer;

    private SecretKey secretKey;

    @PostConstruct
    void init() {
        if (!validText(issuer) || !issuer.equals(issuer.strip())) {
            throw new IllegalArgumentException("Invalid JWT issuer configuration");
        }
        // JJWT serializes Date claims as whole seconds; shorter lifetimes can expire at issuance.
        if (jwtExpirationMs < 1000) {
            throw new IllegalArgumentException("Invalid JWT expiration configuration");
        }
        try {
            Math.addExact(Instant.now().toEpochMilli(), jwtExpirationMs);
        } catch (ArithmeticException overflow) {
            throw new IllegalArgumentException("Invalid JWT expiration configuration");
        }
        if (secretKeyValue == null || secretKeyValue.isBlank()) {
            throw new IllegalArgumentException("Invalid JWT signing key configuration");
        }
        byte[] keyBytes;
        try {
            keyBytes = java.util.Base64.getDecoder().decode(secretKeyValue);
        } catch (IllegalArgumentException standardFailure) {
            try {
                keyBytes = java.util.Base64.getUrlDecoder().decode(secretKeyValue);
            } catch (IllegalArgumentException urlFailure) {
                throw new IllegalArgumentException("Invalid JWT signing key configuration");
            }
        }
        this.secretKey = Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateToken(UserDetails userDetails) {
        if (userDetails == null) {
            throw new IllegalArgumentException("Invalid JWT subject");
        }
        ACCOUNT_STATUS.check(userDetails);
        return generateToken(
                userDetails.getUsername(),
                extractRoles(userDetails.getAuthorities())
        );
    }

    public String generateToken(String username, List<String> roles) {
        if (!validText(username)) {
            throw new IllegalArgumentException("Invalid JWT subject");
        }
        Instant now = Instant.now();
        Date expiration;
        try {
            expiration = new Date(Math.addExact(now.toEpochMilli(), jwtExpirationMs));
        } catch (ArithmeticException overflow) {
            throw new IllegalStateException("Invalid JWT expiration configuration");
        }

        return Jwts.builder()
                .setSubject(username)
                .setIssuer(issuer)
                .setId(UUID.randomUUID().toString())
                .setIssuedAt(Date.from(now))
                .setExpiration(expiration)
                .claim("roles", roles)
                .signWith(secretKey)
                .compact();
    }

    /** Returns the subject only after complete access-token validation. */
    public String extractUsername(String token) {
        return extractAllClaims(token).getSubject();
    }

    public String extractJti(String token) {
        return extractAllClaims(token).getId();
    }

    public List<String> extractRoles(String token) {
        Claims claims = extractAllClaims(token);
        Object rawRoles = claims.get("roles");

        if (rawRoles instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }

        return List.of();
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        Claims claims;
        try {
            claims = extractAllClaims(token);
        } catch (IssuerMismatchException mismatch) {
            // Preserve the existing boolean result for a different, well-formed issuer.
            return false;
        }
        if (userDetails == null || !claims.getSubject().equals(userDetails.getUsername())) {
            return false;
        }
        ACCOUNT_STATUS.check(userDetails);
        return claims.getExpiration().after(new Date());
    }

    private Claims extractAllClaims(String token) {
        if (token == null || token.isBlank()) {
            throw invalidClaims();
        }
        try {
            // The one parser and validation path shared by every public token reader.
            Jws<Claims> signed = Jwts.parserBuilder()
                    .setSigningKey(secretKey)
                    .build()
                    .parseClaimsJws(token);
            Claims claims = signed.getBody();
            if (claims == null
                    || !(claims.get(Claims.SUBJECT) instanceof String subject) || !validText(subject)
                    || !(claims.get(Claims.ISSUER) instanceof String tokenIssuer) || !validText(tokenIssuer)
                    || !(claims.get(Claims.EXPIRATION) instanceof Number expirationSeconds)) {
                throw invalidClaims();
            }
            // Preserve the parser's whole-second Date precision, including numeric fractions. Reject
            // string coercion and overflow instead of accepting a wrapped Date.
            long seconds = new BigDecimal(expirationSeconds.toString()).toBigInteger().longValueExact();
            long millis = Math.multiplyExact(seconds, 1000L);
            Date expiration = claims.getExpiration();
            if (expiration == null || expiration.getTime() != millis) {
                throw invalidClaims();
            }
            if (!expiration.after(new Date())) {
                throw new ExpiredJwtException(signed.getHeader(), claims, "Access token expired");
            }
            if (!issuer.equals(tokenIssuer)) {
                throw new IssuerMismatchException();
            }
            return claims;
        } catch (JwtException failure) {
            throw failure;
        } catch (IllegalArgumentException | IllegalStateException | ClassCastException | ArithmeticException invalid) {
            throw invalidClaims();
        }
    }

    private static boolean validText(String value) {
        return value != null && !value.isBlank() && value.codePoints().noneMatch(Character::isISOControl);
    }

    private static MalformedJwtException invalidClaims() {
        return new MalformedJwtException("Invalid access token claims");
    }

    private static final class IssuerMismatchException extends JwtException {
        private IssuerMismatchException() {
            super("Invalid access token issuer");
        }
    }

    private List<String> extractRoles(Collection<? extends GrantedAuthority> authorities) {
        return authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
    }
}
