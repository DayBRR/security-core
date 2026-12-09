package com.davidrr.security.jwt.authoritative;

import com.davidrr.security.account.*;
import javax.crypto.Mac;
import java.nio.charset.StandardCharsets;
import java.security.*;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.Key;
import java.time.*;
import java.util.*;
import static com.davidrr.security.account.SecurityValidationFailure.*;

/** Explicit access-v2 verification; not a Spring bean, filter, issuer or legacy adapter. */
public final class AccessV2CryptographicVerifier {
    private static final Set<String> HEADER = Set.of("alg", "typ", "kid");
    private static final Set<String> REQUIRED = Set.of("iss", "aud", "sub", "identity_namespace", "security_revision_scheme",
            "security_revision", "token_use", "iat", "exp", "jti", "security_context_id", "token_profile");
    private final AccessV2VerificationPolicy policy;
    private final TrustedJwtKeySource keys;
    private final java.time.Clock clock;
    private final StrictJwtJson json;

    public AccessV2CryptographicVerifier(AccessV2VerificationPolicy policy, TrustedJwtKeySource keys, java.time.Clock clock) {
        this.policy = Objects.requireNonNull(policy); this.keys = Objects.requireNonNull(keys);
        this.clock = Objects.requireNonNull(clock); this.json = new StrictJwtJson(policy.readLimits());
    }
    public String securityContextId() { return policy.securityContextId(); }

    public VerifiedJwtClaims verify(String compactToken) {
        try {
            JwtReadLimits limits = policy.readLimits();
            if (compactToken == null || compactToken.isEmpty() || compactToken.length() > limits.maxCompactBytes()) throw invalid();
            for (int i = 0; i < compactToken.length(); i++) {
                char c = compactToken.charAt(i);
                if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.')) throw invalid();
            }
            String[] segments = compactToken.split("\\.", -1);
            if (segments.length != 3) throw invalid();
            byte[] headerBytes = decode(segments[0], limits.maxHeaderBytes());
            byte[] payloadBytes = decode(segments[1], limits.maxPayloadBytes());
            if (decode(segments[2], 32).length != 32) throw invalid();
            Map<String, Object> header = json.read(headerBytes, limits.maxHeaderBytes());
            Map<String, Object> payload = json.read(payloadBytes, limits.maxPayloadBytes());
            if (!HEADER.containsAll(header.keySet()) || !"HS256".equals(header.get("alg")) || !"at+jwt".equals(header.get("typ"))) throw invalid();
            Optional<String> kid = Optional.empty();
            if (header.containsKey("kid")) {
                String value = string(header.get("kid"));
                if (!value.matches("[A-Za-z0-9._:-]{1,128}")) throw invalid();
                kid = Optional.of(value);
            }
            Key key = verificationKey(kid);
            // Verify original compact segments before trusting profile, context or time claims.
            byte[] expected=null, supplied=decode(segments[2],32);
            try {
                Mac mac=Mac.getInstance("HmacSHA256"); mac.init(key);
                expected=mac.doFinal((segments[0]+"."+segments[1]).getBytes(StandardCharsets.US_ASCII));
                if(!MessageDigest.isEqual(expected,supplied)) throw invalid();
            } catch(GeneralSecurityException | ProviderException unavailable) {
                throw new SecurityValidationException(DEPENDENCY_UNAVAILABLE);
            } finally { if(expected!=null)Arrays.fill(expected,(byte)0); Arrays.fill(supplied,(byte)0); }
            validateClaims(payload);
            return new VerifiedJwtClaims(payload, (String)payload.get("security_context_id"));
        } catch (IllegalArgumentException failure) { throw invalid(); }
    }

    private Key verificationKey(Optional<String> kid) {
        try {
            Key key = keys.verificationKey(kid, "HS256");
            if (key == null) throw invalid(); // Unknown key; unavailable sources use a typed failure.
            if (!(key instanceof SecretKey) || !"HmacSHA256".equalsIgnoreCase(key.getAlgorithm())) {
                throw new SecurityValidationException(CONTRACT_VIOLATION);
            }
            byte[] encoded = key.getEncoded();
            if (encoded == null || encoded.length < 32) throw new SecurityValidationException(CONTRACT_VIOLATION);
            return new SecretKeySpec(encoded, "HmacSHA256");
        } catch (SecurityValidationException failure) { throw failure; }
        catch (RuntimeException failure) {
            // A broken key adapter is not an invalid caller credential; redact its diagnostics.
            throw new SecurityValidationException(CONTRACT_VIOLATION);
        }
    }

    private void validateClaims(Map<String, Object> values) {
        if (!values.keySet().containsAll(REQUIRED) || values.keySet().stream().anyMatch(k -> !REQUIRED.contains(k) && !k.equals("nbf"))) throw invalid();
        if(!"access-v2".equals(values.get("token_profile")) || !(values.get("security_context_id") instanceof String context)
                || !AccessV2VerificationPolicy.validContext(context) || !policy.securityContextId().equals(context)) throw invalid();
        if (!policy.issuer().equals(values.get("iss")) || !(values.get("aud") instanceof String audience)
                || !policy.audiences().contains(audience) || !"access".equals(values.get("token_use"))) throw invalid();
        for (String name : List.of("sub", "identity_namespace", "security_revision_scheme", "security_revision")) string(values.get(name));
        if (!string(values.get("jti")).matches("[A-Za-z0-9._:-]{1,128}")) throw invalid();
        Instant iat = date(values.get("iat")), exp = date(values.get("exp")), now = clock.instant();
        if (!exp.isAfter(iat) || Duration.between(iat, exp).compareTo(policy.maxTokenLifetime()) > 0
                || iat.isAfter(now.plus(policy.clockSkew())) || !exp.isAfter(now)) throw invalid();
        if (values.containsKey("nbf")) {
            Instant nbf = date(values.get("nbf"));
            if (!nbf.isBefore(exp) || nbf.isAfter(now.plus(policy.clockSkew()))) throw invalid();
        }
    }

    private static Instant date(Object value) {
        if (!(value instanceof Long seconds) || seconds < 0 || seconds > 253402300799L) throw invalid();
        return Instant.ofEpochSecond(seconds);
    }
    private static String string(Object value) {
        if (!(value instanceof String text) || text.isEmpty()) throw invalid();
        return text;
    }
    private static byte[] decode(String segment, int maxBytes) {
        if (segment.isEmpty() || segment.length() > ((long) maxBytes * 4 + 2) / 3) throw invalid();
        byte[] bytes = Base64.getUrlDecoder().decode(segment);
        if (bytes.length > maxBytes || !Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(segment)) throw invalid();
        return bytes;
    }
    private static SecurityValidationException invalid() { return new SecurityValidationException(TOKEN_INVALID); }
}
