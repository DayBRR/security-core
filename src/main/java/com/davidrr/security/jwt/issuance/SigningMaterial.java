package com.davidrr.security.jwt.issuance;

import javax.crypto.SecretKey;
import java.util.Optional;

/** One trusted key version. Possessing this object is not transaction or credential authority. */
public final class SigningMaterial {
    private final String securityContextId;
    private final Optional<String> keyId;
    private final SecretKey key;
    public SigningMaterial(String securityContextId, Optional<String> keyId, SecretKey key) {
        try {
            if (securityContextId == null || securityContextId.isBlank() || securityContextId.length() > 128
                    || securityContextId.chars().anyMatch(Character::isISOControl) || keyId == null || key == null
                    || keyId.filter(id -> !id.matches("[A-Za-z0-9._:-]{1,128}")).isPresent()
                    || !"HmacSHA256".equalsIgnoreCase(key.getAlgorithm())) throw new IllegalArgumentException();
            byte[] encoded = key.getEncoded();
            if (encoded == null || encoded.length < 32) throw new IllegalArgumentException();
        } catch (RuntimeException invalid) { throw new IllegalArgumentException("Invalid signing material"); }
        this.securityContextId = securityContextId; this.keyId = keyId; this.key = key;
    }
    public String securityContextId() { return securityContextId; }
    public Optional<String> keyId() { return keyId; }
    public SecretKey key() { return key; }
    @Override public String toString() { return "SigningMaterial[REDACTED]"; }
}
