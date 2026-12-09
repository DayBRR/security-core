package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.AccountSecuritySnapshot;
import com.davidrr.security.jwt.authoritative.JwtReadLimits;
import com.fasterxml.jackson.core.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/** Fixed flat objects only. Each field is written once; no client map or mutable global mapper. */
final class AccessV2JsonWriter {
    private final JwtReadLimits limits;
    private final JsonFactory factory = new JsonFactory();
    AccessV2JsonWriter(JwtReadLimits limits) { this.limits = limits; }
    byte[] header(Optional<String> kid) {
        return object(limits.maxHeaderBytes(), kid.isPresent() ? 3 : 2, g -> {
            text(g, "alg", "HS256"); text(g, "typ", "at+jwt");
            if (kid.isPresent()) text(g, "kid", kid.get());
        });
    }
    byte[] payload(AccessV2TokenIssuePolicy p, AccountSecuritySnapshot s, long iat, long exp, String jti) {
        return object(limits.maxPayloadBytes(), 12, g -> {
            text(g,"iss",p.verification().issuer()); text(g,"aud",p.audience());
            text(g,"sub",s.identity().subjectId()); text(g,"identity_namespace",s.identity().namespace());
            text(g,"security_revision_scheme",s.revision().scheme()); text(g,"security_revision",s.revision().value());
            text(g,"security_context_id",p.verification().securityContextId()); text(g,"token_profile","access-v2");
            text(g,"token_use","access"); number(g,"iat",iat); number(g,"exp",exp); text(g,"jti",jti);
        });
    }
    private byte[] object(int maxBytes, int fields, Fields fieldsWriter) {
        if (limits.maxDepth() < 1 || 2 + fields * 2 > limits.maxJsonTokens()) throw invalid();
        try {
            StringWriter out = new StringWriter();
            try (JsonGenerator g = factory.createGenerator(out)) {
                g.writeStartObject(); fieldsWriter.write(g); g.writeEndObject();
            }
            byte[] bytes = out.toString().getBytes(StandardCharsets.UTF_8);
            if (bytes.length > maxBytes) throw invalid();
            return bytes;
        } catch (IOException failure) { throw invalid(); }
    }
    private void name(String name) { if (name.length() > limits.maxNameChars()) throw invalid(); }
    private void text(JsonGenerator g, String name, String value) throws IOException {
        name(name);
        if (value.length() > limits.maxStringChars()) throw invalid();
        for (int i = 0; i < value.length();) {
            int cp = value.codePointAt(i);
            if (cp >= 0xD800 && cp <= 0xDFFF) throw invalid();
            i += Character.charCount(cp);
        }
        g.writeStringField(name, value);
    }
    private void number(JsonGenerator g, String name, long value) throws IOException {
        name(name);
        if (Long.toString(value).length() > limits.maxNumberChars()) throw invalid();
        g.writeNumberField(name,value);
    }
    private static AccessTokenIssueException invalid() { return new AccessTokenIssueException(AccessTokenIssueFailure.PROFILE_VIOLATION); }
    private interface Fields { void write(JsonGenerator generator) throws IOException; }
}
