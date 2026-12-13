package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.auth.transaction.*;
import java.io.*;
import java.time.*;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import static com.davidrr.security.auth.lifecycle.SessionCatalogException.Reason.*;

/** Protocol implementation is intentionally package private. Opaque API, not encrypted data.
 * Only safe position metadata and key id are encoded; owner/context are MAC associated data.
 */
final class CatalogCursorCodec {
    record Continuation(Instant issuedAt, Instant expiresAt, Optional<SessionCatalogPosition> after) {}
    private final SessionCatalogCursorKeys keys;
    private final Duration ttl;
    CatalogCursorCodec(SessionCatalogCursorKeys keys, Duration ttl) { this.keys=keys; this.ttl=ttl; }

    Continuation read(SessionCatalogQuery query, SessionCatalogFilter filter, Instant now, AuthOperationBudget budget) {
        if (query.cursor().isEmpty()) return new Continuation(now,now.plus(ttl),Optional.empty());
        try {
            String text=query.cursor().get();
            if (!text.matches("[A-Za-z0-9_-]{1,1024}")) throw invalid();
            byte[] raw=Base64.getUrlDecoder().decode(text);
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(text) || raw.length<33) throw invalid();
            byte[] body=Arrays.copyOf(raw,raw.length-32), supplied=Arrays.copyOfRange(raw,raw.length-32,raw.length);
            var input=new DataInputStream(new ByteArrayInputStream(body));
            if (input.readUnsignedByte()!=1) throw invalid();
            String kid=input.readUTF();
            if (!kid.matches("[A-Za-z0-9_-]{1,32}")) throw invalid();
            budget.requireRemaining();
            Optional<SessionCatalogCursorKeys.Key> selected=keys.find(kid,budget);
            if (selected==null || selected.isEmpty()) throw invalid();
            if (!kid.equals(selected.get().id())) throw unavailable();
            byte[] expected=mac(selected.get(),body,query,filter,budget);
            try { if (!MessageDigest.isEqual(expected,supplied)) throw invalid(); }
            finally { Arrays.fill(expected,(byte)0); }
            Instant issued=instant(input), expires=instant(input), started=instant(input);
            SessionId id=new SessionId(input.readUTF());
            if (input.available()!=0 || now.isBefore(issued) || !now.isBefore(expires)
                    || !issued.isBefore(expires) || Duration.between(issued,expires).compareTo(ttl)>0
                    || started.isAfter(now)) throw invalid();
            return new Continuation(issued,expires,Optional.of(new SessionCatalogPosition(started,id)));
        } catch (IOException | IllegalArgumentException | DateTimeException | ArithmeticException malformed) {
            throw invalid();
        }
    }

    String write(Continuation previous, SessionCatalogPosition position, SessionCatalogQuery query,
            SessionCatalogFilter filter, AuthOperationBudget budget) {
        budget.requireRemaining();
        var key=keys.current(budget);
        if (key==null) throw unavailable();
        try {
            var bytes=new ByteArrayOutputStream();
            var out=new DataOutputStream(bytes);
            out.writeByte(1); out.writeUTF(key.id());
            instant(out,previous.issuedAt()); instant(out,previous.expiresAt());
            instant(out,position.startedAt()); out.writeUTF(position.sessionId().value()); out.flush();
            byte[] body=bytes.toByteArray(), tag=mac(key,body,query,filter,budget);
            try {
                bytes.write(tag);
                String token=Base64.getUrlEncoder().withoutPadding().encodeToString(bytes.toByteArray());
                if (token.length()>1024) throw unavailable();
                return token;
            } finally { Arrays.fill(tag,(byte)0); }
        } catch (IOException impossible) { throw unavailable(); }
    }

    private byte[] mac(SessionCatalogCursorKeys.Key key, byte[] body, SessionCatalogQuery query,
            SessionCatalogFilter filter, AuthOperationBudget budget) {
        byte[] encoded=null;
        try {
            if (!"HmacSHA256".equalsIgnoreCase(key.secret().getAlgorithm())) throw unavailable();
            encoded=key.secret().getEncoded();
            if (encoded==null || encoded.length<32) throw unavailable();
            Mac mac=Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(encoded,"HmacSHA256"));
            var bytes=new ByteArrayOutputStream(); var data=new DataOutputStream(bytes);
            data.writeUTF("security-core:session-catalog:v1:startedAt_ASC:id_ASC");
            data.writeUTF(query.securityContextId()); data.writeUTF(query.owner().namespace());
            data.writeUTF(query.owner().subjectId()); data.writeInt(query.pageSize());
            int mask=0; for (var state:filter.states()) mask|=1<<state.ordinal();
            data.writeInt(mask); data.writeInt(body.length); data.write(body); data.flush();
            budget.requireRemaining(); byte[] tag=mac.doFinal(bytes.toByteArray()); budget.requireRemaining(); return tag;
        } catch (GeneralSecurityException | IOException failure) { throw unavailable(); }
        finally { if(encoded!=null) Arrays.fill(encoded,(byte)0); }
    }
    private static Instant instant(DataInputStream in) throws IOException {
        long seconds=in.readLong(); int nanos=in.readInt();
        if (nanos<0 || nanos>999_999_999) throw invalid();
        return Instant.ofEpochSecond(seconds,nanos);
    }
    private static void instant(DataOutputStream out,Instant value) throws IOException {
        out.writeLong(value.getEpochSecond()); out.writeInt(value.getNano());
    }
    private static SessionCatalogException invalid() { return new SessionCatalogException(INVALID_CURSOR); }
    private static SessionCatalogException unavailable() { return new SessionCatalogException(UNAVAILABLE); }
}
