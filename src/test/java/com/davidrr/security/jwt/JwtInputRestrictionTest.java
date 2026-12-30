package com.davidrr.security.jwt;

import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.spring.mvp.MvpBearerFilter;
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.mock.web.*;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class JwtInputRestrictionTest {
    private static final byte[] KEY = "oss03-fixture-key-0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private AnnotationConfigApplicationContext context;
    private JwtService jwt;

    @BeforeEach void start() {
        context = new AnnotationConfigApplicationContext();
        TestPropertyValues.of("security.jwt.secret-key="+Base64.getEncoder().encodeToString(KEY),
                "security.jwt.issuer=oss03", "security.jwt.expiration=600000").applyTo(context);
        context.register(JwtService.class); context.refresh(); jwt=context.getBean(JwtService.class);
    }
    @AfterEach void close() { context.close(); SecurityContextHolder.clearContext(); }

    @Test void emittedFormatAndAllReadersStillWork() {
        var user=User.withUsername("alpha").password("unused").authorities("READ").build();
        for(String token:List.of(jwt.generateToken(user),jwt.generateToken("alpha",List.of("READ")))) {
            assertEquals("alpha",jwt.extractUsername(token));
            assertNotNull(jwt.extractJti(token)); assertEquals(List.of("READ"),jwt.extractRoles(token));
            assertTrue(jwt.isTokenValid(token,user));
        }
    }

    @Test void authenticationRemainsInExistingParser() {
        var key=Keys.hmacShaKeyFor(KEY);
        String expired=Jwts.builder().setSubject("alpha").setIssuer("oss03")
                .setExpiration(Date.from(Instant.now().minusSeconds(10))).signWith(key).compact();
        byte[] foreign="foreign-fixture-key-0123456789abc".getBytes(StandardCharsets.US_ASCII);
        String wrong=Jwts.builder().setSubject("alpha").setIssuer("oss03")
                .setExpiration(Date.from(Instant.now().plusSeconds(120))).signWith(Keys.hmacShaKeyFor(foreign)).compact();
        try(var calls=mockStatic(Jwts.class,CALLS_REAL_METHODS)) {
            assertThrows(ExpiredJwtException.class,()->jwt.extractUsername(expired));
            assertThrows(io.jsonwebtoken.security.SignatureException.class,()->jwt.extractUsername(wrong));
            calls.verify(Jwts::parserBuilder,times(2));
        }
    }

    static Stream<String> forbiddenHeaders() {
        return Stream.of(
            "{\"alg\":\"HS256\",\"calg\":\"DEF\"}","{\"alg\":\"HS256\",\"calg\":\"GZIP\"}",
            "{\"alg\":\"HS256\",\"calg\":null}","{\"alg\":\"HS256\",\"CALG\":\"DEF\"}",
            "{\"alg\":\"HS256\",\"c\\u0061lg\":\"DEF\"}","{\"alg\":\"HS256\",\"zip\":\"\",\"calg\":\"DEF\"}",
            "{\"alg\":\"HS256\",\"zip\":\"DEF\"}","{\"alg\":\"HS256\",\"zip\":\"GZIP\"}",
            "{\"alg\":\"HS256\",\"zip\":\"UNKNOWN\"}","{\"alg\":\"HS256\",\"zip\":null}",
            "{\"alg\":\"HS256\",\"zip\":false}","{\"alg\":\"HS256\",\"zip\":{}}",
            "{\"alg\":\"HS256\",\"ZIP\":\"DEF\"}","{\"alg\":\"HS256\",\"z\\u0069p\":\"DEF\"}",
            "{\"alg\":\"HS256\",\"\\u007aip\":\"DEF\"}","{\"alg\":\"HS256\",\"zip\":\"\\u0044EF\"}",
            "{\"alg\":\"HS256\",\"alg\":\"HS256\"}","{\"alg\":\"HS256\",\"ALG\":\"HS256\"}",
            "{\"alg\":\"HS256\",\"kid\":\"a\",\"kid\":\"b\"}","{\"alg\":\"HS256\",\"zip\":\"\",\"zip\":\"DEF\"}",
            "{\"alg\":\"HS256\",}","{\"alg\":\"HS256\"}{}","[]","null","{}",
            "{alg:\"HS256\"}","{\"alg\":\"HS256\"/*comment*/}","{\"alg\":\"HS256\",\"x\":[1]}",
            "{\"alg\":\"HS256\",\"x\":1}","{\"alg\":\"HS256\",\"x\":\"bad\nvalue\"}",
            "\ufeff{\"alg\":\"HS256\"}","{\"alg\":\"HS256\",\"kid\":\"\u00e9\"}",
            "{\"alg\":\"HS256\",\"kid\":\"\\\"zip\\\"\"}","{\"alg\":\"HS256\",\"kid\":\"unterminated}",
            "{\"alg\":\"HS256\",\"kid\":\""+"a".repeat(800)+"\"}"
        );
    }

    @ParameterizedTest @MethodSource("forbiddenHeaders")
    void forbiddenHeaderNeverReachesParserOrProvider(String header) throws Exception {
        assertRejectedBeforeParser(compact(header));
    }

    static Stream<String> forbiddenStructures() {
        String header=b64("{\"alg\":\"HS256\"}");
        String noncanonical=b64("{\"alg\":\"HS256\"} ");
        String alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        int last=alphabet.indexOf(noncanonical.charAt(noncanonical.length()-1));
        noncanonical=noncanonical.substring(0,noncanonical.length()-1)+alphabet.charAt(last+1);
        String maxFields="{\"alg\":\"HS256\"";
        for(int i=0;i<32;i++)maxFields+=",\"x"+i+"\":\"a\"";
        maxFields+="}";
        return Stream.of("", " ", "a.b", "a.b.c.d.e", ".AA.AA", header+"..AA",header+".AA.",
                header+"=.AA.AA", " "+header+".AA.AA", header+".AA.AA\n",header+".A+.AA",
                header+"."+"A".repeat(8192)+".AA", "A".repeat(1025)+".AA.AA",
                noncanonical+".AA.AA", b64Bytes(new byte[]{(byte)0xc3,(byte)0x28})+".AA.AA",
                b64Bytes("{\"alg\":\"HS256\"}".getBytes(StandardCharsets.UTF_16LE))+".AA.AA",
                b64(b64("{\"alg\":\"HS256\",\"zip\":\"DEF\"}"))+".AA.AA",compact(maxFields));
    }
    @ParameterizedTest @MethodSource("forbiddenStructures")
    void malformedOrOversizedInputNeverReachesParser(String token) throws Exception { assertRejectedBeforeParser(token); }
    @Test void nullNeverReachesParser() throws Exception { assertRejectedBeforeParser(null); }

    @Test void smallActuallyCompressedSignedAndForeignSignedJwsAreRejectedBeforeParser() throws Exception {
        var foreign=Keys.hmacShaKeyFor("foreign-fixture-key-0123456789abc".getBytes(StandardCharsets.US_ASCII));
        for(var codec:List.of(CompressionCodecs.DEFLATE,CompressionCodecs.GZIP)) {
            for(var key:List.of(Keys.hmacShaKeyFor(KEY),foreign)) {
                String token=Jwts.builder().setSubject("alpha").setIssuer("oss03")
                        .setExpiration(Date.from(Instant.now().plusSeconds(120)))
                        .compressWith(codec).signWith(key).compact();
                assertTrue(token.length()<1024);
                assertRejectedBeforeParser(token);
            }
        }
    }

    @Test void legacyCompressionAliasOnSmallValidSignedJwsIsAlsoRejected() throws Exception {
        var mapper=new com.fasterxml.jackson.databind.ObjectMapper();
        for(var codec:List.of(CompressionCodecs.DEFLATE,CompressionCodecs.GZIP)) {
            String token=Jwts.builder().setSubject("alpha").setIssuer("oss03")
                    .setExpiration(Date.from(Instant.now().plusSeconds(120))).compressWith(codec)
                    .serializeToJsonWith(values->{
                        Map<String,Object> wire=new LinkedHashMap<>(); values.forEach(wire::put);
                        if(wire.containsKey("zip"))wire.put("calg",wire.remove("zip"));
                        try{return mapper.writeValueAsBytes(wire);}
                        catch(java.io.IOException failure){throw new io.jsonwebtoken.io.SerializationException("Invalid fixture");}
                    }).signWith(Keys.hmacShaKeyFor(KEY)).compact();
            assertTrue(token.length()<1024);
            // Deliberately tiny positive control against the unchanged third-party parser.
            assertEquals("alpha",Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(KEY))
                    .build().parseClaimsJws(token).getBody().getSubject());
            assertRejectedBeforeParser(token);
        }
    }
    @Test void documentedBoundariesAndFlatHeaderAreAcceptedByGuardOnly() {
        String header="{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"fixture-a\"}";
        assertDoesNotThrow(()->JwsInputGuard.check(compact(header)));
        String exactHeader="{\"alg\":\"HS256\",\"kid\":\""+"x".repeat(744)+"\"}";
        assertEquals(1024,b64(exactHeader).length());
        String bounded=b64(exactHeader)+".AA.AA";
        assertDoesNotThrow(()->JwsInputGuard.check(bounded));
        String exactToken=b64(header)+"."+"A".repeat(8192-b64(header).length()-4)+".AA";
        assertEquals(8192,exactToken.length());
        assertDoesNotThrow(()->JwsInputGuard.check(exactToken));
        assertThrows(MalformedJwtException.class,()->JwsInputGuard.check(exactToken+"A"));
    }

    private void assertRejectedBeforeParser(String token) throws Exception {
        var user=User.withUsername("alpha").password("unused").authorities("READ").build();
        UserProvider provider=mock(UserProvider.class);
        try(var parserFactory=mockStatic(Jwts.class)) {
            for(var call:List.<org.junit.jupiter.api.function.Executable>of(
                    ()->jwt.extractUsername(token),()->jwt.extractJti(token),()->jwt.extractRoles(token),()->jwt.isTokenValid(token,user))) {
                var failure=assertThrows(MalformedJwtException.class,call);
                assertEquals("Invalid access token claims",failure.getMessage());assertNull(failure.getCause());
            }
            if(token!=null) {
                var request=new MockHttpServletRequest("GET","/guard-test");request.addHeader("Authorization","Bearer "+token);
                var response=new MockHttpServletResponse();var continued=new AtomicBoolean();
                new MvpBearerFilter(jwt,provider,(r,s,e)->s.setStatus(401)).doFilter(request,response,(r,s)->continued.set(true));
                assertEquals(401,response.getStatus());assertFalse(continued.get());
                assertNull(SecurityContextHolder.getContext().getAuthentication());
                var legacyRequest=new MockHttpServletRequest("GET","/guard-test");legacyRequest.addHeader("Authorization","Bearer "+token);
                new JwtAuthenticationFilter(jwt,provider).doFilter(legacyRequest,new MockHttpServletResponse(),(r,s)->assertNull(SecurityContextHolder.getContext().getAuthentication()));
            }
            parserFactory.verifyNoInteractions(); verifyNoInteractions(provider);
        }
    }
    private static String compact(String header) { return b64(header)+".e30.AA"; }
    private static String b64(String text) { return b64Bytes(text.getBytes(StandardCharsets.UTF_8)); }
    private static String b64Bytes(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
}
