package com.davidrr.security.jwt;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.stream.Stream;
import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceContractTest {
    // Synthetic key only. The context applies real @Value and @PostConstruct wiring.
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private AnnotationConfigApplicationContext context;
    private JwtService service;
    private final UserDetails user = User.withUsername("alpha").password("encoded").authorities("FIXTURE_READ", "FIXTURE_WRITE").build();

    @BeforeEach
    void startContext() {
        context = new AnnotationConfigApplicationContext();
        TestPropertyValues.of("security.jwt.secret-key=" + Base64.getEncoder().encodeToString(KEY),
                "security.jwt.issuer=fixture-issuer", "security.jwt.expiration=600000").applyTo(context);
        context.register(JwtService.class);
        context.refresh();
        service = context.getBean(JwtService.class);
    }

    @AfterEach
    void closeContext() { context.close(); }

    @Test
    void bothGenerationOverloadsPreserveClaimsAndExtractors() {
        String fromUser = service.generateToken(user);
        String fromArguments = service.generateToken("alpha", List.of("FIXTURE_READ", "FIXTURE_WRITE"));
        for (String token : List.of(fromUser, fromArguments)) {
            Claims claims = Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(KEY)).build().parseClaimsJws(token).getBody();
            assertEquals("alpha", claims.getSubject());
            assertEquals("fixture-issuer", claims.getIssuer());
            assertNotNull(claims.getIssuedAt());
            assertTrue(claims.getExpiration().toInstant().isAfter(Instant.now().plusSeconds(590)));
            assertTrue(claims.getExpiration().toInstant().isBefore(Instant.now().plusSeconds(610)));
            assertDoesNotThrow(() -> UUID.fromString(claims.getId()));
            assertEquals("alpha", service.extractUsername(token));
            assertEquals(claims.getId(), service.extractJti(token));
            assertEquals(List.of("FIXTURE_READ", "FIXTURE_WRITE"), service.extractRoles(token));
            assertTrue(service.isTokenValid(token, user));
        }
        assertNotEquals(service.extractJti(fromUser), service.extractJti(fromArguments));
    }

    @Test
    void alteredSignatureCannotBeParsedOrValidated() {
        String token = service.generateToken(user);
        int start = token.lastIndexOf('.') + 1;
        String altered = token.substring(0, start) + (token.charAt(start) == 'A' ? 'B' : 'A') + token.substring(start + 1);
        assertThrows(JwtException.class, () -> service.extractUsername(altered));
        assertThrows(JwtException.class, () -> service.isTokenValid(altered, user));
    }

    @Test
    void tokenSignedWithAnotherKeyCannotBeValidated() {
        byte[] foreign = "abcdef0123456789abcdef0123456789".getBytes(StandardCharsets.US_ASCII);
        String token = Jwts.builder().setSubject("alpha").setExpiration(Date.from(Instant.now().plusSeconds(600)))
                .signWith(Keys.hmacShaKeyFor(foreign)).compact();
        assertThrows(JwtException.class, () -> service.isTokenValid(token, user));
    }

    @ParameterizedTest
    @ValueSource(strings = {"synthetic-malformed", "a.b.c"})
    void malformedTokensCannotBeValidated(String token) {
        assertThrows(JwtException.class, () -> service.isTokenValid(token, user));
    }

    @Test
    void expiredSignedTokenIsRejected() {
        String expired = signed("alpha", "fixture-issuer", Instant.now().minusSeconds(3600));
        assertThrows(ExpiredJwtException.class, () -> service.isTokenValid(expired, user));
    }

    @Test
    void issuerAndSubjectMismatchAreRejected() {
        assertFalse(service.isTokenValid(signed("alpha", "foreign-issuer", Instant.now().plusSeconds(600)), user));
        UserDetails other = User.withUsername("beta").password("encoded").authorities("FIXTURE_READ").build();
        assertFalse(service.isTokenValid(service.generateToken(user), other));
    }

    @Test
    void missingRolesClaimExtractsEmptyList() {
        assertEquals(List.of(), service.extractRoles(signed("alpha", "fixture-issuer", Instant.now().plusSeconds(600))));
    }

    private static String signed(String subject, String issuer, Instant expires) {
        return Jwts.builder().setSubject(subject).setIssuer(issuer).setIssuedAt(Date.from(Instant.now().minusSeconds(7200)))
                .setExpiration(Date.from(expires)).signWith(Keys.hmacShaKeyFor(KEY)).compact();
    }

    @Test
    void everyReaderRequiresTheExpectedIssuer() {
        String foreign = signed("alpha", "foreign-issuer", Instant.now().plusSeconds(600));
        assertAll(
                () -> assertThrows(JwtException.class, () -> service.extractUsername(foreign)),
                () -> assertThrows(JwtException.class, () -> service.extractJti(foreign)),
                () -> assertThrows(JwtException.class, () -> service.extractRoles(foreign)),
                () -> assertFalse(service.isTokenValid(foreign, user)));
    }

    @ParameterizedTest
    @MethodSource("invalidRequiredClaims")
    void absentOrInvalidRequiredClaimsFailWithJwtExceptions(Map<String, Object> claims) {
        String token = signedClaims(claims);
        assertAll(
                () -> assertThrows(JwtException.class, () -> service.extractUsername(token)),
                () -> assertThrows(JwtException.class, () -> service.extractJti(token)),
                () -> assertThrows(JwtException.class, () -> service.extractRoles(token)),
                () -> assertThrows(JwtException.class, () -> service.isTokenValid(token, user)));
    }

    private static Stream<Arguments> invalidRequiredClaims() {
        List<Arguments> cases = new ArrayList<>();
        Map<String, List<Object>> invalid = new LinkedHashMap<>();
        invalid.put("sub", Arrays.asList(null, "", " \t", 42, true, List.of("alpha"),
                Map.of("name", "alpha"), "alpha\ninternal"));
        invalid.put("iss", Arrays.asList(null, "", " ", 42, false, List.of("fixture-issuer"),
                Map.of("issuer", "fixture-issuer"), "fixture-issuer\ninternal"));
        invalid.put("exp", Arrays.asList(null, "", "4102444800", true, List.of(4102444800L),
                Map.of("seconds", 4102444800L), Long.MAX_VALUE,
                new BigDecimal("1e40")));
        for (var entry : invalid.entrySet()) {
            Map<String, Object> absent = accessClaims();
            absent.remove(entry.getKey());
            cases.add(Arguments.of(absent));
            for (Object value : entry.getValue()) {
                Map<String, Object> claims = accessClaims();
                claims.put(entry.getKey(), value);
                cases.add(Arguments.of(claims));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t", "a.b", "a.b.c.d"})
    void malformedOrMissingInputNeverLeaksInternalTypeErrors(String token) {
        assertAll(
                () -> assertThrows(JwtException.class, () -> service.extractUsername(token)),
                () -> assertThrows(JwtException.class, () -> service.extractJti(token)),
                () -> assertThrows(JwtException.class, () -> service.extractRoles(token)),
                () -> assertThrows(JwtException.class, () -> service.isTokenValid(token, user)));
    }

    @Test
    void optionalClaimsRemainOptionalAndNullPrincipalDoesNotValidate() {
        String token = signedClaims(accessClaims());
        assertEquals("alpha", service.extractUsername(token));
        assertNull(service.extractJti(token));
        assertEquals(List.of(), service.extractRoles(token));
        assertTrue(service.isTokenValid(token, user));
        assertFalse(service.isTokenValid(token, null));
    }

    @Test
    void expiredTokensAreRejectedByEveryReader() {
        String token = signed("alpha", "fixture-issuer", Instant.now().minusSeconds(60));
        assertAll(
                () -> assertThrows(ExpiredJwtException.class, () -> service.extractUsername(token)),
                () -> assertThrows(ExpiredJwtException.class, () -> service.extractJti(token)),
                () -> assertThrows(ExpiredJwtException.class, () -> service.extractRoles(token)),
                () -> assertThrows(ExpiredJwtException.class, () -> service.isTokenValid(token, user)));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "alpha\ninternal"})
    void generationRejectsAnInvalidSubject(String subject) {
        assertThrows(IllegalArgumentException.class, () -> service.generateToken(subject, List.of("FIXTURE_READ")));
    }

    @ParameterizedTest
    @ValueSource(longs = {0, -1, Long.MIN_VALUE, Long.MAX_VALUE})
    void nonpositiveOrUnrepresentableDurationPreventsStartup(long duration) {
        assertInvalidConfiguration("security.jwt.expiration", Long.toString(duration));
    }

    @ParameterizedTest
    @ValueSource(strings = {"not-a-number", "9223372036854775808"})
    void durationOutsideThePropertyTypePreventsStartup(String duration) {
        assertInvalidConfiguration("security.jwt.expiration", duration);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "%%%not-base64%%%", "d2Vhaw=="})
    void missingMalformedOrWeakKeyPreventsStartup(String encodedKey) {
        assertInvalidConfiguration("security.jwt.secret-key", encodedKey);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", " fixture-issuer", "fixture-issuer ", "fixture\nissuer"})
    void invalidIssuerPreventsStartup(String configuredIssuer) {
        assertInvalidConfiguration("security.jwt.issuer", configuredIssuer);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void standardAndUrlBase64KeysRemainSupported(boolean urlEncoding) {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 0xfb);
        String encoded = (urlEncoding ? Base64.getUrlEncoder().withoutPadding() : Base64.getEncoder()).encodeToString(key);
        Map<String, String> properties = configuration();
        properties.put("security.jwt.secret-key", encoded);
        try (var candidate = configuredContext(properties)) {
            candidate.refresh();
            JwtService configured = candidate.getBean(JwtService.class);
            String token = configured.generateToken(user);
            assertEquals("alpha", configured.extractUsername(token));
            assertTrue(configured.isTokenValid(token, user));
        }
    }

    @Test
    void historicalDefaultsAndMillisecondOverridesRemainCompatible() {
        for (Long override : Arrays.asList(null, 120000L)) {
            Map<String, String> properties = new LinkedHashMap<>();
            properties.put("security.jwt.secret-key", Base64.getEncoder().encodeToString(KEY));
            if (override != null) properties.put("security.jwt.expiration", override.toString());
            try (var candidate = configuredContext(properties)) {
                candidate.refresh();
                JwtService configured = candidate.getBean(JwtService.class);
                String token = configured.generateToken(user);
                Claims claims = Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(KEY)).build().parseClaimsJws(token).getBody();
                assertEquals("code-diary", claims.getIssuer());
                assertEquals(override == null ? 900000L : override.longValue(),
                        claims.getExpiration().getTime() - claims.getIssuedAt().getTime());
                assertTrue(configured.isTokenValid(token, user));
            }
        }
    }

    private static Map<String, Object> accessClaims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "alpha");
        claims.put("iss", "fixture-issuer");
        claims.put("exp", Instant.now().plusSeconds(600).getEpochSecond());
        return claims;
    }

    private static String signedClaims(Map<String, Object> claims) {
        return Jwts.builder().setClaims(claims).signWith(Keys.hmacShaKeyFor(KEY)).compact();
    }

    private static Map<String, String> configuration() {
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("security.jwt.secret-key", Base64.getEncoder().encodeToString(KEY));
        properties.put("security.jwt.issuer", "fixture-issuer");
        properties.put("security.jwt.expiration", "600000");
        return properties;
    }

    private static AnnotationConfigApplicationContext configuredContext(Map<String, String> properties) {
        var candidate = new AnnotationConfigApplicationContext();
        candidate.getEnvironment().getPropertySources().addFirst(
                new MapPropertySource("jwt-service-test", new LinkedHashMap<String, Object>(properties)));
        candidate.register(JwtService.class);
        return candidate;
    }

    private static void assertInvalidConfiguration(String name, String value) {
        Map<String, String> properties = configuration();
        if (value == null) properties.remove(name); else properties.put(name, value);
        try (var candidate = configuredContext(properties)) {
            RuntimeException failure = assertThrows(RuntimeException.class, candidate::refresh);
            boolean configurationFailure = false;
            for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
                if (cause instanceof IllegalArgumentException || cause instanceof io.jsonwebtoken.security.WeakKeyException) {
                    configurationFailure = true;
                    break;
                }
            }
            assertTrue(configurationFailure, "Expected a configuration failure, not an unrelated setup error");
        }
    }


    @Test
    void fractionalNumericDateRetainsTheExistingParserPrecision() {
        Map<String, Object> claims = accessClaims();
        claims.put("exp", new BigDecimal("4102444800.5"));
        String token = signedClaims(claims);
        assertEquals("alpha", service.extractUsername(token));
        assertTrue(service.isTokenValid(token, user));
        Claims parsed = Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(KEY)).build().parseClaimsJws(token).getBody();
        assertEquals(Instant.parse("2100-01-01T00:00:00Z"), parsed.getExpiration().toInstant());
    }

    @ParameterizedTest
    @ValueSource(longs = {1, 500, 999})
    void subsecondDurationPreventsStartup(long duration) {
        assertInvalidConfiguration("security.jwt.expiration", Long.toString(duration));
    }

    @ParameterizedTest
    @ValueSource(longs = {1000, 1500, 2000})
    void supportedDurationsRetainMillisecondConfigurationAndSecondPrecision(long duration) {
        Map<String, String> properties = configuration();
        properties.put("security.jwt.expiration", Long.toString(duration));
        try (var candidate = configuredContext(properties)) {
            candidate.refresh();
            for (String phase : List.of("2030-01-01T00:00:00.100Z", "2030-01-01T00:00:00.900Z")) {
                Instant issued = Instant.parse(phase);
                String token = tokenIssuedAt(candidate.getBean(JwtService.class), issued);
                Claims claims = Jwts.parserBuilder().setSigningKey(Keys.hmacShaKeyFor(KEY))
                        .requireIssuer("fixture-issuer").setClock(() -> Date.from(issued))
                        .build().parseClaimsJws(token).getBody();
                assertEquals("alpha", claims.getSubject());
                assertEquals(issued.plusMillis(duration).getEpochSecond() * 1000, claims.getExpiration().getTime());
                assertTrue(claims.getExpiration().after(Date.from(issued)));
            }
        }
    }

    private String tokenIssuedAt(JwtService configured, Instant issued) {
        try (var clock = org.mockito.Mockito.mockStatic(Instant.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(issued);
            return configured.generateToken(user);
        }
    }
}
