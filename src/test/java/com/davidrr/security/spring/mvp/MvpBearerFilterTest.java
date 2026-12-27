package com.davidrr.security.spring.mvp;

import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.jwt.JwtService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class MvpBearerFilterTest {
    static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    static final String SUBJECT = "subject:tenant:alice";
    private AnnotationConfigApplicationContext context;
    private JwtService jwt;
    private UserProvider users;
    private AuthenticationFailureHandler failures;
    private MvpBearerFilter filter;

    @BeforeEach
    void setup() {
        context = new AnnotationConfigApplicationContext();
        TestPropertyValues.of("security.jwt.secret-key=" + Base64.getEncoder().encodeToString(KEY),
                "security.jwt.issuer=mvp-test", "security.jwt.expiration=600000").applyTo(context);
        context.register(JwtService.class);
        context.refresh();
        jwt = context.getBean(JwtService.class);
        users = mock(UserProvider.class);
        failures = mock(AuthenticationFailureHandler.class);
        filter = new MvpBearerFilter(jwt, users, failures);
        seedPreviousAuthentication();
    }

    @AfterEach
    void cleanup() {
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        SecurityContextHolder.clearContext();
        context.close();
    }

    @Test
    void activeThenDisabledRechecksSameJwtEvenWithThePreviousAuthentication() throws Exception {
        var active = user("active", "EXPORT");
        when(users.loadUserByUsername(SUBJECT)).thenReturn(active, user("disabled", "EXPORT"));
        String token = token();
        AtomicReference<Authentication> prior = new AtomicReference<>();
        filter.doFilter(request("Bearer " + token), new MockHttpServletResponse(), (r, s) -> {
            var authentication = SecurityContextHolder.getContext().getAuthentication();
            assertNotNull(authentication);
            assertTrue(authentication.isAuthenticated());
            assertSame(active, authentication.getPrincipal());
            assertNull(authentication.getCredentials());
            assertEquals(List.of("EXPORT"), authentication.getAuthorities().stream().map(a -> a.getAuthority()).toList());
            prior.set(authentication);
        });
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        SecurityContextHolder.getContext().setAuthentication(prior.get());
        assertRejected("Bearer " + token, AccountStatusException.class);
        assertEquals(SUBJECT, jwt.extractUsername(token));
        verify(users, times(2)).loadUserByUsername(SUBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "locked", "account-expired", "credentials-expired"})
    void allCurrentAccountFlagsRejectAndErasePriorIdentity(String state) throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(user(state, "EXPORT"));
        assertRejected("Bearer " + token(), AccountStatusException.class);
        verify(users, times(1)).loadUserByUsername(SUBJECT);
    }

    @Test
    void currentAuthoritiesReplaceBothTokenClaimsAndPreviousAuthorities() throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(user("active", "READ"), user("active", "WRITE"));
        String token = token();
        AtomicReference<Authentication> old = new AtomicReference<>();
        for (String expected : List.of("READ", "WRITE")) {
            if (old.get() != null) SecurityContextHolder.getContext().setAuthentication(old.get());
            filter.doFilter(request("bEaReR " + token), new MockHttpServletResponse(), (r, s) -> {
                var auth = SecurityContextHolder.getContext().getAuthentication();
                assertEquals(List.of(expected), auth.getAuthorities().stream().map(a -> a.getAuthority()).toList());
                old.set(auth);
            });
            assertNull(SecurityContextHolder.getContext().getAuthentication());
        }
        verify(users, times(2)).loadUserByUsername(SUBJECT);
        verifyNoInteractions(failures);
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "missing", "argument", "state", "authentication"})
    void absentOrUnavailableIdentityFailsClosedWithSanitizedClassification(String kind) throws Exception {
        if (kind.equals("null")) when(users.loadUserByUsername(SUBJECT)).thenReturn(null);
        else when(users.loadUserByUsername(SUBJECT)).thenThrow(switch (kind) {
            case "missing" -> new UsernameNotFoundException("DO_NOT_EXPOSE");
            case "argument" -> new IllegalArgumentException("DO_NOT_EXPOSE");
            case "authentication" -> new BadCredentialsException("DO_NOT_EXPOSE");
            default -> new IllegalStateException("DO_NOT_EXPOSE");
        });
        assertRejected("Bearer " + token(), kind.equals("null") || kind.equals("missing")
                ? AccountStatusException.class : AuthenticationServiceException.class);
        verify(users, times(1)).loadUserByUsername(SUBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"malformed", "expired", "signature", "issuer"})
    void invalidJwtCannotLookupOrPreservePreviousAuthentication(String kind) throws Exception {
        String token;
        if (kind.equals("malformed")) token = "bad.bad.bad";
        else token = Jwts.builder().setSubject(SUBJECT).setIssuer(kind.equals("issuer") ? "foreign" : "mvp-test")
                .setExpiration(Date.from(Instant.now().plusSeconds(kind.equals("expired") ? -60 : 600)))
                .signWith(Keys.hmacShaKeyFor(kind.equals("signature")
                        ? "abcdef0123456789abcdef0123456789".getBytes(StandardCharsets.US_ASCII) : KEY)).compact();
        assertRejected("Bearer " + token, BadCredentialsException.class);
        verifyNoInteractions(users);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Basic abc", "Bearer", "Bearer ", "Bearer  a.b.c", "Bearer\ta.b.c",
            " Bearer a.b.c", "Bearer a.b.c ", "Bearer a.b.c,Bearer a.b.c", "Bearer a..c", "Bearer .b.c",
            "Bearer a.b.", "Bearer a.b.c.d", "Bearer a.b.c=", "Bearer a.b.\nc"})
    void malformedOrAmbiguousHeaderStopsWithoutFallback(String header) throws Exception {
        assertRejected(header, BadCredentialsException.class);
        verifyNoInteractions(users);
    }

    @Test
    void duplicateAuthorizationIsRejectedEvenWhenValuesAgree() throws Exception {
        var request = request("Bearer " + token());
        request.addHeader("Authorization", "Bearer " + token());
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(request, new MockHttpServletResponse(), chain);
        verifyNoInteractions(chain, users);
        verify(failures).onAuthenticationFailure(eq(request), any(), isA(BadCredentialsException.class));
    }

    @Test
    void missingHeaderIgnoresCookiesParametersAndOldAuthentication() throws Exception {
        var request = new MockHttpServletRequest("GET", "/protected");
        request.setCookies(new jakarta.servlet.http.Cookie("access_token", token()));
        request.addParameter("access_token", token());
        filter.doFilter(request, new MockHttpServletResponse(), (r, s) ->
                assertNull(SecurityContextHolder.getContext().getAuthentication()));
        verifyNoInteractions(users, failures);
    }

    @ParameterizedTest
    @ValueSource(ints = {8192, 8193})
    void tokenLengthBoundaryDelegatesOnlyAcceptedTransportToJwtService(int length) throws Exception {
        JwtService parser = mock(JwtService.class);
        String compact = "a.b." + "c".repeat(length - 4);
        when(parser.extractUsername(compact)).thenReturn(SUBJECT);
        when(parser.isTokenValid(eq(compact), any())).thenReturn(true);
        when(users.loadUserByUsername(SUBJECT)).thenReturn(user("active", "READ"));
        var bounded = new MvpBearerFilter(parser, users, failures);
        FilterChain chain = mock(FilterChain.class);
        var request = request("Bearer " + compact);
        bounded.doFilter(request, new MockHttpServletResponse(), chain);
        if (length == 8192) {
            verify(chain).doFilter(eq(request), any());
            verify(parser).extractUsername(compact);
            verify(parser).isTokenValid(eq(compact), any());
            verifyNoInteractions(failures);
        } else {
            verifyNoInteractions(chain, parser, users);
            verify(failures).onAuthenticationFailure(eq(request), any(), isA(BadCredentialsException.class));
        }
    }

    @Test
    void finalValidationOccursAfterLookupAndRejectsExpiryDuringLookup() throws Exception {
        JwtService parser = mock(JwtService.class);
        when(parser.extractUsername("a.b.c")).thenReturn(SUBJECT);
        when(users.loadUserByUsername(SUBJECT)).thenReturn(user("active", "READ"));
        when(parser.isTokenValid(eq("a.b.c"), any())).thenThrow(new io.jsonwebtoken.ExpiredJwtException(null, null, "DO_NOT_EXPOSE"));
        FilterChain chain = mock(FilterChain.class);
        var request = request("Bearer a.b.c");
        new MvpBearerFilter(parser, users, failures).doFilter(request, new MockHttpServletResponse(), chain);
        var order = inOrder(parser, users);
        order.verify(parser).extractUsername("a.b.c");
        order.verify(users).loadUserByUsername(SUBJECT);
        order.verify(parser).isTokenValid(eq("a.b.c"), any());
        verifyNoInteractions(chain);
        verify(failures).onAuthenticationFailure(eq(request), any(), isA(BadCredentialsException.class));
    }

    @Test
    void malformedProviderAuthoritiesAreDependencyFailure() throws Exception {
        var broken = mock(UserDetails.class);
        when(broken.getUsername()).thenReturn(SUBJECT);
        when(broken.getAuthorities()).thenThrow(new AuthenticationServiceException("DO_NOT_EXPOSE"));
        when(users.loadUserByUsername(SUBJECT)).thenReturn(broken);
        assertRejected("Bearer " + token(), AuthenticationServiceException.class);
    }

    @Test
    void providerIdentityMismatchIsNotAccepted() throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(User.withUsername("other").password("encoded").authorities("READ").build());
        assertRejected("Bearer " + token(), AuthenticationServiceException.class);
    }

    @Test
    void downstreamExceptionIsPreservedAndContextStillCleared() throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(user("active", "READ"));
        IllegalStateException business = new IllegalStateException("business");
        assertSame(business, assertThrows(IllegalStateException.class, () ->
                filter.doFilter(request("Bearer " + token()), new MockHttpServletResponse(), (r, s) -> {throw business;})));
        verifyNoInteractions(failures);
    }

    @Test
    void failureHandlerExceptionDoesNotRestoreOldAuthentication() throws Exception {
        IllegalStateException writer = new IllegalStateException("writer");
        doThrow(writer).when(failures).onAuthenticationFailure(any(), any(), any());
        assertSame(writer, assertThrows(IllegalStateException.class, () ->
                filter.doFilter(request("Basic abc"), new MockHttpServletResponse(), mock(FilterChain.class))));
    }

    @Test
    void collaboratorsAreMandatory() {
        assertThrows(NullPointerException.class, () -> new MvpBearerFilter(null, users, failures));
        assertThrows(NullPointerException.class, () -> new MvpBearerFilter(jwt, null, failures));
        assertThrows(NullPointerException.class, () -> new MvpBearerFilter(jwt, users, null));
        SecurityContextHolder.clearContext();
    }

    private void assertRejected(String header, Class<? extends AuthenticationException> expected) throws Exception {
        var request = request(header);
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(request, new MockHttpServletResponse(), chain);
        var failure = ArgumentCaptor.forClass(AuthenticationException.class);
        verify(failures).onAuthenticationFailure(eq(request), any(), failure.capture());
        assertInstanceOf(expected, failure.getValue());
        assertNull(failure.getValue().getCause());
        assertFalse(failure.getValue().getMessage().contains("DO_NOT_EXPOSE"));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(chain);
    }

    private String token() { return jwt.generateToken(SUBJECT, List.of("STALE_TOKEN_PERMISSION")); }

    static UserDetails user(String state, String permission) {
        return User.withUsername(SUBJECT).password("encoded").authorities(permission)
                .disabled(state.equals("disabled")).accountLocked(state.equals("locked"))
                .accountExpired(state.equals("account-expired")).credentialsExpired(state.equals("credentials-expired")).build();
    }

    private static void seedPreviousAuthentication() {
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated("previous", null,
                List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority("PREVIOUS"))));
    }

    private static MockHttpServletRequest request(String header) {
        var request = new MockHttpServletRequest("GET", "/protected");
        request.addHeader("Authorization", header);
        return request;
    }
}
