package com.davidrr.security.jwt;

import com.davidrr.security.auth.port.UserProvider;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.*;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class JwtAccountStateContractTest {
    private static final byte[] KEY = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final String SUBJECT = "urn:fixture:account:alpha";
    private AnnotationConfigApplicationContext context;
    private JwtService jwt;
    private UserProvider users;
    private JwtAuthenticationFilter filter;

    @BeforeEach
    void setup() {
        SecurityContextHolder.clearContext();
        context = new AnnotationConfigApplicationContext();
        TestPropertyValues.of("security.jwt.secret-key=" + Base64.getEncoder().encodeToString(KEY),
                "security.jwt.issuer=account-state-fixture", "security.jwt.expiration=600000").applyTo(context);
        context.register(JwtService.class);
        context.refresh();
        jwt = context.getBean(JwtService.class);
        users = mock(UserProvider.class);
        filter = new JwtAuthenticationFilter(jwt, users);
    }

    @AfterEach
    void cleanup() {
        SecurityContextHolder.clearContext();
        context.close();
    }

    @Test
    void validJwtAuthenticatesCurrentAccountWithProviderAuthorities() throws Exception {
        UserDetails active = account("active");
        when(users.loadUserByUsername(SUBJECT)).thenReturn(active);
        authenticate(token());
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        assertNotNull(authentication);
        assertTrue(authentication.isAuthenticated());
        assertSame(active, authentication.getPrincipal());
        assertIterableEquals(active.getAuthorities(), authentication.getAuthorities());
        assertNull(authentication.getCredentials());
        verify(users, times(1)).loadUserByUsername(SUBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "locked", "account-expired", "credentials-expired"})
    void validJwtCannotAuthenticateAnUnusableAccount(String state) throws Exception {
        String token = token();
        assertEquals(SUBJECT, jwt.extractUsername(token));
        UserDetails unusable = account(state);
        when(users.loadUserByUsername(SUBJECT)).thenReturn(unusable);
        authenticate(token);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(users, times(1)).loadUserByUsername(SUBJECT);
        assertThrows(expectedFailure(state), () -> jwt.isTokenValid(token, unusable));
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "locked", "account-expired", "credentials-expired"})
    void userDetailsIssuanceRejectsEveryUnusableAccount(String state) {
        assertThrows(expectedFailure(state), () -> jwt.generateToken(account(state)));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void absentAccountCannotAuthenticate(boolean returnsNull) throws Exception {
        if (returnsNull) when(users.loadUserByUsername(SUBJECT)).thenReturn(null);
        else when(users.loadUserByUsername(SUBJECT)).thenThrow(new UsernameNotFoundException("synthetic absence"));
        authenticate(token());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(users, times(1)).loadUserByUsername(SUBJECT);
    }

    @Test
    void nextRequestObservesDisablementWithoutWaitingForJwtExpiration() throws Exception {
        String token = token();
        when(users.loadUserByUsername(SUBJECT)).thenReturn(account("active"), account("disabled"));
        authenticate(token);
        assertNotNull(SecurityContextHolder.getContext().getAuthentication());
        // Independent requests start with a fresh context. Legacy context precedence belongs to M2.
        SecurityContextHolder.clearContext();
        authenticate(token);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        assertEquals(SUBJECT, jwt.extractUsername(token));
        verify(users, times(2)).loadUserByUsername(SUBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"argument", "state", "service"})
    void lookupFailureClosesAccessAndRemainsADependencyFailure(String kind) throws Exception {
        RuntimeException cause = switch (kind) {
            case "argument" -> new IllegalArgumentException("synthetic dependency details");
            case "state" -> new IllegalStateException("synthetic dependency details");
            default -> new AuthenticationServiceException("synthetic dependency details");
        };
        when(users.loadUserByUsername(SUBJECT)).thenThrow(cause);
        FilterChain chain = mock(FilterChain.class);
        InternalAuthenticationServiceException failure = assertThrows(InternalAuthenticationServiceException.class,
                () -> filter.doFilter(request(token()), new MockHttpServletResponse(), chain));
        assertSame(cause, failure.getCause());
        assertEquals("Account lookup unavailable", failure.getMessage());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(chain);
        verify(users, times(1)).loadUserByUsername(SUBJECT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"malformed", "expired", "wrong-signature"})
    void invalidJwtNeverReachesAccountLookupOrAuthenticates(String kind) throws Exception {
        String token = switch (kind) {
            case "expired" -> Jwts.builder().setSubject(SUBJECT).setIssuer("account-state-fixture")
                    .setExpiration(Date.from(Instant.now().minusSeconds(60)))
                    .signWith(Keys.hmacShaKeyFor(KEY)).compact();
            case "wrong-signature" -> Jwts.builder().setSubject(SUBJECT).setIssuer("account-state-fixture")
                    .setExpiration(Date.from(Instant.now().plusSeconds(600)))
                    .signWith(Keys.hmacShaKeyFor("abcdef0123456789abcdef0123456789".getBytes(StandardCharsets.US_ASCII))).compact();
            default -> "not.a.jwt";
        };
        authenticate(token);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verifyNoInteractions(users);
    }

    @Test
    void anotherIdentityCannotAuthenticateWithTheSubjectsJwt() throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(User.withUsername("urn:fixture:other")
                .password("encoded").authorities("CONSUMER_EXPORT").build());
        authenticate(token());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void dependencyRecoveryDoesNotReuseAPreviousPrincipal() throws Exception {
        String token = token();
        when(users.loadUserByUsername(SUBJECT)).thenThrow(new IllegalStateException("unavailable"))
                .thenReturn(account("disabled"));
        FilterChain chain = mock(FilterChain.class);
        assertThrows(InternalAuthenticationServiceException.class,
                () -> filter.doFilter(request(token), new MockHttpServletResponse(), chain));
        verifyNoInteractions(chain);
        authenticate(token);
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        verify(users, times(2)).loadUserByUsername(SUBJECT);
    }

    @Test
    void downstreamFailuresAreNotReclassifiedAsAccountLookupFailures() throws Exception {
        when(users.loadUserByUsername(SUBJECT)).thenReturn(account("active"));
        FilterChain chain = mock(FilterChain.class);
        IllegalStateException businessFailure = new IllegalStateException("synthetic business failure");
        doThrow(businessFailure).when(chain).doFilter(any(), any());
        assertSame(businessFailure, assertThrows(IllegalStateException.class,
                () -> filter.doFilter(request(token()), new MockHttpServletResponse(), chain)));
    }

    private String token() {
        // Trusted signing overload remains compatible. Token roles are not current authorities.
        return jwt.generateToken(SUBJECT, List.of("TOKEN_ONLY_AUTHORITY"));
    }

    private void authenticate(String token) throws Exception {
        var request = request(token);
        var response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(request, response, chain);
        verify(chain, times(1)).doFilter(request, response);
    }

    private static MockHttpServletRequest request(String token) {
        var request = new MockHttpServletRequest("GET", "/fixture/resource");
        request.addHeader("Authorization", "Bearer " + token);
        return request;
    }

    private static UserDetails account(String state) {
        return User.withUsername(SUBJECT).password("encoded").authorities("CONSUMER_EXPORT")
                .disabled(state.equals("disabled")).accountLocked(state.equals("locked"))
                .accountExpired(state.equals("account-expired"))
                .credentialsExpired(state.equals("credentials-expired")).build();
    }

    private static Class<? extends AccountStatusException> expectedFailure(String state) {
        return switch (state) {
            case "disabled" -> DisabledException.class;
            case "locked" -> LockedException.class;
            case "account-expired" -> AccountExpiredException.class;
            default -> CredentialsExpiredException.class;
        };
    }
}
