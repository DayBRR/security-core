package com.davidrr.security.spring.mvp;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.jwt.JwtAuthenticationFilter;
import com.davidrr.security.jwt.JwtService;
import com.davidrr.security.spring.account.AccountAuthenticationFailureHandler;
import com.davidrr.security.spring.account.AuthoritativeAuthenticationServiceException;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.*;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.*;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.*;
import org.springframework.security.web.*;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.context.*;
import org.springframework.test.web.servlet.*;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.filter.GenericFilterBean;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Real JwtService, provider, Spring chain and existing opt-in HTTP writer; no authentication mocks. */
class MvpBearerAcceptanceTest {
    private static final byte[] KEY = "m3-fixture-key-0123456789abcdef0123".getBytes(StandardCharsets.US_ASCII);
    private static final String SUBJECT = "subject:m3:independent:SENSITIVE_SUBJECT";
    private static final String PRIVATE = "PRIVATE_PROVIDER password=PRIVATE_PASSWORD refresh=PRIVATE_REFRESH\r\nFORGED_LOG";
    private static final String CLAIM = "PRIVATE_CLAIM";
    private static final ObjectMapper JSON = new ObjectMapper().registerModule(new JavaTimeModule());
    private AnnotationConfigWebApplicationContext context;
    private MockMvc mvc;
    private IdentitySource users;
    private JwtService jwt;
    private Logger coreLogger;
    private Level previousLevel;
    private ListAppender<ILoggingEvent> logs;
    private final List<String> credentials = new ArrayList<>();

    @BeforeEach
    void setup() {
        SecurityContextHolder.clearContext();
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("m3-independent", Map.of(
                "security.jwt.secret-key", Base64.getEncoder().encodeToString(KEY),
                "security.jwt.issuer", "m3-independent", "security.jwt.expiration", "600000")));
        context.register(Fixture.class);
        context.refresh();
        users = context.getBean(IdentitySource.class);
        jwt = context.getBean(JwtService.class);
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(context.getBean(FilterChainProxy.class)).build();
        coreLogger = (Logger) LoggerFactory.getLogger("com.davidrr.security");
        previousLevel = coreLogger.getLevel();
        coreLogger.setLevel(Level.TRACE);
        logs = new ListAppender<>();
        logs.start();
        coreLogger.addAppender(logs);
    }

    @AfterEach
    void cleanup() {
        try {
            assertNull(SecurityContextHolder.getContext().getAuthentication());
            for (var event : logs.list) {
                assertTrue(event.getFormattedMessage().matches("MVP_AUTH_[A-Z_]+"));
                assertNull(event.getThrowableProxy(), "No internal exception may be attached to a security log");
                assertSafe(event.getFormattedMessage());
            }
        } finally {
            coreLogger.detachAppender(logs);
            logs.stop();
            coreLogger.setLevel(previousLevel);
            SecurityContextHolder.clearContext();
            context.close();
        }
    }

    @Test
    void activeAccountAuthenticatesWithCurrentConsumerPrincipalAndNoJwtCredentialsOrSession() throws Exception {
        String token = token();
        var result = mvc.perform(get("/protected").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andExpect(content().string("accepted:REPORT_VIEW")).andReturn();
        assertEquals(1, users.calls.get());
        assertSame(users.current.get(), context.getBean(Endpoint.class).principal.get());
        assertNull(context.getBean(Endpoint.class).credentials.get());
        assertNull(result.getRequest().getSession(false));
        assertNull(result.getResponse().getHeader("Set-Cookie"));
        assertTrue(logs.list.isEmpty(), "Successful authentication does not log identity or claims");
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing", "malformed", "expired", "signature", "issuer", "absent", "null",
            "disabled", "locked", "account-expired", "credentials-expired"})
    void rejectionIsUniformPubliclyButKeepsFixedInternalReasons(String kind) throws Exception {
        String token = token();
        String header = "Bearer " + token;
        String code;
        switch (kind) {
            case "missing" -> { header = null; code = "MVP_AUTH_BEARER_ABSENT"; }
            case "malformed" -> { header = "Bearer a.b.c"; code = "MVP_AUTH_TOKEN_INVALID"; }
            case "expired" -> { header = "Bearer " + signed("m3-independent", true, KEY); code = "MVP_AUTH_TOKEN_EXPIRED"; }
            case "signature" -> { header = "Bearer " + signed("m3-independent", false,
                    "another-fixture-key-0123456789abc".getBytes(StandardCharsets.US_ASCII)); code = "MVP_AUTH_TOKEN_INVALID"; }
            case "issuer" -> { header = "Bearer " + signed("foreign", false, KEY); code = "MVP_AUTH_TOKEN_INVALID"; }
            case "absent" -> { users.failure = new UsernameNotFoundException(PRIVATE); code = "MVP_AUTH_IDENTITY_ABSENT"; }
            case "null" -> { users.current.set(null); code = "MVP_AUTH_IDENTITY_ABSENT"; }
            default -> { users.current.set(principal(kind, "REPORT_VIEW")); code = switch (kind) {
                case "disabled" -> "MVP_AUTH_ACCOUNT_DISABLED";
                case "locked" -> "MVP_AUTH_ACCOUNT_LOCKED";
                case "account-expired" -> "MVP_AUTH_ACCOUNT_EXPIRED";
                default -> "MVP_AUTH_ACCOUNT_CREDENTIALS_EXPIRED";
            }; }
        }
        var response = rejected(header, 401, "AUTH_UNAUTHORIZED", "No autorizado");
        // Fixed clock makes exact body comparison possible, including absent-token entry point.
        var reference = new MockHttpServletResponse();
        context.getBean(AccountAuthenticationFailureHandler.class).write(new MockHttpServletRequest(), reference,
                new BadCredentialsException("ignored"));
        assertEquals(reference.getContentAsString(), response.getContentAsString());
        assertEquals("Bearer", response.getHeader("WWW-Authenticate"));
        assertEquals(List.of(code), logs.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
        assertEquals(Set.of("missing", "malformed", "expired", "signature", "issuer").contains(kind) ? 0 : 1, users.calls.get());
    }

    @ParameterizedTest
    @ValueSource(strings = {"known", "internal", "unexpected", "credentials", "accessor", "flags", "mismatch"})
    void providerFailuresCloseAccessWithSafe503Or500AndNeverReuseResidualIdentity(String kind) throws Exception {
        users.residual = prior(); // Installed after SecurityContextHolderFilter, immediately before M2.
        switch (kind) {
            case "known" -> users.failure = new AuthenticationServiceException(PRIVATE, new IllegalStateException(PRIVATE));
            case "internal" -> users.failure = new InternalAuthenticationServiceException(PRIVATE, new IllegalStateException(PRIVATE));
            case "unexpected" -> users.failure = new IllegalStateException(PRIVATE);
            case "credentials" -> users.failure = new BadCredentialsException(PRIVATE);
            case "mismatch" -> users.current.set(new ConsumerPrincipal("another-subject", "REPORT_VIEW", "active"));
            default -> users.current.set(principal(kind, "REPORT_VIEW"));
        }
        boolean known = kind.equals("known");
        var response = rejected("Bearer " + token(), known ? 503 : 500,
                known ? "SECURITY_DEPENDENCY_UNAVAILABLE" : "SECURITY_INTERNAL_ERROR",
                known ? "Servicio de seguridad no disponible" : "Error interno");
        assertNull(response.getHeader("WWW-Authenticate"));
        assertEquals(1, users.calls.get());
        if (known) assertInstanceOf(AuthenticationServiceException.class, users.observed.get());
        else assertInstanceOf(InternalAuthenticationServiceException.class, users.observed.get());
        assertEquals(List.of(known ? "MVP_AUTH_DEPENDENCY_UNAVAILABLE" : "MVP_AUTH_INTERNAL_ERROR"),
                logs.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing", "invalid", "disabled", "valid"})
    void actualResidualAuthenticationNeverSkipsJwtOrCurrentAccountValidation(String kind) throws Exception {
        users.residual = prior();
        String token = token();
        if (kind.equals("disabled")) users.current.set(principal("disabled", "REPORT_VIEW"));
        if (kind.equals("valid")) {
            mvc.perform(get("/protected").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        } else rejected(kind.equals("missing") ? null : kind.equals("invalid") ? "Bearer a.b.c" : "Bearer " + token,
                401, "AUTH_UNAUTHORIZED", "No autorizado");
        assertEquals(Set.of("missing", "invalid").contains(kind) ? 0 : 1, users.calls.get());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void sameJwtObservesDisablementAndCurrentPermissionsOnTheNextRequest() throws Exception {
        String header = "Bearer " + token();
        mvc.perform(get("/protected").header("Authorization", header)).andExpect(status().isOk());
        users.current.set(principal("active", "OTHER_PERMISSION"));
        var forbidden = mvc.perform(get("/protected").header("Authorization", header))
                .andExpect(status().isForbidden()).andReturn().getResponse();
        assertError(forbidden, 403, "AUTH_FORBIDDEN", "Acceso denegado");
        assertNull(forbidden.getHeader("WWW-Authenticate"));
        users.current.set(principal("disabled", "REPORT_VIEW"));
        rejected(header, 401, "AUTH_UNAUTHORIZED", "No autorizado");
        assertEquals(3, users.calls.get());
        assertEquals(1, context.getBean(Endpoint.class).calls.get());
    }

    @Test
    void noSessionRecoveryCookieParameterFallbackOrAutomaticServletFilterBean() throws Exception {
        var session = new MockHttpSession();
        var stored = SecurityContextHolder.createEmptyContext();
        stored.setAuthentication(prior());
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, stored);
        var result = mvc.perform(get("/protected").session(session).param("access_token", token())
                .cookie(new jakarta.servlet.http.Cookie("access_token", token())))
                .andExpect(status().isUnauthorized()).andReturn();
        assertError(result.getResponse(), 401, "AUTH_UNAUTHORIZED", "No autorizado");
        assertSame(stored, session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY));
        mvc.perform(get("/protected").header("Authorization", "Bearer " + token())).andExpect(status().isOk());
        mvc.perform(get("/protected")).andExpect(status().isUnauthorized());
        assertEquals(1, users.calls.get());
        var proxy = context.getBean(FilterChainProxy.class);
        assertEquals(1, proxy.getFilterChains().size());
        var filters = proxy.getFilterChains().get(0).getFilters();
        assertEquals(1, filters.stream().filter(MvpBearerFilter.class::isInstance).count());
        assertTrue(filters.stream().noneMatch(f -> f instanceof JwtAuthenticationFilter
                || f instanceof BasicAuthenticationFilter || f instanceof RememberMeAuthenticationFilter));
        int bearer = index(filters, MvpBearerFilter.class);
        assertTrue(index(filters, SecurityContextHolderFilter.class) < bearer);
        assertTrue(bearer < index(filters, AnonymousAuthenticationFilter.class));
        assertTrue(bearer < index(filters, AuthorizationFilter.class));
        assertEquals(0, context.getBeanNamesForType(MvpBearerFilter.class).length);
        assertEquals(0, context.getBeanNamesForType(com.davidrr.security.auth.session.port.RefreshSessionStore.class).length);
    }

    @Test
    void requestAndExceptionSecretsCannotReachErrorBodiesHeadersOrCoreLogs() throws Exception {
        users.failure = new AuthenticationServiceException(PRIVATE);
        var response = mvc.perform(get("/protected/PRIVATE_PATH").queryParam("debug", PRIVATE)
                .header("Authorization", "Bearer " + token()).header("X-Request-Id", PRIVATE))
                .andExpect(status().isServiceUnavailable()).andReturn().getResponse();
        assertError(response, 503, "SECURITY_DEPENDENCY_UNAVAILABLE", "Servicio de seguridad no disponible");
        assertEquals("/", JSON.readTree(response.getContentAsString()).path("path").textValue());
        assertNull(users.observed.get().getCause());
        assertSafe(users.observed.get().getMessage());
    }

    @Test
    void dependencyRecoveryCannotReviveAnAccountThatHasBeenDisabled() throws Exception {
        String header = "Bearer " + token();
        users.failure = new AuthenticationServiceException(PRIVATE);
        rejected(header, 503, "SECURITY_DEPENDENCY_UNAVAILABLE", "Servicio de seguridad no disponible");
        users.failure = null;
        users.current.set(principal("disabled", "REPORT_VIEW"));
        rejected(header, 401, "AUTH_UNAUTHORIZED", "No autorizado");
        users.current.set(principal("active", "REPORT_VIEW"));
        mvc.perform(get("/protected").header("Authorization", header)).andExpect(status().isOk());
        assertEquals(3, users.calls.get());
        assertEquals(1, context.getBean(Endpoint.class).calls.get());
    }

    @Test
    void consumerCanSelectAnEmptyResponseWithoutAnImposedErrorFormat() throws Exception {
        users.failure = new AuthenticationServiceException(PRIVATE);
        var filter = new MvpBearerFilter(jwt, users, (request, response, failure) ->
                response.setStatus(failure instanceof InternalAuthenticationServiceException ? 500
                        : failure instanceof AuthenticationServiceException ? 503 : 401));
        var request = new MockHttpServletRequest("GET", "/protected");
        request.addHeader("Authorization", "Bearer " + token());
        var response = new MockHttpServletResponse();
        filter.doFilter(request, response, (r,s) -> fail("Failed authentication must stop the chain"));
        assertEquals(503, response.getStatus());
        assertEquals("", response.getContentAsString());
        assertNull(response.getContentType());
    }

    private MockHttpServletResponse rejected(String authorization, int status, String code, String message) throws Exception {
        var request = get("/protected");
        if (authorization != null) request.header("Authorization", authorization);
        int controllerCalls = context.getBean(Endpoint.class).calls.get();
        var result = mvc.perform(request).andExpect(status().is(status)).andReturn();
        assertError(result.getResponse(), status, code, message);
        assertNull(result.getRequest().getSession(false));
        assertEquals(controllerCalls, context.getBean(Endpoint.class).calls.get());
        if (authorization != null) {
            assertNotNull(users.observed.get());
            assertNull(users.observed.get().getCause());
            assertSafe(users.observed.get().getMessage());
        }
        return result.getResponse();
    }

    private void assertError(MockHttpServletResponse response, int status, String code, String message) throws Exception {
        JsonNode body = JSON.readTree(response.getContentAsString());
        assertEquals(status, body.path("status").intValue());
        assertEquals(code, body.path("code").textValue());
        assertEquals(message, body.path("message").textValue());
        assertEquals("/", body.path("path").textValue());
        assertEquals(Set.of("timestamp", "status", "error", "code", "message", "path"),
                JSON.convertValue(body, Map.class).keySet());
        assertTrue(response.getContentType().startsWith("application/json"));
        assertEquals("UTF-8", response.getCharacterEncoding());
        assertSafe(response.getContentAsString());
        for (String name : response.getHeaderNames()) for (String value : response.getHeaders(name)) assertSafe(value);
        assertNull(response.getHeader("Set-Cookie"));
    }

    private void assertSafe(String text) {
        for (String secret : List.of(SUBJECT, PRIVATE, CLAIM, "PRIVATE_PASSWORD", "PRIVATE_REFRESH", "PRIVATE_PATH",
                "FORGED_LOG", new String(KEY, StandardCharsets.US_ASCII), Base64.getEncoder().encodeToString(KEY),
                "Authorization", "java.lang", "io.jsonwebtoken", "Exception", "stackTrace"))
            assertFalse(text.contains(secret), "Sensitive data reached an observable error or log");
        for (String token : credentials) assertFalse(text.contains(token), "JWT reached an error or log");
        assertFalse(text.contains("\r"));
        assertFalse(text.contains("\n"));
    }

    private String token() {
        String token = jwt.generateToken(SUBJECT, List.of("TOKEN_PERMISSION_DOES_NOT_AUTHORIZE"));
        credentials.add(token);
        return token;
    }

    private String signed(String issuer, boolean expired, byte[] key) {
        String token = Jwts.builder().setSubject(SUBJECT).setIssuer(issuer).claim("private", CLAIM)
                .setExpiration(Date.from(Instant.now().plusSeconds(expired ? -60 : 600)))
                .signWith(Keys.hmacShaKeyFor(key)).compact();
        credentials.add(token);
        return token;
    }

    private static ConsumerPrincipal principal(String state, String permission) {
        return new ConsumerPrincipal(SUBJECT, permission, state);
    }
    private static Authentication prior() {
        return UsernamePasswordAuthenticationToken.authenticated("residual", null, List.of(new SimpleGrantedAuthority("REPORT_VIEW")));
    }
    private static int index(List<Filter> filters, Class<?> type) {
        for (int i = 0; i < filters.size(); i++) if (type.isInstance(filters.get(i))) return i;
        fail("Missing filter " + type.getSimpleName()); return -1;
    }

    // Independent consumer principal: no numeric ID, consumer entity, standard role or persistence.
    private record ConsumerPrincipal(String subject, String permission, String state) implements UserDetails {
        @Override public String getUsername() { return subject; }
        @Override public String getPassword() { return "PRIVATE_PASSWORD"; }
        @Override public Collection<? extends GrantedAuthority> getAuthorities() {
            if (state.equals("accessor")) throw new BadCredentialsException(PRIVATE);
            return List.of(new SimpleGrantedAuthority(permission));
        }
        @Override public boolean isEnabled() { return !state.equals("disabled"); }
        @Override public boolean isAccountNonLocked() {
            if (state.equals("flags")) throw new IllegalArgumentException(PRIVATE);
            return !state.equals("locked");
        }
        @Override public boolean isAccountNonExpired() { return !state.equals("account-expired"); }
        @Override public boolean isCredentialsNonExpired() { return !state.equals("credentials-expired"); }
        @Override public String toString() { return "ConsumerPrincipal"; }
    }

    static final class IdentitySource implements UserProvider {
        final AtomicReference<UserDetails> current = new AtomicReference<>(principal("active", "REPORT_VIEW"));
        final AtomicInteger calls = new AtomicInteger();
        final AtomicReference<AuthenticationException> observed = new AtomicReference<>();
        volatile RuntimeException failure;
        volatile Authentication residual;
        @Override public UserDetails loadUserByUsername(String username) {
            calls.incrementAndGet();
            assertEquals(SUBJECT, username);
            if (failure != null) throw failure;
            return current.get();
        }
    }

    // Test-only injection proves M2 revalidates even when a prior authentication exists after context setup.
    static final class ResidualAuthenticationFilter extends GenericFilterBean {
        private final IdentitySource users;
        ResidualAuthenticationFilter(IdentitySource users) { this.users = users; }
        @Override public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            if (users.residual != null) SecurityContextHolder.getContext().setAuthentication(users.residual);
            chain.doFilter(request, response);
        }
    }

    @RestController
    static class Endpoint {
        final AtomicInteger calls = new AtomicInteger();
        final AtomicReference<Object> principal = new AtomicReference<>();
        final AtomicReference<Object> credentials = new AtomicReference<>();
        @GetMapping({"/protected", "/protected/{detail}"}) String resource() {
            calls.incrementAndGet();
            var auth = SecurityContextHolder.getContext().getAuthentication();
            principal.set(auth.getPrincipal()); credentials.set(auth.getCredentials());
            return "accepted:" + auth.getAuthorities().iterator().next().getAuthority();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebSecurity
    @EnableWebMvc
    static class Fixture {
        @Bean JwtService jwtService() { return new JwtService(); }
        @Bean IdentitySource userProvider() { return new IdentitySource(); }
        @Bean Endpoint endpoint() { return new Endpoint(); }
        @Bean AccountAuthenticationFailureHandler writer() {
            return new AccountAuthenticationFailureHandler(JSON, Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC));
        }
        @Bean SecurityFilterChain chain(HttpSecurity http, JwtService jwt, IdentitySource users,
                                       AccountAuthenticationFailureHandler writer) throws Exception {
            // Consumer-owned policy. InternalAuthenticationServiceException MUST be checked first.
            var bearer = new MvpBearerFilter(jwt, users, (request, response, failure) -> {
                users.observed.set(failure);
                if (failure instanceof InternalAuthenticationServiceException) writer.writeUnexpectedFailure(request, response);
                else if (failure instanceof AuthenticationServiceException)
                    writer.write(request, response, new AuthoritativeAuthenticationServiceException());
                else if (failure instanceof BadCredentialsException || failure instanceof AccountStatusException)
                    writer.write(request, response, new BadCredentialsException("Unauthorized"));
                else writer.writeUnexpectedFailure(request, response);
            });
            http.securityContext(c -> c.securityContextRepository(new NullSecurityContextRepository()).requireExplicitSave(true))
                    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .requestCache(AbstractHttpConfigurer::disable).csrf(AbstractHttpConfigurer::disable)
                    .httpBasic(AbstractHttpConfigurer::disable).formLogin(AbstractHttpConfigurer::disable).logout(AbstractHttpConfigurer::disable)
                    .exceptionHandling(e -> e.authenticationEntryPoint((r,s,f) -> writer.write(r,s,new BadCredentialsException("Unauthorized")))
                            .accessDeniedHandler(writer))
                    .authorizeHttpRequests(a -> a.anyRequest().hasAuthority("REPORT_VIEW"))
                    .addFilterBefore(bearer, AnonymousAuthenticationFilter.class)
                    .addFilterBefore(new ResidualAuthenticationFilter(users), MvpBearerFilter.class);
            return http.build();
        }
    }
}