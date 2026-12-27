package com.davidrr.security.spring.mvp;

import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.jwt.JwtService;
import com.davidrr.security.jwt.JwtAuthenticationFilter;
import org.junit.jupiter.api.*;
import org.springframework.context.annotation.*;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.*;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.*;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import org.springframework.security.web.context.*;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.test.web.servlet.*;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.*;
import java.util.concurrent.atomic.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class MvpBearerCompositionTest {
    private AnnotationConfigWebApplicationContext context;
    private MockMvc mvc;
    private IdentitySource users;
    private JwtService jwt;

    @BeforeEach
    void setup() {
        SecurityContextHolder.clearContext();
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("mvp-fixture", Map.of(
                "security.jwt.secret-key", Base64.getEncoder().encodeToString(MvpBearerFilterTest.KEY),
                "security.jwt.issuer", "composition-fixture", "security.jwt.expiration", "600000")));
        context.register(Fixture.class);
        context.refresh();
        users = context.getBean(IdentitySource.class);
        jwt = context.getBean(JwtService.class);
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(context.getBean(FilterChainProxy.class)).build();
    }

    @AfterEach
    void cleanup() {
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        context.close();
        SecurityContextHolder.clearContext();
    }

    @Test
    void realSpringChainRechecksDisabledAccountAndIgnoresStoredSessionAuthentication() throws Exception {
        String token = token();
        var first = mvc.perform(get("/protected").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andExpect(content().string("subject:tenant:alice:EXPORT")).andReturn();
        assertNull(first.getRequest().getSession(false));
        assertEquals(1, users.calls.get());
        var stale = SecurityContextHolder.createEmptyContext();
        stale.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(MvpBearerFilterTest.user("active", "EXPORT"), null,
                MvpBearerFilterTest.user("active", "EXPORT").getAuthorities()));
        var session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, stale);
        SecurityContextHolder.setContext(stale);
        users.current.set(MvpBearerFilterTest.user("disabled", "EXPORT"));
        mvc.perform(get("/protected").session(session).header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
        assertEquals(2, users.calls.get());
        assertEquals(MvpBearerFilterTest.SUBJECT, jwt.extractUsername(token));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    void authorizationUsesUpdatedProviderAuthorities() throws Exception {
        String token = token();
        mvc.perform(get("/protected").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        users.current.set(MvpBearerFilterTest.user("active", "OTHER_PERMISSION"));
        mvc.perform(get("/protected").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden());
        assertEquals(2, users.calls.get());
    }

    @Test
    void dependencyFailureIsDistinctFromBadTokenAndDoesNotReachController() throws Exception {
        mvc.perform(get("/protected").header("Authorization", "Bearer a.b.c")).andExpect(status().isUnauthorized());
        assertEquals(0, users.calls.get());
        users.failure = new IllegalStateException("DO_NOT_EXPOSE");
        var failure = mvc.perform(get("/protected").header("Authorization", "Bearer " + token()))
                .andExpect(status().isServiceUnavailable()).andReturn();
        assertFalse(failure.getResponse().getContentAsString().contains("DO_NOT_EXPOSE"));
        assertEquals(1, users.calls.get());
        assertEquals(0, context.getBean(Endpoint.class).protectedCalls.get());
    }

    @Test
    void missingBearerCannotUseSessionCookiesOrParametersButPublicRouteRemainsPublic() throws Exception {
        var stored = SecurityContextHolder.createEmptyContext();
        var user = MvpBearerFilterTest.user("active", "EXPORT");
        stored.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities()));
        var session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, stored);
        mvc.perform(get("/protected").session(session).param("access_token", token())
                .cookie(new jakarta.servlet.http.Cookie("access_token", token()))).andExpect(status().isUnauthorized());
        mvc.perform(get("/public")).andExpect(status().isOk());
        assertEquals(0, users.calls.get());
    }

    @Test
    void singleExplicitFilterAndNoLegacyOrAlternativeAcceptors() {
        FilterChainProxy proxy = context.getBean(FilterChainProxy.class);
        assertEquals(1, proxy.getFilterChains().size());
        var filters = proxy.getFilterChains().get(0).getFilters();
        assertEquals(1, filters.stream().filter(MvpBearerFilter.class::isInstance).count());
        assertTrue(filters.stream().noneMatch(f -> f instanceof JwtAuthenticationFilter
                || f instanceof BasicAuthenticationFilter || f instanceof RememberMeAuthenticationFilter));
        int bearer = index(filters, MvpBearerFilter.class);
        assertTrue(index(filters, SecurityContextHolderFilter.class) < bearer);
        assertTrue(bearer < index(filters, AnonymousAuthenticationFilter.class));
        assertTrue(bearer < index(filters, AuthorizationFilter.class));
        assertEquals(0, context.getBeanNamesForType(MvpBearerFilter.class).length,
                "Inline filter is not a servlet filter bean and cannot be auto-registered by Boot");
        assertEquals(0, context.getBeanNamesForType(com.davidrr.security.auth.session.port.RefreshSessionStore.class).length);
    }

    @Test
    void noAutomaticComponentActivation() {
        assertFalse(MvpBearerFilter.class.isAnnotationPresent(org.springframework.stereotype.Component.class));
        new org.springframework.boot.test.context.runner.ApplicationContextRunner().run(c -> {
            assertEquals(0, c.getBeanNamesForType(MvpBearerFilter.class).length);
            assertEquals(0, c.getBeanNamesForType(SecurityFilterChain.class).length);
        });
    }

    private String token() { return jwt.generateToken(MvpBearerFilterTest.SUBJECT, List.of("TOKEN_ROLE")); }

    private static int index(List<jakarta.servlet.Filter> filters, Class<?> type) {
        for (int i = 0; i < filters.size(); i++) if (type.isInstance(filters.get(i))) return i;
        fail("Missing filter " + type.getName());
        return -1;
    }

    static final class IdentitySource implements UserProvider {
        final AtomicReference<UserDetails> current = new AtomicReference<>(MvpBearerFilterTest.user("active", "EXPORT"));
        final AtomicInteger calls = new AtomicInteger();
        volatile RuntimeException failure;
        @Override public UserDetails loadUserByUsername(String username) {
            calls.incrementAndGet();
            if (failure != null) throw failure;
            return current.get();
        }
    }

    @RestController
    static class Endpoint {
        final AtomicInteger protectedCalls = new AtomicInteger();
        @GetMapping("/protected")
        String protectedResource() {
            protectedCalls.incrementAndGet();
            var authentication = SecurityContextHolder.getContext().getAuthentication();
            return authentication.getName() + ":" + authentication.getAuthorities().iterator().next().getAuthority();
        }
        @GetMapping("/public") String publicResource() { return "public"; }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebSecurity
    @EnableWebMvc
    static class Fixture {
        @Bean JwtService jwtService() { return new JwtService(); }
        @Bean IdentitySource userProvider() { return new IdentitySource(); }
        @Bean Endpoint endpoint() { return new Endpoint(); }
        @Bean SecurityFilterChain chain(HttpSecurity http, JwtService jwt, IdentitySource users) throws Exception {
            // HTTP codes below are fixture policy only; M3 defines the production error contract.
            var bearer = new MvpBearerFilter(jwt, users, (request, response, failure) ->
                    response.setStatus(failure instanceof AuthenticationServiceException ? 503 : 401));
            http.securityContext(c -> c.securityContextRepository(new NullSecurityContextRepository()).requireExplicitSave(true))
                    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .requestCache(AbstractHttpConfigurer::disable)
                    .csrf(AbstractHttpConfigurer::disable).httpBasic(AbstractHttpConfigurer::disable)
                    .formLogin(AbstractHttpConfigurer::disable).logout(AbstractHttpConfigurer::disable)
                    .exceptionHandling(e -> e.authenticationEntryPoint((r, s, f) -> s.setStatus(401))
                            .accessDeniedHandler((r, s, f) -> s.setStatus(403)))
                    .authorizeHttpRequests(a -> a.requestMatchers("/public").permitAll().anyRequest().hasAuthority("EXPORT"))
                    .addFilterBefore(bearer, AnonymousAuthenticationFilter.class);
            return http.build();
        }
    }
}
