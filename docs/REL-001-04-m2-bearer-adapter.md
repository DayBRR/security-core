# REL-001-04 / M2 - Opt-in stateless bearer adapter

M2 implementation and integration obligations; not release certification. The M3 follow-up defines the validated opt-in HTTP policy and acceptance composition; see [REL-001-05](REL-001-05-m3-errors-acceptance.md). Legacy components and defaults remain packaged and unchanged; dependency presence alone does not activate this adapter or certify a consumer.

## Public API

`com.davidrr.security.spring.mvp.MvpBearerFilter` is a final `GenericFilterBean` without component, configuration or auto-configuration annotations.

```java
public MvpBearerFilter(JwtService jwt, UserProvider users, AuthenticationFailureHandler failures);
public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
        throws IOException, ServletException;
```

All three constructor collaborators are mandatory. `UserDetailsService` can be adapted with `detailsService::loadUserByUsername`; no parallel identity API is introduced.

## Authentication contract

Each invocation clears any previous SecurityContext. No Authorization header continues anonymously, without cookie, parameter or other credential fallback. One header is accepted: case-insensitive `Bearer`, one ASCII space, then a compact signed JWT of at most 8192 characters. Extra spaces, other schemes, duplicate headers (including identical values), commas, empty segments and non-base64url transport characters are rejected. Header maximum: 8199 characters. Lexical transport checks do not decode or validate JWT claims.

JwtService exclusively performs signature/claim validation and extracts the subject. UserProvider is consulted once after that validation, regardless of earlier authentication. Current account identity, flags and authorities come from UserDetails. JwtService.isTokenValid applies all four M1.2 account flags and final expiration after identity/authority lookup. Permission strings are copied into new SimpleGrantedAuthority instances; JWT role claims are ignored. Spring authentication is installed only after all checks succeed, with null credentials. Any prior context is replaced; the current context is always cleared on exit, including failure-handler and downstream exceptions. Business exceptions are not reclassified as authentication failures.

Provider null or UsernameNotFoundException means account rejection. Account flags produce a sanitized AccountStatusException; invalid JWT/transport produces BadCredentialsException; dependency or malformed-provider failures produce AuthenticationServiceException. The injected failure handler receives fixed messages with no causes or token values. Failed authentication never reaches the remaining chain, even if the failure handler returns. The M3 follow-up adds fixed diagnostic codes, distinguishes expired JWTs internally, and separates known provider unavailability from internal failures (InternalAuthenticationServiceException, a subtype of AuthenticationServiceException). It documents and tests the opt-in HTTP mapping without changing these public signatures. See [REL-001-05](REL-001-05-m3-errors-acceptance.md).

The provider must return current flags and authorities for the requested stable textual subject. Core adds no cache. Consumer-side caching, replication lag, mutable or incorrectly mapped UserDetails remain consumer responsibilities. No atomic guarantee spans a completed check and subsequent business processing. Account reactivation may admit still-valid older JWTs; there is no logout revocation store here.

## Explicit consumer composition

The consumer owns routes, authorization, security properties and the failure handler. Configure `security.jwt.secret-key`, `security.jwt.issuer` and `security.jwt.expiration` explicitly; duration remains milliseconds with the M1.1 minimum of 1000 ms. Legacy defaults do not constitute explicit MVP configuration. Import/create JwtService and UserProvider explicitly; do not activate the whole legacy configuration by scanning all of `com.davidrr.security`.

The following is a consumer-owned example, not configuration installed by the library. Replace the matcher and authorization policy deliberately; supply a safe failure handler. CSRF is disabled here only for this exclusively bearer segment and must be considered separately for any cookie-authenticated endpoints.

```java
@Bean
SecurityFilterChain api(HttpSecurity http, JwtService jwt, UserProvider users,
                        AuthenticationFailureHandler failures, AuthenticationEntryPoint consumerEntryPoint,
                        AccessDeniedHandler consumerDeniedHandler) throws Exception {
    var bearer = new MvpBearerFilter(jwt, users, failures); // intentionally NOT a filter bean
    http.securityMatcher("/api/**")
        .securityContext(c -> c.securityContextRepository(new NullSecurityContextRepository())
                               .requireExplicitSave(true))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .requestCache(AbstractHttpConfigurer::disable)
        .csrf(AbstractHttpConfigurer::disable)
        .httpBasic(AbstractHttpConfigurer::disable)
        .formLogin(AbstractHttpConfigurer::disable)
        .logout(AbstractHttpConfigurer::disable)
        .exceptionHandling(e -> e.authenticationEntryPoint(consumerEntryPoint)
                                 .accessDeniedHandler(consumerDeniedHandler))
        .authorizeHttpRequests(a -> a.anyRequest().authenticated())
        .addFilterBefore(bearer, AnonymousAuthenticationFilter.class);
    return http.build();
}
```

The example's entry point and access-denied handler are explicit consumer collaborators. They are required for unauthenticated/unauthorized requests; M2 does not supply or certify their HTTP policy.

Integration obligations:

- Exactly one adapter in each protected chain, after SecurityContextHolderFilter and before anonymous authentication/authorization.
- No JwtAuthenticationFilter, Basic, remember-me, session-authenticated path or other bearer acceptor for that same protected segment.
- Stateless session policy and NullSecurityContextRepository; no restoration or saving of authentication in HttpSession.
- An inline adapter, as above, is not a filter bean and cannot be auto-registered as a servlet filter by Boot. If exposed as a bean, explicitly disable its servlet registration with a FilterRegistrationBean whose enabled flag is false.
- Do not register this adapter using servlet annotations, initializers or another container registration. Inspect the actual deployed filter inventory and chain matchers. A library cannot discover all external registrations or prove an undeclared inventory correct.
- Define public routes explicitly and ensure other chains cannot bypass the protected matcher.
- Configure a safe AuthenticationFailureHandler that does not serialize exception internals, add credential fallback, or continue the chain after failure.

MvpBearerCompositionTest constructs a real Spring Security chain with an inline adapter, no adapter bean, no legacy/alternative acceptors, NullSecurityContextRepository and STATELESS. It checks ordering and one provider call per bearer request, stored-session bypass prevention, current authorities and no refresh dependency. It is an executable independent-consumer fixture using textual identities and a custom EXPORT permission, with no consumer entities, IDs, JPA or persistence. This is a servlet test composition, not certification of every real deployment/container inventory.

## Limits

Only synchronous servlet requests through the demonstrated chain are in scope. Async, error, forward/include dispatch, arbitrary container registrations, other chains and consumer endpoints need explicit validation before claiming support. The M3 HTTP acceptance policy is documented separately in REL-001-05. No capability for refresh, sessions, rotation, persistent revocation, multinode recovery or C29 is implemented. No global SecurityFilterChain, HTTP rules, endpoints or CORS/CSRF configuration is contributed by the library. Legacy behavior is preserved; REL-001-05 replaces one raw JWT exception log message with a fixed rejection code.