package com.davidrr.security.spring.mvp;

import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.jwt.JwtService;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.web.filter.GenericFilterBean;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.Objects;

/**
 * Opt-in synchronous servlet bearer authentication. Install exactly once after context setup
 * and before anonymous authentication/authorization in a stateless, bearer-only chain.
 * Do not mix with the legacy JWT filter or register this filter separately with the container.
 * The consumer supplies current UserDetails and a safe failure handler (HTTP policy is external).
 * Missing Authorization continues anonymously; malformed or failed authentication stops the chain.
 * This filter clears prior authentication on entry and clears its context on every exit.
 */
public final class MvpBearerFilter extends GenericFilterBean {
    private static final int MAX_TOKEN_LENGTH = 8192;
    private final JwtService jwt;
    private final UserProvider users;
    private final AuthenticationFailureHandler failures;

    public MvpBearerFilter(JwtService jwt, UserProvider users, AuthenticationFailureHandler failures) {
        this.jwt = Objects.requireNonNull(jwt);
        this.users = Objects.requireNonNull(users);
        this.failures = Objects.requireNonNull(failures);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        SecurityContextHolder.clearContext();
        try {
            if (!(request instanceof HttpServletRequest http) || !(response instanceof HttpServletResponse reply)) {
                throw new ServletException("HTTP channel required");
            }
            final Authentication authentication;
            try {
                String compact = resolve(http);
                authentication = compact == null ? null : authenticate(compact);
            } catch (AuthenticationException rejected) {
                AuthenticationException safe = rejected instanceof AccountStatusException ? new AccountRejectedException()
                        : rejected instanceof BadCredentialsException ? invalid() : unavailable();
                failures.onAuthenticationFailure(http, reply, safe);
                return;
            } catch (RuntimeException unexpected) {
                failures.onAuthenticationFailure(http, reply, unavailable());
                return;
            }
            var context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);
            // Business failures and failure-handler failures are not credential failures.
            chain.doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    private Authentication authenticate(String compact) {
        final String subject;
        try {
            subject = jwt.extractUsername(compact);
        } catch (JwtException | IllegalArgumentException invalid) {
            throw invalid();
        }
        if (subject == null || subject.isBlank()) throw invalid();
        final UserDetails user;
        try {
            // Exactly one fresh lookup; no identity or account state is taken from JWT claims.
            user = users.loadUserByUsername(subject);
        } catch (UsernameNotFoundException absent) {
            throw new AccountRejectedException();
        } catch (RuntimeException dependencyFailure) {
            throw unavailable();
        }
        if (user == null) throw new AccountRejectedException();
        if (!subject.equals(user.getUsername())) throw unavailable();
        // Copy current permission values rather than retaining mutable authority implementations.
        var authorities = new ArrayList<SimpleGrantedAuthority>();
        var current = user.getAuthorities();
        if (current == null) throw unavailable();
        for (var authority : current) {
            if (authority == null) throw unavailable();
            String value = authority.getAuthority();
            if (value == null || value.isBlank()) throw unavailable();
            authorities.add(new SimpleGrantedAuthority(value));
        }
        try {
            // M1.2 checks all four account flags here; JwtService also checks final expiration
            // after lookup and permission resolution. Never duplicate its parser or JWT rules.
            if (!jwt.isTokenValid(compact, user)) throw invalid();
        } catch (AccountStatusException rejected) {
            throw new AccountRejectedException();
        } catch (JwtException | IllegalArgumentException invalid) {
            throw invalid();
        }
        return UsernamePasswordAuthenticationToken.authenticated(user, null, authorities);
    }

    private static String resolve(HttpServletRequest request) {
        Enumeration<String> headers = request.getHeaders("Authorization");
        if (headers == null || !headers.hasMoreElements()) return null;
        String value = headers.nextElement();
        if (headers.hasMoreElements() || value == null || value.length() > MAX_TOKEN_LENGTH + 7
                || value.length() <= 7 || !value.regionMatches(true, 0, "Bearer ", 0, 7)) throw invalid();
        String compact = value.substring(7);
        int dots = 0;
        int segmentLength = 0;
        for (int i = 0; i < compact.length(); i++) {
            char c = compact.charAt(i);
            if (c == '.') {
                if (segmentLength == 0 || ++dots > 2) throw invalid();
                segmentLength = 0;
            } else {
                if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                        || c == '-' || c == '_')) throw invalid();
                segmentLength++;
            }
        }
        if (dots != 2 || segmentLength == 0) throw invalid();
        return compact;
    }

    private static BadCredentialsException invalid() {
        return new BadCredentialsException("Invalid bearer credential");
    }

    private static AuthenticationServiceException unavailable() {
        return new AuthenticationServiceException("Bearer identity unavailable");
    }

    private static final class AccountRejectedException extends AccountStatusException {
        private AccountRejectedException() {
            super("Bearer account rejected");
        }
    }
}
