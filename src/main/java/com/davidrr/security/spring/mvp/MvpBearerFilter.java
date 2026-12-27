package com.davidrr.security.spring.mvp;

import com.davidrr.security.auth.port.UserProvider;
import com.davidrr.security.jwt.JwtService;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.ExpiredJwtException;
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
                if (compact == null) logger.debug("MVP_AUTH_BEARER_ABSENT");
                authentication = compact == null ? null : authenticate(compact);
            } catch (AuthenticationException rejected) {
                AuthenticationException safe = safeFailure(rejected);
                logger.warn(failureCode(safe));
                failures.onAuthenticationFailure(http, reply, safe);
                return;
            } catch (RuntimeException unexpected) {
                logger.warn("MVP_AUTH_INTERNAL_ERROR");
                failures.onAuthenticationFailure(http, reply, internal());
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
        } catch (ExpiredJwtException expired) {
            throw expired();
        } catch (JwtException | IllegalArgumentException invalid) {
            throw invalid();
        }
        if (subject == null || subject.isBlank()) throw invalid();
        final UserDetails user;
        try {
            // Exactly one fresh lookup; no identity or account state is taken from JWT claims.
            user = users.loadUserByUsername(subject);
        } catch (UsernameNotFoundException absent) {
            throw new AccountRejectedException("MVP_AUTH_IDENTITY_ABSENT");
        } catch (InternalAuthenticationServiceException unexpected) {
            throw internal();
        } catch (AuthenticationServiceException knownUnavailable) {
            throw unavailable();
        } catch (RuntimeException unexpected) {
            throw internal();
        }
        if (user == null) throw new AccountRejectedException("MVP_AUTH_IDENTITY_ABSENT");
        // Accessors are provider code too. Their failures must not look like bad JWTs.
        final ArrayList<SimpleGrantedAuthority> authorities = new ArrayList<>();
        try {
            if (!subject.equals(user.getUsername())) throw internal();
            var current = user.getAuthorities();
            if (current == null) throw internal();
            for (var authority : current) {
                if (authority == null) throw internal();
                String value = authority.getAuthority();
                if (value == null || value.isBlank()) throw internal();
                authorities.add(new SimpleGrantedAuthority(value));
            }
        } catch (RuntimeException unexpected) {
            throw internal();
        }
        final boolean valid;
        try {
            // JwtService owns all four account checks and the final expiration check.
            valid = jwt.isTokenValid(compact, user);
        } catch (ExpiredJwtException expired) {
            throw expired();
        } catch (AccountStatusException rejected) {
            String code = rejected instanceof DisabledException ? "MVP_AUTH_ACCOUNT_DISABLED"
                    : rejected instanceof LockedException ? "MVP_AUTH_ACCOUNT_LOCKED"
                    : rejected instanceof AccountExpiredException ? "MVP_AUTH_ACCOUNT_EXPIRED"
                    : rejected instanceof CredentialsExpiredException ? "MVP_AUTH_ACCOUNT_CREDENTIALS_EXPIRED"
                    : "MVP_AUTH_ACCOUNT_REJECTED";
            throw new AccountRejectedException(code);
        } catch (JwtException invalid) {
            throw invalid();
        } catch (RuntimeException unexpected) {
            throw internal();
        }
        if (!valid) throw invalid();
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

    private static InternalAuthenticationServiceException internal() {
        return new InternalAuthenticationServiceException("Bearer authentication failed");
    }

    private static ExpiredBearerException expired() {
        return new ExpiredBearerException();
    }

    private static AuthenticationException safeFailure(AuthenticationException failure) {
        if (failure instanceof AccountRejectedException account) return new AccountRejectedException(account.code);
        if (failure instanceof ExpiredBearerException) return expired();
        if (failure instanceof InternalAuthenticationServiceException) return internal();
        if (failure instanceof AuthenticationServiceException) return unavailable();
        if (failure instanceof BadCredentialsException) return invalid();
        return internal();
    }

    private static String failureCode(AuthenticationException failure) {
        if (failure instanceof AccountRejectedException account) return account.code;
        if (failure instanceof ExpiredBearerException) return "MVP_AUTH_TOKEN_EXPIRED";
        if (failure instanceof InternalAuthenticationServiceException) return "MVP_AUTH_INTERNAL_ERROR";
        if (failure instanceof AuthenticationServiceException) return "MVP_AUTH_DEPENDENCY_UNAVAILABLE";
        return "MVP_AUTH_TOKEN_INVALID";
    }

    // Private markers preserve the M2 Spring exception families; neither adds public API.
    private static final class ExpiredBearerException extends BadCredentialsException {
        private ExpiredBearerException() { super("Bearer credential expired"); }
    }

    private static final class AccountRejectedException extends AccountStatusException {
        private final String code;
        private AccountRejectedException(String code) {
            super("Bearer account rejected");
            this.code = code;
        }
    }
}
