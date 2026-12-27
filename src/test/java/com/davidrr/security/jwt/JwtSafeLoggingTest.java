package com.davidrr.security.jwt;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.*;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class JwtSafeLoggingTest {
    @ParameterizedTest
    @ValueSource(strings = {"malformed", "expired", "argument"})
    void legacyRejectionNeverLogsAnExternalExceptionMessageOrThrowable(String kind) throws Exception {
        String privateDetails = "PRIVATE_ACCESS_TOKEN PRIVATE_REFRESH PRIVATE_KEY PRIVATE_PASSWORD\r\nFORGED_EVENT";
        RuntimeException failure = switch (kind) {
            case "expired" -> new ExpiredJwtException(null, null, privateDetails);
            case "argument" -> new IllegalArgumentException(privateDetails);
            default -> new MalformedJwtException(privateDetails);
        };
        // Inject arbitrary parser diagnostics only at this unit boundary. Real parsers are exercised
        // by JwtAccountStateContractTest and the M3 HTTP acceptance composition.
        var parser = new JwtService() {
            @Override public String extractUsername(String token) { throw failure; }
        };
        var filter = new JwtAuthenticationFilter(parser, username -> {
            fail("Rejected JWT must not reach the provider"); return null;
        });
        var logger = (Logger) LoggerFactory.getLogger(JwtAuthenticationFilter.class);
        Level previous = logger.getLevel();
        var logs = new ListAppender<ILoggingEvent>();
        logs.start(); logger.addAppender(logs); logger.setLevel(Level.TRACE);
        try {
            SecurityContextHolder.getContext().setAuthentication(
                    UsernamePasswordAuthenticationToken.authenticated("previous", null, List.of()));
            var request = new MockHttpServletRequest("GET", "/protected");
            request.addHeader("Authorization", "Bearer PRIVATE_ACCESS_TOKEN");
            AtomicInteger calls = new AtomicInteger();
            filter.doFilter(request, new MockHttpServletResponse(), (r,s) -> {
                assertNull(SecurityContextHolder.getContext().getAuthentication());
                calls.incrementAndGet();
            });
            assertEquals(1, calls.get(), "Legacy chain continuation remains unchanged");
            assertNull(SecurityContextHolder.getContext().getAuthentication());
            assertEquals(1, logs.list.size());
            assertEquals("JWT_REJECTED", logs.list.get(0).getFormattedMessage());
            assertNull(logs.list.get(0).getThrowableProxy());
            assertNull(logs.list.get(0).getArgumentArray());
        } finally {
            logger.detachAppender(logs); logs.stop(); logger.setLevel(previous);
            SecurityContextHolder.clearContext();
        }
    }
}