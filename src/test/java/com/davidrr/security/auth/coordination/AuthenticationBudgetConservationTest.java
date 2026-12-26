package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.coordination.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import javax.tools.*;
import java.io.*;
import java.lang.invoke.MethodHandles;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import java.util.function.Consumer;
import static com.davidrr.security.auth.coordination.TransactionalLoginTest.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** T-02: cumulative deadline sensitivity within ONE real coordinator execution.
 * Synthetic authority only; no physical timeout or C29 certification. Variants exist only in RAM.
 */
class AuthenticationBudgetConservationTest {
    enum Operation { LOGIN, REFRESH }
    enum Variant { ORIGINAL, EQUIVALENT, RESET }
    private static final String TAG = "[T02-CUMULATIVE-DEADLINE]";
    private static final Path SOURCE = Path.of("src/main/java/com/davidrr/security/auth/coordination/DefaultTransactionalAuthentication.java");
    private static final Map<Variant, Class<?>> TYPES = new EnumMap<>(Variant.class);

    @ParameterizedTest @EnumSource(Operation.class)
    void functionalControl(Operation operation) throws Exception { functional(run(operation, Variant.ORIGINAL, 3)); }

    @ParameterizedTest @EnumSource(Operation.class)
    void cumulativeControl(Operation operation) throws Exception { cumulative(run(operation, Variant.ORIGINAL, 5)); }

    @ParameterizedTest @EnumSource(Operation.class)
    void renamedCopyIsEquivalent(Operation operation) throws Exception { equivalent(operation); }

    @ParameterizedTest @EnumSource(Operation.class)
    void internalResetIsReachedAndDetected(Operation operation) throws Exception {
        // Isolation and equivalence must pass before ANY mutant is evaluated, even when run alone.
        equivalent(operation);
        byte[] sourceBefore = Files.readAllBytes(SOURCE), classBefore = productionBytes();
        Report mutant = run(operation, Variant.RESET, 5);
        assertArrayEquals(sourceBefore, Files.readAllBytes(SOURCE));
        assertArrayEquals(classBefore, productionBytes());
        assertEquals(1, mutant.restarts, "[T02-REACHED] internal reset count");
        assertNotSame(mutant.oldBudget, mutant.newBudget, "[T02-REACHED] new budget identity");
        assertEquals(4_000_000_000L, mutant.beforeReset);
        assertEquals(10_000_000_000L, mutant.afterReset);
        assertEquals(5_000_000_000L, mutant.finalRemaining);
        // An infrastructure/capability/setup failure cannot qualify as a killed mutant.
        assertEquals(AuthenticationOutcome.Status.AUTHORIZED, mutant.status);
        assertEquals(AuthenticationOutcome.Reason.NONE, mutant.reason);
        assertTrue(mutant.credentials);
        assertEquals(1, mutant.commits); assertEquals(1, mutant.generates); assertEquals(1, mutant.signatures);
        assertEquals(operation == Operation.REFRESH ? 1 : 0, mutant.consumes);
        assertNotEquals(mutant.before, mutant.after);
        var detected = assertThrows(AssertionError.class, () -> cumulative(mutant));
        assertTrue(detected.getMessage().startsWith(TAG), detected::getMessage);
        System.out.println("T02 DETECTED " + operation + " " + detected.getMessage());
    }

    private static void equivalent(Operation operation) throws Exception {
        byte[] sourceBefore = Files.readAllBytes(SOURCE);
        byte[] classBefore = productionBytes();
        for (int pool : new int[] {3, 5}) {
            Report original = run(operation, Variant.ORIGINAL, pool);
            Report copy = run(operation, Variant.EQUIVALENT, pool);
            if (pool == 3) { functional(original); functional(copy); }
            else { cumulative(original); cumulative(copy); }
            assertEquals(original.behavior(), copy.behavior(), "[T02-ISOLATION] renamed copy differs");
            assertEquals(0, copy.restarts);
            assertSame(copy.oldBudget, copy.newBudget);
        }
        assertArrayEquals(sourceBefore, Files.readAllBytes(SOURCE), "[T02-ISOLATION] production source changed");
        assertArrayEquals(classBefore, productionBytes(), "[T02-ISOLATION] production class changed");
        assertSame(DefaultTransactionalAuthentication.class,
                Class.forName(DefaultTransactionalAuthentication.class.getName()));
        System.out.println("T02 ISOLATION " + operation + " source.sha256=" + sha(sourceBefore)
                + " class.sha256=" + sha(classBefore) + " equivalent=true productionIntact=true");
    }

    private static byte[] productionBytes() throws IOException {
        try (var in = DefaultTransactionalAuthentication.class.getResourceAsStream("DefaultTransactionalAuthentication.class")) {
            assertNotNull(in); return in.readAllBytes();
        }
    }
    private static String sha(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void functional(Report r) {
        assertEquals(9_000_000_000L, r.elapsed);
        assertEquals(AuthenticationOutcome.Status.AUTHORIZED, r.status);
        assertEquals(AuthenticationOutcome.Reason.NONE, r.reason);
        assertTrue(r.credentials); assertSame(r.oldBudget, r.newBudget);
        assertEquals(1_000_000_000L, r.finalRemaining);
        assertEquals(1, r.commits); assertEquals(1, r.generates); assertEquals(1, r.signatures);
        assertEquals(r.operation == Operation.REFRESH ? 1 : 0, r.consumes);
        assertNotEquals(r.before, r.after);
    }

    /** Same oracle for original, equivalent copy and reached mutant; only this call is caught. */
    private static void cumulative(Report r) {
        assertEquals(11_000_000_000L, r.elapsed, "[T02-SCHEDULE] original timeout must be exceeded");
        assertTrue(r.status == AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT
                && r.reason == AuthenticationOutcome.Reason.BUDGET_EXHAUSTED && !r.credentials
                && r.commits == 0 && r.generates == 0 && r.signatures == 0 && r.consumes == 0
                && r.publications == 0 && r.earlyPublications == 0 && r.before.equals(r.after),
                TAG + " " + r.operation + " elapsedNs=" + r.elapsed + " timeoutNs=10000000000"
                        + " expected=FAILED_BEFORE_COMMIT/BUDGET_EXHAUSTED/no-effects actual="
                        + r.status + "/" + r.reason + " commits=" + r.commits);
    }

    private static final class Audit {
        AuthOperationBudget oldBudget, newBudget;
        long start, beforeReset, afterReset, finalRemaining;
        int coordinator, verifier, lookup, units, callbacks, pre, pool, checkpoints;
        final List<String> timeline = new ArrayList<>();
    }
    private record Report(Operation operation, long id, long elapsed, AuthenticationOutcome.Status status,
            AuthenticationOutcome.Reason reason, boolean credentials, Observation before, Observation after,
            int commits, int generates, int signatures, int consumes, int publications, int earlyPublications,
            int restarts, AuthOperationBudget oldBudget, AuthOperationBudget newBudget,
            long beforeReset, long afterReset, long finalRemaining) {
        List<Object> behavior() {
            return List.of(operation, id, elapsed, status, reason, credentials, before, after, commits,
                    generates, signatures, consumes, publications, earlyPublications, restarts,
                    oldBudget == newBudget, beforeReset, afterReset, finalRemaining);
        }
    }

    private static long remaining(AuthOperationBudget budget) {
        try { return budget.remaining().toNanos(); }
        catch (AuthTransitionException failure) {
            if (failure.failure() != AuthTransitionFailure.BUDGET_EXHAUSTED) throw failure;
            return 0;
        }
    }
    private static String identity(AuthOperationBudget budget) {
        return budget.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(budget));
    }

    private static Report run(Operation operation, Variant variant, int poolSeconds) throws Exception {
        try (var f = fixtureA()) {
            char[] presented = null;
            try {
                // Refresh preparation uses the original engine, before installing ANY audited ports.
                if (operation == Operation.REFRESH) {
                    wire(f);
                    try (var pair = f.login(f.good()).credentials().orElseThrow()) { presented = pair.refreshToken(); }
                }
                var before = f.observe(); var counts = f.counts(); int operations = f.operationObservations().size();
                Audit a = new Audit(); a.start = f.nanos().getAsLong();
                var verifier = f.verifier();
                f.verifier = (credentials, budget) -> {
                    a.verifier++; captureInitial(a, budget, f.nanos().getAsLong());
                    var attempt = verifier.verify(credentials, budget);
                    advancePre(f, a, budget); return attempt;
                };
                var store = f.store();
                f.store = proxy(AtomicRefreshSessionStore.class, (p, method, args) -> {
                    if (!method.getName().equals("locateOwner")) return call(store, method, args);
                    a.lookup++; var budget = (AuthOperationBudget) args[1];
                    captureInitial(a, budget, f.nanos().getAsLong());
                    var owner = call(store, method, args); advancePre(f, a, budget); return owner;
                });
                var rawUnits = f.units();
                AuthUnitOfWork units = new AuthUnitOfWork() {
                    @Override public <T> T committed(AuthOperationBudget budget, java.util.function.Function<AuthTransaction, T> callback) {
                        a.units++;
                        if (variant == Variant.ORIGINAL) checkpoint(a, a.oldBudget, budget);
                        assertSame(a.newBudget, budget, "[T02-IDENTITY] UoW budget");
                        return rawUnits.committed(budget, tx -> {
                            a.callbacks++;
                            assertSame(budget, tx.budget(), "[T02-IDENTITY] real transaction budget");
                            return callback.apply(tx);
                        });
                    }
                };
                f.hook(point -> {
                    long prior = f.nanos().getAsLong();
                    if (point == Boundary.POOL) { a.pool++; f.advance(Duration.ofSeconds(poolSeconds)); }
                    a.timeline.add(point + "@" + f.nanos().getAsLong() + " consumedNs="
                            + (f.nanos().getAsLong() - prior) + " remainingNs=" + remaining(a.newBudget));
                });
                TransactionalAuthentication<LocalCredential> engine;
                Object instance = null; Class<?> type = null;
                if (variant == Variant.ORIGINAL) {
                    engine = new DefaultTransactionalAuthentication<>(f.policy(), f.verifier(), units, f.accounts(), f.binding(),
                            f.store(), f.bounded(), f.revisions(), f.issuer(), f.secrets(), f.evidence(), f.observer(), f.clock(), f.nanos());
                } else {
                    type = compile(variant);
                    instance = type.getConstructors()[0].newInstance(f.policy(), f.verifier(), units, f.accounts(), f.binding(),
                            f.store(), f.bounded(), f.revisions(), f.issuer(), f.secrets(), f.evidence(), f.observer(), f.clock(), f.nanos());
                    type.getField("audit").set(instance, (Consumer<AuthOperationBudget[]>) budgets -> checkpoint(a, budgets[0], budgets[1]));
                    @SuppressWarnings("unchecked") var cast = (TransactionalAuthentication<LocalCredential>) instance;
                    engine = cast;
                }
                f.driver(credentials -> { a.coordinator++; return engine.login(credentials); });
                f.refreshDriver(value -> { a.coordinator++; return engine.refresh(value); });
                AuthenticationOutcome result = operation == Operation.LOGIN ? f.login(f.good()) : f.refresh(presented);
                // Close every synthetic pair, including the adversarial one, without publication.
                boolean credentials = result.credentials().isPresent();
                result.credentials().ifPresent(AuthorizedCredentials::close);
                a.finalRemaining = remaining(a.newBudget);
                int restarts = type == null ? 0 : type.getField("restarts").getInt(instance);
                if (type != null) assertEquals(1, type.getField("entries").getInt(instance), "[T02-EXECUTION] real execute entries");
                assertEquals(1, a.coordinator); assertEquals(1, a.units); assertEquals(1, a.callbacks);
                assertEquals(1, a.pre); assertEquals(1, a.pool); assertEquals(1, a.checkpoints);
                assertEquals(operation == Operation.LOGIN ? 1 : 0, a.verifier);
                assertEquals(operation == Operation.REFRESH ? 1 : 0, a.lookup);
                assertEquals(operations + 1, f.operationObservations().size(), "[T02-EXECUTION] no retry");
                var log = f.operationObservations().get(operations); var afterCounts = f.counts();
                assertEquals(1, log.callbacks()); assertEquals(1, afterCounts.callbacks() - counts.callbacks());
                assertEquals(0, afterCounts.publications() - counts.publications());
                assertEquals(0, afterCounts.earlyPublications() - counts.earlyPublications());
                assertEquals(4_000_000_000L, a.beforeReset);
                assertEquals(variant == Variant.RESET ? 10_000_000_000L : 4_000_000_000L, a.afterReset);
                assertEquals(variant == Variant.RESET ? 1 : 0, restarts);
                if (variant != Variant.RESET) assertSame(a.oldBudget, a.newBudget);
                Report report = new Report(operation, log.id(), f.nanos().getAsLong() - a.start, result.status(), result.reason(),
                        credentials, before, f.observe(), afterCounts.commits() - counts.commits(),
                        afterCounts.generates() - counts.generates(), afterCounts.signatures() - counts.signatures(),
                        log.consumes(), afterCounts.publications() - counts.publications(),
                        afterCounts.earlyPublications() - counts.earlyPublications(), restarts, a.oldBudget, a.newBudget,
                        a.beforeReset, a.afterReset, a.finalRemaining);
                System.out.println("T02 " + variant + " " + operation + " poolSeconds=" + poolSeconds + " id=" + log.id()
                        + " coordinator=" + a.coordinator + " verifier=" + a.verifier + " lookup=" + a.lookup
                        + " UoW=" + a.units + " callbacks=" + a.callbacks + " initialNs=" + a.start
                        + " old=" + identity(a.oldBudget) + " new=" + identity(a.newBudget)
                        + " beforeResetNs=" + a.beforeReset + " afterResetNs=" + a.afterReset
                        + " oldFinalNs=" + remaining(a.oldBudget) + " finalNs=" + a.finalRemaining
                        + " resetHits=" + restarts + " report=" + report.behavior() + " boundaries=" + a.timeline);
                return report;
            } finally { if (presented != null) Arrays.fill(presented, '\0'); }
        }
    }

    private static void captureInitial(Audit a, AuthOperationBudget budget, long now) {
        assertNull(a.oldBudget); a.oldBudget = budget; a.newBudget = budget;
        assertEquals(a.start, now); assertEquals(10_000_000_000L, remaining(budget));
        a.timeline.add("PRE_ENTRY@" + now + " remainingNs=" + remaining(budget));
    }
    private static void advancePre(ReferenceCoordinatorFixture<?> f, Audit a, AuthOperationBudget budget) {
        a.pre++; f.advance(Duration.ofSeconds(6));
        a.timeline.add("PRE_EXIT@" + f.nanos().getAsLong() + " consumedNs=6000000000 remainingNs=" + remaining(budget));
    }
    private static void checkpoint(Audit a, AuthOperationBudget previous, AuthOperationBudget next) {
        a.checkpoints++; assertSame(a.oldBudget, previous);
        a.beforeReset = remaining(previous); a.afterReset = remaining(next); a.newBudget = next;
    }

    private static String replaceOne(String source, String old, String replacement) {
        int at = source.indexOf(old);
        assertTrue(at >= 0 && source.indexOf(old, at + old.length()) < 0, "[T02-SOURCE] exact unique site: " + old);
        return source.substring(0, at) + replacement + source.substring(at + old.length());
    }

    private static synchronized Class<?> compile(Variant variant) throws Exception {
        if (TYPES.containsKey(variant)) return TYPES.get(variant);
        assertNotEquals(Variant.ORIGINAL, variant);
        // A failed definition cannot be rolled back in the application loader. Never reuse its names.
        String name = "T02Authentication" + variant.name() + "_" + UUID.randomUUID().toString().replace("-", "");
        String prefix = "com.davidrr.security.auth.coordination." + name;
        String source = Files.readString(SOURCE, StandardCharsets.UTF_8);
        source = replaceOne(source, "public final class DefaultTransactionalAuthentication<C>", "public final class " + name + "<C>");
        source = replaceOne(source, "public DefaultTransactionalAuthentication(AuthenticationPolicy policy,", "public " + name + "(AuthenticationPolicy policy,");
        source = replaceOne(source, "    private final AuthenticationPolicy policy;", """
                    public int entries, restarts;
                    public java.util.function.Consumer<AuthOperationBudget[]> audit = budgets -> {};
                    private final AuthenticationPolicy policy;""");
        source = replaceOne(source, "        Operation op = new Operation(new Timing(nanos));", "        entries++;\n        Operation op = new Operation(new Timing(nanos));");
        String site = "            time(op); op.budget.requireRemaining();\n            Transition transition;";
        String probe = "            AuthOperationBudget previous = op.budget;\n"
                + (variant == Variant.RESET ? "            op.budget = new MonotonicAuthBudget(policy.operationTimeout(), op.timing); restarts++;\n" : "")
                + "            audit.accept(new AuthOperationBudget[] {previous, op.budget});\n";
        // Normalize line endings only; the anchor must occur exactly once in the actual source.
        source = source.replace("\r\n", "\n");
        source = replaceOne(source, site, "            time(op); op.budget.requireRemaining();\n" + probe + "            Transition transition;");
        assertFalse(source.contains("DefaultTransactionalAuthentication"), "[T02-ISOLATION] original binary name remains");
        var compiler = ToolProvider.getSystemJavaCompiler(); assertNotNull(compiler, "[T02-INFRA] full JDK required");
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        Map<String, ByteArrayOutputStream> compiled = new TreeMap<>();
        try (var standard = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8);
             var manager = new ForwardingJavaFileManager<StandardJavaFileManager>(standard) {
                 @Override public JavaFileObject getJavaFileForOutput(Location location, String className, JavaFileObject.Kind kind, FileObject sibling) {
                     assertEquals(JavaFileObject.Kind.CLASS, kind, "[T02-ISOLATION] non-class output");
                     assertTrue(className.equals(prefix) || className.startsWith(prefix + "$"), "[T02-ISOLATION] unexpected output " + className);
                     var bytes = new ByteArrayOutputStream();
                     assertNull(compiled.putIfAbsent(className, bytes), "[T02-ISOLATION] duplicate class " + className);
                     return new SimpleJavaFileObject(URI.create("memory:///" + className.replace('.', '/') + kind.extension), kind) {
                         private boolean opened;
                         @Override public OutputStream openOutputStream() {
                             assertFalse(opened, "[T02-ISOLATION] repeated output " + className);
                             opened = true;
                             return bytes;
                         }
                     };
                 }
             }) {
            final String content = source;
            var input = new SimpleJavaFileObject(URI.create("string:///" + prefix.replace('.', '/') + ".java"), JavaFileObject.Kind.SOURCE) {
                @Override public CharSequence getCharContent(boolean ignore) { return content; }
            };
            assertTrue(compiler.getTask(null, manager, diagnostics,
                    List.of("--release", "17", "-proc:none", "-implicit:none", "-classpath", System.getProperty("java.class.path")),
                    null, List.of(input)).call(), () -> "[T02-INFRA] compilation " + diagnostics.getDiagnostics());
        }
        // Audited dependencies of this source: Transition precedes its two implementations;
        // Timing and PendingTransition precede Operation. LocalFailure must exist before the
        // outer class is verified. $1 is javac 17's enum-switch helper, not a source-level class.
        // NestHost and PermittedSubclasses metadata do not require defining the outer class first.
        List<String> order = List.of("$Transition", "$LocalFailure", "$Timing", "$PendingTransition",
                "$Denial", "$Views", "$Operation", "$1", "").stream().map(prefix::concat).toList();
        assertEquals(new TreeSet<>(order), compiled.keySet(), "[T02-ISOLATION] generated class inventory changed");
        Map<String, byte[]> definitions = new LinkedHashMap<>();
        for (String binaryName : order) {
            byte[] bytes = compiled.get(binaryName).toByteArray();
            assertTrue(bytes.length > 0, "[T02-ISOLATION] empty class " + binaryName);
            definitions.put(binaryName, bytes);
        }
        var lookup = MethodHandles.privateLookupIn(DefaultTransactionalAuthentication.class, MethodHandles.lookup());
        Map<String, Class<?>> loaded = new LinkedHashMap<>();
        for (var entry : definitions.entrySet()) {
            Class<?> defined = lookup.defineClass(entry.getValue());
            assertEquals(entry.getKey(), defined.getName());
            assertSame(DefaultTransactionalAuthentication.class.getClassLoader(), defined.getClassLoader());
            assertSame(DefaultTransactionalAuthentication.class.getModule(), defined.getModule());
            loaded.put(entry.getKey(), defined);
        }
        Class<?> result = loaded.get(prefix);
        assertNotNull(result); assertNotSame(DefaultTransactionalAuthentication.class, result);
        assertTrue(TransactionalAuthentication.class.isAssignableFrom(result), "[T02-ISOLATION] shared contract");
        for (Class<?> defined : loaded.values()) {
            assertSame(result, defined.getNestHost(), "[T02-ISOLATION] generated nest");
            assertSame(defined, Class.forName(defined.getName(), false, result.getClassLoader()));
            defined.getDeclaredConstructors();
            defined.getDeclaredMethods();
        }
        Class<?> transition = loaded.get(prefix + "$Transition");
        assertTrue(transition.isSealed(), "[T02-ISOLATION] sealed transition");
        assertEquals(Set.of(loaded.get(prefix + "$PendingTransition"), loaded.get(prefix + "$Denial")),
                Set.of(transition.getPermittedSubclasses()), "[T02-ISOLATION] permitted transitions");
        // Publish only after every generated class and its linkage checks have succeeded.
        TYPES.put(variant, result);
        System.out.println("T02 COMPILED " + variant + " names=" + loaded.keySet() + " transformedSource.sha256="
                + sha(source.getBytes(StandardCharsets.UTF_8)) + " reset=" + (variant == Variant.RESET));
        return result;
    }
}
