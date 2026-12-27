package com.davidrr.security.compat;

import org.junit.jupiter.api.Test;

import java.io.File;
import java.lang.invoke.MethodType;
import java.lang.reflect.*;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.jar.JarFile;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** One extractor for the pinned reference, JUnit check and standalone ABI verifier. */
public class PublicApiContractTest {
    private static final String HASH = "8d42c42359160d48dd79b6d1f5b042dd8a7b3d9e37ac5a1ab6ed3a2d9f3f4e22";
    private static final String PREFIX = "com/davidrr/security/";
    private static final Set<String> APPROVED_NEW_TYPES = Stream.concat(
            Stream.of("SecurityIdentity", "SecurityRevision", "AdmissionState", "AccountSecuritySnapshot", "AccountSecurityPort",
                    "AccountSecurityPolicy", "TokenAccountClaims", "SecurityValidationFailure", "SecurityValidationException", "AccountSecurityGate")
                    .map(n -> "com.davidrr.security.account." + n),
            Stream.of("JwtReadLimits", "JwtVerificationPolicy", "TrustedJwtKeySource", "VerifiedJwtClaims", "JwtClaimsCodec",
                    "StrictIdentityClaimsCodec", "JwtCryptographicVerifier", "VerifiedAccessIdentity", "AuthoritativeAccessTokenVerifier")
                    .map(n -> "com.davidrr.security.jwt.authoritative." + n)).collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static final String IDENTIFIER = "\\p{javaJavaIdentifierStart}\\p{javaJavaIdentifierPart}*";
    private static final Set<String> APPROVED_BEARER_TYPES = Stream.of("MappedAccessPrincipal", "AccessPrincipalMapper",
            "AccountAccessAuthenticationToken", "AccountAccessAuthenticationProvider", "AuthoritativeAuthenticationServiceException",
            "AuthoritativeErrorCodes", "AccountAuthenticationFailureHandler", "AuthoritativeBearerFilter", "AuthoritativeBearerComposition")
            .map(n -> "com.davidrr.security.spring.account." + n).collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static final Set<String> APPROVED_TRANSACTION_TYPES = Stream.of(
            "AuthOperationBudget", "AuthTransaction", "AuthUnitOfWork", "AccountIssueLease", "AccountIssueStatePort",
            "CredentialIssueProof", "CredentialIssueBinding", "AccountInvalidationCause", "AccountRevisionWriter",
            "SessionId", "RefreshDigest", "RefreshOwner", "RefreshTokenState", "SessionCloseReason", "RefreshTokenView",
            "NewRefreshSession", "RotationCommand", "ConsumeResult", "AtomicRefreshSessionStore", "AuthTransitionFailure",
            "AuthTransitionException", "AuthStateRejectedException")
            .map(n -> "com.davidrr.security.auth.transaction." + n).collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static final String TYPE_NAME = IDENTIFIER + "(?:\\." + IDENTIFIER + ")*";
    private static final Set<String> APPROVED_ISSUANCE_TYPES = Stream.of("AccessTokenIssuer", "StrictAccessTokenIssuer",
            "AccessTokenIssuePolicy", "PreparedAccessToken", "AccessSigningKeySource", "SigningMaterial",
            "AccessTokenIssueFailure", "AccessTokenIssueException")
            .map(n -> "com.davidrr.security.jwt.issuance." + n).collect(java.util.stream.Collectors.toUnmodifiableSet());
    // Cumulative E04C through III: complete facade, no public budget/classifier helper.
    private static final Set<String> APPROVED_COORDINATION_TYPES = Stream.concat(
            Stream.of("DefaultTransactionalAuthentication", "TransactionalAuthentication", "LoginCredentialVerifier", "LoginCredentialVerifier$Attempt",
                    "AuthenticationPolicy", "AuthenticationPolicy$ReplayPolicy", "RefreshSecrets", "RefreshSecrets$Secret",
                    "SecureRandomRefreshSecrets", "AuthenticationEvidence", "AuthenticationEvidence$Event",
                    "AuthenticationObserver", "AuthenticationOutcome", "AuthenticationOutcome$Status",
                    "AuthenticationOutcome$Reason", "AuthorizedCredentials")
                    .map(n -> "com.davidrr.security.auth.coordination." + n),
            Stream.of("SessionLifetimeView", "BoundedRefreshSessionStore")
                    .map(n -> "com.davidrr.security.auth.transaction.extension." + n))
            .collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static final Set<String> APPROVED_V2_TYPES = Set.of(
            "com.davidrr.security.jwt.authoritative.AccessV2VerificationPolicy",
            "com.davidrr.security.jwt.authoritative.AccessV2CryptographicVerifier",
            "com.davidrr.security.jwt.authoritative.StrictAccessV2IdentityClaimsCodec",
            "com.davidrr.security.jwt.authoritative.AuthoritativeAccessV2TokenVerifier",
            "com.davidrr.security.jwt.issuance.AccessV2TokenIssuePolicy",
            "com.davidrr.security.jwt.issuance.StrictAccessV2TokenIssuer");
    private static final java.util.regex.Pattern TYPE_HEADER = java.util.regex.Pattern.compile(
            "^(?:(?:public|protected|abstract|final|static|strictfp)\\s+)*"
                    + "(?:class|interface|enum|record|@interface)\\s+(" + TYPE_NAME + ")"
                    + "(?:\\s+extends\\s+" + TYPE_NAME + "(?:,\\s*" + TYPE_NAME + ")*)?"
                    + "(?:\\s+implements\\s+" + TYPE_NAME + "(?:,\\s*" + TYPE_NAME + ")*)?$");

    @Test
    void declaredTypeOwnsHeaderAndMembersWhenImplementingPublicInterface() {
        String contract = "com.davidrr.security.auth.service.AuthService";
        String implementation = "com.davidrr.security.auth.service.impl.AuthServiceImpl";
        String output = "public interface " + contract + " {\n"
                + "  public abstract void logout(java.lang.String);\n    descriptor: (Ljava/lang/String;)V\n}\n"
                + "public class " + implementation + " implements " + contract + " {\n"
                + "  public " + implementation + "();\n    descriptor: ()V\n"
                + "  public void logout(java.lang.String);\n    descriptor: (Ljava/lang/String;)V\n}\n";
        SortedSet<String> parsed = parseJavap(output, Set.of(contract, implementation));
        assertEquals(new TreeSet<>(Set.of(
                contract + " | JAVAP public interface " + contract,
                contract + " | JAVAP public abstract void logout(java.lang.String); | descriptor: (Ljava/lang/String;)V",
                implementation + " | JAVAP public class " + implementation + " implements " + contract,
                implementation + " | JAVAP public " + implementation + "(); | descriptor: ()V",
                implementation + " | JAVAP public void logout(java.lang.String); | descriptor: (Ljava/lang/String;)V")),
                parsed);
        Set<String> reflected = Set.of(
                contract + " | METHOD logout (Ljava/lang/String;)V modifiers=1025",
                implementation + " | CTOR ()V modifiers=1",
                implementation + " | METHOD logout (Ljava/lang/String;)V modifiers=1");
        verifyMemberOwners(parsed, reflected);
        SortedSet<String> wrongOwner = new TreeSet<>();
        parsed.forEach(line -> wrongOwner.add(line.replace(implementation + " |", contract + " |")));
        assertThrows(IllegalStateException.class, () -> verifyMemberOwners(wrongOwner, reflected));
    }

    @Test
    void resolvesGenericAndNestedDeclaredTypesIndependentlyOfMentionedTypes() {
        Set<String> types = Set.of("fixture.Implementation", "fixture.Contract", "fixture.Base", "fixture.Outer$Nested");
        assertEquals("fixture.Implementation", declaredOwner(
                "public class fixture.Implementation<T extends fixture.Contract> extends fixture.Base<fixture.Contract> implements fixture.Contract", types));
        assertEquals("fixture.Outer$Nested", declaredOwner(
                "public static class fixture.Outer$Nested<T extends fixture.Base<fixture.Contract>> implements fixture.Contract", types));
        assertEquals("fixture.Contract", declaredOwner("public interface fixture.Contract<T> extends fixture.Base<T>", types));
    }

    @Test
    void rejectsUnknownAmbiguousAndMalformedHeaders() {
        Set<String> types = Set.of("fixture.Known", "fixture.Other");
        for (String header : List.of(
                "public class fixture.Unknown implements fixture.Known",
                "public class fixture.Known class fixture.Other",
                "public class fixture.Known<T extends fixture.Other",
                "public class fixture.Known> implements fixture.Other",
                "public class fixture.Known implements",
                "public fixture.Known")) {
            assertThrows(IllegalStateException.class, () -> declaredOwner(header, types), header);
        }
    }

    @Test
    void rejectsDuplicateMissingAndUnscopedJavapBlocks() {
        String block = "public class fixture.Known {\n}\n";
        assertThrows(IllegalStateException.class, () -> parseJavap(block + block, Set.of("fixture.Known")));
        assertThrows(IllegalStateException.class, () -> parseJavap(block, Set.of("fixture.Known", "fixture.Other")));
        assertThrows(IllegalStateException.class, () -> parseJavap("  public void run();\n    descriptor: ()V\n", Set.of("fixture.Known")));
        assertThrows(IllegalStateException.class, () -> parseJavap("public class fixture.Known {\n  public void run();\n}\n", Set.of("fixture.Known")));
        assertThrows(IllegalStateException.class, () -> parseJavap("public class fixture.Known {\n", Set.of("fixture.Known")));
    }

    @Test
    void completePublicAndProtectedSurfaceMatchesOriginal040() throws Exception {
        requireJava17();
        Path candidate = Path.of(System.getProperty("basedir", "."), "target", "classes").toRealPath();
        Path loadedOrigin = Path.of(Class.forName("com.davidrr.security.auth.service.AuthService")
                .getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath();
        if (!candidate.equals(loadedOrigin)) throw new AssertionError("JUnit must load candidate classes");
        String reference;
        try (var input = getClass().getResourceAsStream("/compat/security-core-0.4.0-public-api.txt")) {
            if (input == null) throw new AssertionError("Missing original API manifest");
            reference = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        String additions;
        try (var input = getClass().getResourceAsStream("/compat/sec001-03-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed additions inventory");
            additions = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        String bearerAdditions;
        try (var input = getClass().getResourceAsStream("/compat/sec001-03b-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed bearer additions inventory");
            bearerAdditions = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        String transactionAdditions = transactionInventory();
        compareM2Additive(reference, additions, bearerAdditions, transactionAdditions, issuanceInventory(), coordinationInventory(), v2Inventory(), lifecycleInventory(), logoutInventory(), catalogInventory(), m2Inventory(),
                snapshot(candidate, externalClasspath()), "candidate");
    }

    /** snapshot prints only a hash-pinned baseline; verify never rewrites expectations. */
    public static void main(String[] args) throws Exception {
        requireJava17();
        if (args.length == 3 && args[0].equals("snapshot")) {
            verifyHash(Path.of(args[1]));
            System.out.print(snapshot(Path.of(args[1]), args[2]));
            verifyHash(Path.of(args[1]));
        } else if ((args.length >= 5 && args.length <= 15) && args[0].equals("verify")) {
            Path baseline = Path.of(args[1]);
            verifyHash(baseline);
            String expected = Files.readString(Path.of(args[4]), StandardCharsets.UTF_8);
            compare(expected, snapshot(baseline, args[3]), "original baseline");
            String candidate = snapshot(Path.of(args[2]), args[3]);
            if (args.length == 15) compareM2Additive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[10]), StandardCharsets.UTF_8), Files.readString(Path.of(args[11]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[12]), StandardCharsets.UTF_8), Files.readString(Path.of(args[13]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[14]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 14) compareCatalogAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[10]), StandardCharsets.UTF_8), Files.readString(Path.of(args[11]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[12]), StandardCharsets.UTF_8), Files.readString(Path.of(args[13]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 13) compareLogoutAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[10]), StandardCharsets.UTF_8), Files.readString(Path.of(args[11]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[12]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 12) compareLifecycleAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[10]), StandardCharsets.UTF_8), Files.readString(Path.of(args[11]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 11) compareV2Additive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[10]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 10) compareCoordinationAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), Files.readString(Path.of(args[9]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 9) compareIssuanceAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[8]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 8) compareTransactionAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), Files.readString(Path.of(args[7]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 7) compareBearerAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8),
                    Files.readString(Path.of(args[6]), StandardCharsets.UTF_8), candidate, "candidate");
            else if (args.length == 6) compareAdditive(expected, Files.readString(Path.of(args[5]), StandardCharsets.UTF_8), candidate, "candidate");
            else compare(expected, candidate, "candidate");
            verifyHash(baseline);
            System.out.println("API/ABI PASS: original hash verified; legacy surface preserved; additions explicitly checked");
        } else {
            throw new IllegalArgumentException("Expected snapshot baseline dependencies OR verify baseline candidate dependencies manifest [additions [bearer [transaction [issuance [coordination [access-v2 [lifecycle [logout [catalog [m2]]]]]]]]]]");
        }
    }

    private static void requireJava17() {
        if (Runtime.version().feature() != 17) throw new IllegalStateException("JDK 17 required");
    }

    private static void verifyHash(Path baseline) throws Exception {
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(baseline)));
        if (!HASH.equals(actual)) throw new IllegalStateException("Original baseline SHA-256 mismatch");
    }

    private static String externalClasspath() {
        return String.join(File.pathSeparator, Arrays.stream(System.getProperty("java.class.path").split(File.pathSeparator))
                .filter(p -> p.endsWith(".jar")).toList());
    }

    private static boolean exported(int modifiers) {
        return Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers);
    }

    private static String snapshot(Path artifact, String dependencies) throws Exception {
        artifact = artifact.toRealPath();
        List<String> names;
        if (Files.isDirectory(artifact)) {
            try (Stream<Path> files = Files.walk(artifact.resolve(PREFIX))) {
                Path root = artifact;
                names = files.filter(p -> p.toString().endsWith(".class"))
                        .map(p -> root.relativize(p).toString().replace('\\', '/')).sorted().toList();
            }
        } else {
            try (JarFile jar = new JarFile(artifact.toFile())) {
                names = jar.stream().map(e -> e.getName())
                        .filter(n -> n.startsWith(PREFIX) && n.endsWith(".class")).sorted().toList();
            }
        }
        if (names.isEmpty()) throw new IllegalStateException("No Security Core classes found");
        List<URL> urls = new ArrayList<>();
        urls.add(artifact.toUri().toURL());
        for (String entry : dependencies.split(File.pathSeparator)) {
            if (!entry.isBlank()) urls.add(Path.of(entry).toUri().toURL());
        }
        SortedSet<String> lines = new TreeSet<>();
        List<String> publicNames = new ArrayList<>();
        // Platform parent prevents the verifier's own candidate classes leaking into the reference.
        try (URLClassLoader loader = new URLClassLoader(urls.toArray(URL[]::new), ClassLoader.getPlatformClassLoader())) {
            for (String entry : names) {
                String name = entry.substring(0, entry.length() - 6).replace('/', '.');
                Class<?> type = Class.forName(name, false, loader);
                if (!Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toRealPath().equals(artifact)) {
                    throw new IllegalStateException("Mixed Security Core origins: " + name);
                }
                if (!exported(type.getModifiers())) continue;
                publicNames.add(name);
                lines.add(name + " | CLASS modifiers=" + type.getModifiers());
                for (Field field : type.getDeclaredFields()) {
                    if (exported(field.getModifiers())) lines.add(name + " | FIELD " + field.getName()
                            + " " + field.getType().descriptorString() + " modifiers=" + field.getModifiers());
                }
                for (Constructor<?> ctor : type.getDeclaredConstructors()) {
                    if (exported(ctor.getModifiers())) lines.add(name + " | CTOR "
                            + MethodType.methodType(void.class, ctor.getParameterTypes()).descriptorString()
                            + " modifiers=" + ctor.getModifiers());
                }
                for (Method method : type.getDeclaredMethods()) {
                    if (exported(method.getModifiers())) lines.add(name + " | METHOD " + method.getName() + " "
                            + MethodType.methodType(method.getReturnType(), method.getParameterTypes()).descriptorString()
                            + " modifiers=" + method.getModifiers());
                }
                if (type.isRecord()) {
                    int index = 0;
                    for (RecordComponent component : type.getRecordComponents()) lines.add(name + " | RECORD "
                            + index++ + " " + component.getName() + " " + component.getGenericType().getTypeName());
                }
                if (type.isEnum()) lines.add(name + " | ENUM_ORDER " + Arrays.toString(Arrays.stream(type.getEnumConstants())
                        .map(value -> ((Enum<?>) value).name()).toArray(String[]::new)));
            }
        }
        // javap adds generic signatures, throws clauses, superclasses/interfaces and constant values.
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "javap").toString(),
                "-J-Dfile.encoding=UTF-8", "-protected", "-s", "-constants", "-classpath", artifact + File.pathSeparator + dependencies));
        command.addAll(publicNames);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (process.waitFor() != 0) throw new IllegalStateException("javap failed extracting exported API");
        SortedSet<String> parsed = parseJavap(output, Set.copyOf(publicNames));
        verifyMemberOwners(parsed, lines);
        lines.addAll(parsed);
        return "# Security Core 0.4.0 original public/protected API; JDK 17\n# SHA-256 " + HASH
                + "\n# Generated only from verified original JAR. Sorted declarations; no private members.\n"
                + String.join("\n", lines) + "\n";
    }

    private static String declaredOwner(String header, Set<String> publicNames) {
        // Remove balanced type arguments before parsing the complete declaration grammar.
        // The owner is ONLY the name immediately following class/interface, never a referenced type.
        StringBuilder erased = new StringBuilder();
        int depth = 0;
        for (char ch : header.toCharArray()) {
            if (ch == '<') depth++;
            else if (ch == '>') {
                if (--depth < 0) throw new IllegalStateException("Unbalanced javap type arguments");
            } else if (depth == 0) erased.append(ch);
        }
        if (depth != 0) throw new IllegalStateException("Unbalanced javap type arguments");
        var match = TYPE_HEADER.matcher(erased.toString());
        if (!match.matches()) throw new IllegalStateException("Malformed or ambiguous javap header");
        String owner = match.group(1);
        if (!publicNames.contains(owner)) throw new IllegalStateException("Unknown declared javap type: " + owner);
        return owner;
    }

    private static SortedSet<String> parseJavap(String output, Set<String> publicNames) {
        SortedSet<String> lines = new TreeSet<>();
        Set<String> seen = new HashSet<>();
        String owner = null;
        String declaration = null;
        for (String raw : output.split("\\R")) {
            // Preserve whitespace inside String constant literals: it is part of their value.
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("Compiled from ")) continue;
            if (line.equals("}")) {
                if (owner == null || declaration != null) throw new IllegalStateException("Incomplete javap block");
                owner = null;
                continue;
            }
            if (!raw.startsWith(" ") && line.endsWith("{")) {
                if (owner != null || declaration != null) throw new IllegalStateException("Overlapping javap blocks");
                String header = line.substring(0, line.length() - 1).trim();
                owner = declaredOwner(header, publicNames);
                if (!seen.add(owner)) throw new IllegalStateException("Duplicate javap header: " + owner);
                lines.add(owner + " | JAVAP " + header);
            } else if (line.startsWith("descriptor:")) {
                if (owner == null || declaration == null) throw new IllegalStateException("Unpaired JVM descriptor");
                lines.add(owner + " | JAVAP " + declaration + " | " + line);
                declaration = null;
            } else if (line.endsWith(";")) {
                if (owner == null || declaration != null) throw new IllegalStateException("Unscoped declaration or missing JVM descriptor");
                declaration = line;
            } else {
                throw new IllegalStateException("Unexpected javap output");
            }
        }
        if (owner != null || declaration != null || publicNames.isEmpty() || !seen.equals(publicNames))
            throw new IllegalStateException("Incomplete exported surface");
        return lines;
    }

    private static void verifyMemberOwners(Set<String> parsed, Set<String> reflected) {
        Set<String> expected = new TreeSet<>();
        for (String line : reflected) {
            if (line.contains(" | CTOR ") || line.contains(" | METHOD ") || line.contains(" | FIELD "))
                expected.add(line.substring(0, line.indexOf(" modifiers=")));
        }
        Set<String> actual = new TreeSet<>();
        for (String line : parsed) {
            int descriptorStart = line.indexOf(" | descriptor: ");
            if (descriptorStart < 0) continue;
            int ownerEnd = line.indexOf(" | JAVAP ");
            String owner = line.substring(0, ownerEnd);
            String declaration = line.substring(ownerEnd + " | JAVAP ".length(), descriptorStart);
            String descriptor = line.substring(descriptorStart + " | descriptor: ".length());
            if (descriptor.startsWith("(")) {
                String beforeParameters = declaration.substring(0, declaration.indexOf('('));
                String name = beforeParameters.substring(beforeParameters.lastIndexOf(' ') + 1);
                actual.add(owner + (name.equals(owner) ? " | CTOR " : " | METHOD " + name + " ") + descriptor);
            } else {
                String field = declaration.split(" = ", 2)[0].replaceFirst(";$", "");
                actual.add(owner + " | FIELD " + field.substring(field.lastIndexOf(' ') + 1) + " " + descriptor);
            }
        }
        if (!actual.equals(expected)) throw new IllegalStateException("javap member owners/descriptors disagree with reflection");
    }

    private static void compare(String expected, String actual, String label) {
        if (!expected.replace("\r\n", "\n").equals(actual)) {
            Set<String> missing = new TreeSet<>(expected.lines().toList());
            missing.removeAll(actual.lines().toList());
            Set<String> added = new TreeSet<>(actual.lines().toList());
            added.removeAll(expected.lines().toList());
            throw new AssertionError("Exported API differs for " + label + "; missing/changed=" + missing + "; added/changed=" + added
                    + ". No unreviewed compatibility exceptions are allowed.");
        }
    }

    private static SortedSet<String> declarations(String text) {
        SortedSet<String> result = new TreeSet<>();
        for (String line : text.replace("\r\n", "\n").lines().toList()) {
            if (line.startsWith("#")) continue;
            if (line.isBlank() || !line.equals(line.strip()) || !line.contains(" | ") || !result.add(line)) {
                throw new AssertionError("Malformed or duplicate API inventory declaration");
            }
        }
        return result;
    }

    private static void compareAdditive(String baseline, String additions, String candidate, String label) {
        String header = "# SEC-001-03A reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (!additions.replace("\r\n", "\n").startsWith(header)) throw new AssertionError("Unreviewed additions header");
        SortedSet<String> b = declarations(baseline), a = declarations(additions), c = declarations(candidate);
        if (a.isEmpty() || !Collections.disjoint(a,b)) throw new AssertionError("Empty or overlapping additions");
        Set<String> oldOwners = b.stream().map(line -> line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        for (String line : a) {
            String owner = line.substring(0,line.indexOf(" | "));
            if (!APPROVED_NEW_TYPES.contains(owner) || oldOwners.contains(owner)) throw new AssertionError("Addition outside approved new types");
        }
        SortedSet<String> missing = new TreeSet<>(b); missing.removeAll(c);
        SortedSet<String> delta = new TreeSet<>(c); delta.removeAll(b);
        if (!missing.isEmpty() || !delta.equals(a)) throw new AssertionError("API difference for " + label
                + "; missing/changed=" + missing + "; unexpected/absent approved additions");
    }

    private static void compareBearerAdditive(String baseline, String additions, String bearerAdditions, String candidate, String label) {
        String header = "# SEC-001-03B reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (bearerAdditions == null || !bearerAdditions.replace("\r\n", "\n").startsWith(header)) throw new AssertionError("Unreviewed bearer header");
        SortedSet<String> d = declarations(bearerAdditions);
        if (d.isEmpty() || !Collections.disjoint(d, declarations(baseline)) || !Collections.disjoint(d, declarations(additions))) {
            throw new AssertionError("Empty or overlapping bearer additions");
        }
        for (String line : d) {
            String owner = line.substring(0,line.indexOf(" | "));
            if (!APPROVED_BEARER_TYPES.contains(owner)) throw new AssertionError("Addition outside approved bearer types");
        }
        SortedSet<String> remainder = new TreeSet<>(declarations(candidate));
        if (!remainder.containsAll(d)) throw new AssertionError("Missing bearer additions");
        remainder.removeAll(d);
        compareAdditive(baseline, additions, String.join("\n",remainder)+"\n", label);
    }

    private static String transactionInventory() throws Exception {
        try (var input = PublicApiContractTest.class.getResourceAsStream("/compat/sec001-04a-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed transaction additions inventory");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String issuanceInventory() throws Exception {
        try (var input = PublicApiContractTest.class.getResourceAsStream("/compat/sec001-04b-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed issuance inventory");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String coordinationInventory() throws Exception {
        try (var input = PublicApiContractTest.class.getResourceAsStream("/compat/sec001-04c-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed coordination inventory");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static final Set<String> APPROVED_LIFECYCLE_TYPES = Stream.of(
            "OperationId", "SessionLifecycleCommand", "SessionLifecycleCommand$Operation",
            "SessionLifecycleAuthority", "SessionLifecycleAuthorityBinding", "SessionAuthorization",
            "SessionAuthorization$Capability", "SessionLifecycleRejectedException",
            "SessionLifecycleRejectedException$Reason", "SessionLifecycleReceipt", "SessionLifecycleReceipt$Result",
            "SessionLifecycleJournal", "SessionLifecycleOutcome", "SessionLifecycleOutcome$Status",
            "SessionLifecycleOutcome$Reason", "SessionLifecycleObserver", "SessionLifecyclePolicy",
            "SessionCatalogQuery", "TransactionalSessionLifecycle")
            .map(n -> "com.davidrr.security.auth.lifecycle." + n)
            .collect(java.util.stream.Collectors.toUnmodifiableSet());

    private static String lifecycleInventory() throws Exception {
        try (var input = PublicApiContractTest.class.getResourceAsStream("/compat/sec001-04d-i-approved-api-additions.txt")) {
            if (input == null) throw new AssertionError("Missing reviewed lifecycle inventory");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static void compareLifecycleAdditive(String baseline, String additions, String bearer,
            String transaction, String issuance, String coordination, String v2, String lifecycle,
            String candidate, String label) {
        String header = "# SEC-001-04D-I reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (lifecycle == null || !lifecycle.replace("\r\n", "\n").startsWith(header))
            throw new AssertionError("Unreviewed lifecycle header");
        SortedSet<String> extra = declarations(lifecycle), previous = new TreeSet<>();
        for (String layer : List.of(baseline, additions, bearer, transaction, issuance, coordination, v2))
            previous.addAll(declarations(layer));
        if (extra.isEmpty() || !Collections.disjoint(extra, previous))
            throw new AssertionError("Empty or overlapping lifecycle additions");
        Set<String> owners = extra.stream().map(line -> line.substring(0, line.indexOf(" | ")))
                .collect(java.util.stream.Collectors.toSet());
        if (!owners.equals(APPROVED_LIFECYCLE_TYPES)) throw new AssertionError("Unapproved lifecycle owner");
        for (String owner : owners) if (previous.stream().anyMatch(line -> line.startsWith(owner + " | ")))
            throw new AssertionError("Lifecycle addition to previous owner");
        SortedSet<String> rest = new TreeSet<>(declarations(candidate));
        if (!rest.containsAll(extra)) throw new AssertionError("Missing lifecycle additions");
        rest.removeAll(extra);
        compareV2Additive(baseline, additions, bearer, transaction, issuance, coordination, v2,
                String.join("\n", rest) + "\n", label);
    }

    @Test void lifecycleInventoryCannotHideAnyPriorOrNewChange() throws Exception {
        String b=Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a=Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d=Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e=transactionInventory(), f=issuanceInventory(), g=coordinationInventory(), v=v2Inventory(), l=lifecycleInventory();
        String candidate=Stream.of(b,a,d,e,f,g,v,l).flatMap(x->declarations(x).stream())
                .collect(java.util.stream.Collectors.joining("\n","","\n"));
        assertDoesNotThrow(()->compareLifecycleAdditive(b,a,d,e,f,g,v,l,candidate,"reviewed"));
        String header=l.substring(0,l.indexOf('\n',l.indexOf('\n')+1)+1);
        for(String bad:List.of("",header,l.replace(HASH,"bad"),l.replace("04D-I","04D-II"),
                l+declarations(l).first()+"\n",l+declarations(g).first()+"\n",l+"fixture.Unknown | CLASS modifiers=1\n"))
            assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,bad,candidate,"bad"));
        assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,null,candidate,"null"));
        assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,v,candidate,"strict previous mode"));
        for(String line:declarations(candidate)) {
            assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,l,candidate.replace(line+"\n",""),"missing"));
            assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,l,candidate.replace(line+"\n",line+" changed\n"),"changed"));
        }
        assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,l,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    private static String m2Inventory() throws Exception {
        return Files.readString(Path.of("src/test/resources/compat/rel001-04-m2-approved-api-additions.txt"), StandardCharsets.UTF_8);
    }

    private static void compareM2Additive(String baseline, String additions, String bearer, String transaction,
            String issuance, String coordination, String v2, String lifecycle, String logout, String catalog,
            String m2, String candidate, String label) throws Exception {
        String header = "# REL-001-04-M2 reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (m2 == null || !m2.replace("\r\n", "\n").startsWith(header)) throw new AssertionError("Unreviewed M2 header");
        SortedSet<String> extra = declarations(m2), previous = new TreeSet<>();
        // Independent pin prevents same-owner manifest edits from authorizing extra members.
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                (String.join("\n", extra) + "\n").getBytes(StandardCharsets.UTF_8)));
        if (!digest.equals("e37e4a0c936404f0d00e2ec757ae4bd8466b705e525c6bd8a996a83c3086fa96")) throw new AssertionError("M2 inventory differs from exact reviewed signatures");
        for (String layer : List.of(baseline, additions, bearer, transaction, issuance, coordination, v2, lifecycle, logout, catalog))
            previous.addAll(declarations(layer));
        if (!Collections.disjoint(extra, previous) || previous.stream().anyMatch(
                line -> line.startsWith("com.davidrr.security.spring.mvp.MvpBearerFilter | ")))
            throw new AssertionError("M2 addition overlaps historical API");
        SortedSet<String> rest = new TreeSet<>(declarations(candidate));
        if (!rest.containsAll(extra)) throw new AssertionError("Missing or changed M2 signatures");
        rest.removeAll(extra);
        compareCatalogAdditive(baseline, additions, bearer, transaction, issuance, coordination, v2,
                lifecycle, logout, catalog, String.join("\n", rest) + "\n", label);
    }

    @Test
    void m2InventoryIsPinnedAndAllHistoricalChecksRemainStrict() throws Exception {
        String b = Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a = Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d = Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e = transactionInventory(), f = issuanceInventory(), g = coordinationInventory(), v = v2Inventory();
        String l = lifecycleInventory(), q = logoutInventory(), c = catalogInventory(), m = m2Inventory();
        String old = Stream.of(b,a,d,e,f,g,v,l,q,c).flatMap(x -> declarations(x).stream())
                .collect(java.util.stream.Collectors.joining("\n", "", "\n"));
        String candidate = old + String.join("\n", declarations(m)) + "\n";
        assertDoesNotThrow(() -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m,candidate,"reviewed M2"));
        assertThrows(AssertionError.class, () -> compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate,"old mode"));
        assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m,old,"missing M2"));
        for (String line : declarations(candidate)) {
            assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m,
                    candidate.replace(line + "\n", ""), "missing historical or M2 declaration"));
            assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m,
                    candidate.replace(line + "\n", line + " changed\n"), "changed historical or M2 declaration"));
        }
        for (String extra : List.of("fixture.Extra | CLASS modifiers=1\n",
                "com.davidrr.security.spring.mvp.MvpBearerFilter | METHOD unauthorized ()V modifiers=1\n")) {
            assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m,candidate+extra,"extra API"));
            assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,m+extra,candidate+extra,"inventory expansion"));
        }
        String header = m.substring(0, m.indexOf('\n', m.indexOf('\n') + 1) + 1);
        for (String bad : List.of("", header, m.replace(HASH,"bad"), m.replace("REL-001-04-M2","OTHER"),
                m + declarations(m).first() + "\n", m + declarations(b).first() + "\n"))
            assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,bad,candidate,"invalid manifest"));
        assertThrows(AssertionError.class, () -> compareM2Additive(b,a,d,e,f,g,v,l,q,c,null,candidate,"null"));
    }

    private static String catalogInventory() throws Exception {
        return Files.readString(Path.of("src/test/resources/compat/sec001-04d-iii-approved-api-additions.txt"),StandardCharsets.UTF_8);
    }
    private static final Set<String> CATALOG_TYPES=Stream.of(
            "DefaultTransactionalSessionCatalog","TransactionalSessionCatalog","SessionCatalogState",
            "SessionCatalogFilter","SessionCatalogPolicy","SessionCatalogClosure","SessionCatalogClosure$Reason",
            "SessionCatalogPosition","SessionCatalogRecord","SessionCatalogEntry","SessionCatalogPage",
            "SessionCatalogStore","SessionCatalogCursorKeys","SessionCatalogCursorKeys$Key",
            "SessionCatalogException","SessionCatalogException$Reason")
            .map(n->"com.davidrr.security.auth.lifecycle."+n).collect(java.util.stream.Collectors.toUnmodifiableSet());
    private static void compareCatalogAdditive(String baseline,String additions,String bearer,String transaction,
            String issuance,String coordination,String v2,String lifecycle,String logout,String catalog,String candidate,String label) {
        String header="# SEC-001-04D-III reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 "+HASH+"\n";
        if(catalog==null||!catalog.replace("\r\n","\n").startsWith(header))throw new AssertionError("Unreviewed catalog header");
        SortedSet<String> extra=declarations(catalog),previous=new TreeSet<>();
        for(String layer:List.of(baseline,additions,bearer,transaction,issuance,coordination,v2,lifecycle,logout))previous.addAll(declarations(layer));
        if(extra.isEmpty()||!Collections.disjoint(extra,previous))throw new AssertionError("Empty or overlapping catalog additions");
        Set<String> owners=extra.stream().map(line->line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        if(!owners.equals(CATALOG_TYPES))throw new AssertionError("Unapproved catalog owner");
        for(String owner:owners)if(previous.stream().anyMatch(line->line.startsWith(owner+" | ")))throw new AssertionError("Catalog change to prior owner");
        SortedSet<String> rest=new TreeSet<>(declarations(candidate));
        if(!rest.containsAll(extra))throw new AssertionError("Missing catalog additions");
        rest.removeAll(extra);
        compareLogoutAdditive(baseline,additions,bearer,transaction,issuance,coordination,v2,lifecycle,logout,String.join("\n",rest)+"\n",label);
    }
    @Test void catalogInventoryIsExactAndPreviousModesStayStrict() throws Exception {
        String b=Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a=Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d=Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e=transactionInventory(),f=issuanceInventory(),g=coordinationInventory(),v=v2Inventory(),l=lifecycleInventory(),q=logoutInventory(),c=catalogInventory();
        String candidate=Stream.of(b,a,d,e,f,g,v,l,q,c).flatMap(x->declarations(x).stream()).collect(java.util.stream.Collectors.joining("\n","","\n"));
        assertDoesNotThrow(()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate,"reviewed"));
        String header=c.substring(0,c.indexOf('\n',c.indexOf('\n')+1)+1);
        for(String bad:List.of("",header,c.replace(HASH,"bad"),c.replace("04D-III","04D-IV"),c+declarations(c).first()+"\n",
                c+declarations(q).first()+"\n",c+"fixture.Unknown | CLASS modifiers=1\n"))
            assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,bad,candidate,"bad"));
        assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,null,candidate,"null"));
        assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,q,candidate,"strict prior mode"));
        for(String line:declarations(c)) {
            assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate.replace(line+"\n",""),"missing"));
            assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate.replace(line+"\n",line+" changed\n"),"changed"));
        }
        for(String layer:List.of(b,a,d,e,f,g,v,l,q)) {
            String line=declarations(layer).first();
            assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate.replace(line+"\n",""),"historical missing"));
        }
        assertThrows(AssertionError.class,()->compareCatalogAdditive(b,a,d,e,f,g,v,l,q,c,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }
    private static String logoutInventory() throws Exception {
        try(var input=PublicApiContractTest.class.getResourceAsStream("/compat/sec001-04d-ii-approved-api-additions.txt")) {
            if(input==null)throw new AssertionError("Missing reviewed logout inventory");
            return new String(input.readAllBytes(),StandardCharsets.UTF_8);
        }
    }
    private static void compareLogoutAdditive(String baseline,String additions,String bearer,String transaction,
            String issuance,String coordination,String v2,String lifecycle,String logout,String candidate,String label) {
        String header="# SEC-001-04D-II reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 "+HASH+"\n";
        if(logout==null||!logout.replace("\r\n","\n").startsWith(header))throw new AssertionError("Unreviewed logout header");
        SortedSet<String> extra=declarations(logout),previous=new TreeSet<>();
        for(String layer:List.of(baseline,additions,bearer,transaction,issuance,coordination,v2,lifecycle))previous.addAll(declarations(layer));
        if(extra.isEmpty()||!Collections.disjoint(extra,previous))throw new AssertionError("Empty or overlapping logout additions");
        Set<String> owners=extra.stream().map(line->line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        if(!owners.equals(Set.of("com.davidrr.security.auth.lifecycle.DefaultTransactionalSessionLifecycle",
                "com.davidrr.security.auth.lifecycle.SessionLifecycleOrder")))throw new AssertionError("Unapproved logout owner");
        for(String owner:owners)if(previous.stream().anyMatch(line->line.startsWith(owner+" | ")))throw new AssertionError("Logout change to prior owner");
        SortedSet<String> rest=new TreeSet<>(declarations(candidate));
        if(!rest.containsAll(extra))throw new AssertionError("Missing logout additions");
        rest.removeAll(extra);
        compareLifecycleAdditive(baseline,additions,bearer,transaction,issuance,coordination,v2,lifecycle,String.join("\n",rest)+"\n",label);
    }
    @Test void logoutInventoryCannotHideAnyPriorOrNewChange() throws Exception {
        String b=Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a=Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d=Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e=transactionInventory(),f=issuanceInventory(),g=coordinationInventory(),v=v2Inventory(),l=lifecycleInventory(),q=logoutInventory();
        String candidate=Stream.of(b,a,d,e,f,g,v,l,q).flatMap(x->declarations(x).stream()).collect(java.util.stream.Collectors.joining("\n","","\n"));
        assertDoesNotThrow(()->compareLogoutAdditive(b,a,d,e,f,g,v,l,q,candidate,"reviewed"));
        String header=q.substring(0,q.indexOf('\n',q.indexOf('\n')+1)+1);
        for(String bad:List.of("",header,q.replace(HASH,"bad"),q.replace("04D-II","04D-III"),q+declarations(q).first()+"\n",
                q+declarations(l).first()+"\n",q+"fixture.Unknown | CLASS modifiers=1\n"))
            assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,bad,candidate,"bad"));
        assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,null,candidate,"null"));
        assertThrows(AssertionError.class,()->compareLifecycleAdditive(b,a,d,e,f,g,v,l,candidate,"strict previous mode"));
        for(String line:declarations(candidate)) {
            assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,q,candidate.replace(line+"\n",""),"missing"));
            assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,q,candidate.replace(line+"\n",line+" changed\n"),"changed"));
        }
        assertThrows(AssertionError.class,()->compareLogoutAdditive(b,a,d,e,f,g,v,l,q,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    private static String v2Inventory() throws Exception {
        try (var input=PublicApiContractTest.class.getResourceAsStream("/compat/sec001-r04c-iv01-approved-api-additions.txt")) {
            if(input==null)throw new AssertionError("Missing reviewed access-v2 inventory");
            return new String(input.readAllBytes(),StandardCharsets.UTF_8);
        }
    }
    private static void compareV2Additive(String baseline,String additions,String bearer,String transaction,
            String issuance,String coordination,String v2,String candidate,String label) {
        String header="# SEC-001-R04C-IV-01 reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 "+HASH+"\n";
        if(v2==null || !v2.replace("\r\n","\n").startsWith(header))throw new AssertionError("Unreviewed access-v2 header");
        SortedSet<String> extra=declarations(v2),previous=new TreeSet<>();
        for(String layer:List.of(baseline,additions,bearer,transaction,issuance,coordination))previous.addAll(declarations(layer));
        if(extra.isEmpty() || !Collections.disjoint(extra,previous))throw new AssertionError("Empty or overlapping access-v2 additions");
        Set<String> owners=extra.stream().map(line->line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        if(!owners.equals(APPROVED_V2_TYPES))throw new AssertionError("Unapproved access-v2 owner");
        for(String owner:owners)if(previous.stream().anyMatch(line->line.startsWith(owner+" | ")))throw new AssertionError("Addition to previous owner");
        SortedSet<String> rest=new TreeSet<>(declarations(candidate));
        if(!rest.containsAll(extra))throw new AssertionError("Missing access-v2 declaration");
        rest.removeAll(extra);compareCoordinationAdditive(baseline,additions,bearer,transaction,issuance,coordination,String.join("\n",rest)+"\n",label);
    }
    @Test void accessV2InventoryIsExactAndHistoricalModesRemainStrict() throws Exception {
        String b=Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a=Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d=Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e=transactionInventory(),f=issuanceInventory(),g=coordinationInventory(),v=v2Inventory();
        String candidate=Stream.of(b,a,d,e,f,g,v).flatMap(x->declarations(x).stream()).collect(java.util.stream.Collectors.joining("\n","","\n"));
        assertDoesNotThrow(()->compareV2Additive(b,a,d,e,f,g,v,candidate,"reviewed"));
        String header=v.substring(0,v.indexOf('\n',v.indexOf('\n')+1)+1);
        for(String bad:List.of("",header,v.replace(HASH,"bad"),v.replace("R04C-IV-01","R04C-IV-02"),v+declarations(v).first()+"\n",v+declarations(g).first()+"\n",v+"fixture.Unknown | CLASS modifiers=1\n"))
            assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,bad,candidate,"bad"));
        assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,null,candidate,"null"));
        assertThrows(AssertionError.class,()->compareCoordinationAdditive(b,a,d,e,f,g,candidate,"strict ten-argument mode"));
        for(String line:declarations(candidate)) {
            assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,v,candidate.replace(line+"\n",""),"missing"));
            assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,v,candidate.replace(line+"\n",line+" changed\n"),"changed"));
        }
        assertThrows(AssertionError.class,()->compareV2Additive(b,a,d,e,f,g,v,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    private static void compareCoordinationAdditive(String baseline, String additions, String bearer,
            String transaction, String issuance, String coordination, String candidate, String label) {
        String header = "# SEC-001-04C-I reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (coordination == null || !coordination.replace("\r\n", "\n").startsWith(header))
            throw new AssertionError("Unreviewed coordination header");
        SortedSet<String> e = declarations(coordination);
        Set<String> previous = new TreeSet<>();
        for (String inventory : List.of(baseline, additions, bearer, transaction, issuance))
            previous.addAll(declarations(inventory));
        if (e.isEmpty() || !Collections.disjoint(e, previous))
            throw new AssertionError("Empty or overlapping coordination additions");
        Set<String> owners = e.stream().map(line -> line.substring(0, line.indexOf(" | ")))
                .collect(java.util.stream.Collectors.toSet());
        if (!owners.equals(APPROVED_COORDINATION_TYPES))
            throw new AssertionError("Coordination owners differ from approved E04C types");
        for (String owner : owners) if (previous.stream().anyMatch(line -> line.startsWith(owner + " | ")))
            throw new AssertionError("Coordination addition to previous owner");
        SortedSet<String> remainder = new TreeSet<>(declarations(candidate));
        if (!remainder.containsAll(e)) throw new AssertionError("Missing coordination additions");
        remainder.removeAll(e);
        compareIssuanceAdditive(baseline, additions, bearer, transaction, issuance,
                String.join("\n", remainder) + "\n", label);
    }

    @Test void coordinationInventoryRejectsEveryMissingChangedOrUnapprovedDeclaration() throws Exception {
        String b = Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a = Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d = Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e = transactionInventory(), f = issuanceInventory(), g = coordinationInventory();
        String candidate = Stream.of(b,a,d,e,f,g).flatMap(s -> declarations(s).stream())
                .collect(java.util.stream.Collectors.joining("\n", "", "\n"));
        assertDoesNotThrow(() -> compareCoordinationAdditive(b,a,d,e,f,g,candidate,"fixture"));
        String header = g.substring(0,g.indexOf('\n',g.indexOf('\n')+1)+1);
        for (String bad : List.of("", header, g.replace("04C-I", "04C-II"), g.replace(HASH, "bad"),
                g + declarations(g).first() + "\n", g + declarations(b).first() + "\n",
                g + declarations(a).first() + "\n", g + declarations(d).first() + "\n",
                g + declarations(e).first() + "\n", g + declarations(f).first() + "\n",
                g + "com.davidrr.security.auth.coordination.RefreshClassifier | CLASS modifiers=17\n"))
            assertThrows(AssertionError.class, () -> compareCoordinationAdditive(b,a,d,e,f,bad,candidate,"bad"));
        assertThrows(AssertionError.class, () -> compareCoordinationAdditive(b,a,d,e,f,null,candidate,"null"));
        assertThrows(AssertionError.class, () -> compareIssuanceAdditive(b,a,d,e,f,candidate,"old strict form"));
        for (String line : declarations(candidate)) {
            assertThrows(AssertionError.class, () -> compareCoordinationAdditive(b,a,d,e,f,g,candidate.replace(line+"\n", ""),"missing"));
            assertThrows(AssertionError.class, () -> compareCoordinationAdditive(b,a,d,e,f,g,candidate.replace(line+"\n", line+" changed\n"),"changed"));
        }
        assertThrows(AssertionError.class, () -> compareCoordinationAdditive(b,a,d,e,f,g,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    private static void compareIssuanceAdditive(String baseline, String additions, String bearer,
            String transaction, String issuance, String candidate, String label) {
        String header = "# SEC-001-04B reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (issuance == null || !issuance.replace("\r\n", "\n").startsWith(header)) throw new AssertionError("Unreviewed issuance header");
        SortedSet<String> e = declarations(issuance);
        Set<String> previous = new TreeSet<>();
        for (String inventory : List.of(baseline,additions,bearer,transaction)) previous.addAll(declarations(inventory));
        if (e.isEmpty() || !Collections.disjoint(e,previous)) throw new AssertionError("Empty or overlapping issuance additions");
        Set<String> owners = e.stream().map(line -> line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        if (!owners.equals(APPROVED_ISSUANCE_TYPES)) throw new AssertionError("Issuance owners differ from eight approved types");
        for (String owner : owners) if (previous.stream().anyMatch(line -> line.startsWith(owner + " | ")))
            throw new AssertionError("Issuance addition to previous owner");
        SortedSet<String> remainder = new TreeSet<>(declarations(candidate));
        if (!remainder.containsAll(e)) throw new AssertionError("Missing issuance additions");
        remainder.removeAll(e);
        compareTransactionAdditive(baseline,additions,bearer,transaction,String.join("\n",remainder)+"\n",label);
    }

    @Test void issuanceInventoryRejectsEveryMissingChangedOrUnapprovedDeclaration() throws Exception {
        String b=Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a=Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d=Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e=transactionInventory(), f=issuanceInventory();
        String candidate=Stream.of(b,a,d,e,f).flatMap(s -> declarations(s).stream()).collect(java.util.stream.Collectors.joining("\n","","\n"));
        assertDoesNotThrow(() -> compareIssuanceAdditive(b,a,d,e,f,candidate,"fixture"));
        String header=f.substring(0,f.indexOf('\n',f.indexOf('\n')+1)+1);
        for(String bad:List.of("",header,f.replace("04B","04A"),f.replace(HASH,"bad"),f+declarations(f).first()+"\n",
                f+declarations(b).first()+"\n",f+declarations(a).first()+"\n",f+declarations(d).first()+"\n",f+declarations(e).first()+"\n",
                f+"fixture.Unknown | CLASS modifiers=1\n")) assertThrows(AssertionError.class,() -> compareIssuanceAdditive(b,a,d,e,bad,candidate,"bad"));
        assertThrows(AssertionError.class,() -> compareIssuanceAdditive(b,a,d,e,null,candidate,"null"));
        assertThrows(AssertionError.class,() -> compareTransactionAdditive(b,a,d,e,candidate,"old strict form"));
        for(String line:declarations(candidate)) {
            assertThrows(AssertionError.class,() -> compareIssuanceAdditive(b,a,d,e,f,candidate.replace(line+"\n",""),"missing"));
            assertThrows(AssertionError.class,() -> compareIssuanceAdditive(b,a,d,e,f,candidate.replace(line+"\n",line+" changed\n"),"changed"));
        }
        assertThrows(AssertionError.class,() -> compareIssuanceAdditive(b,a,d,e,f,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    private static void compareTransactionAdditive(String baseline, String additions, String bearerAdditions,
                                                   String transactionAdditions, String candidate, String label) {
        String header = "# SEC-001-04A reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        if (transactionAdditions == null || !transactionAdditions.replace("\r\n", "\n").startsWith(header))
            throw new AssertionError("Unreviewed transaction header");
        SortedSet<String> e = declarations(transactionAdditions);
        Set<String> previous = new TreeSet<>(declarations(baseline)); previous.addAll(declarations(additions));
        previous.addAll(declarations(bearerAdditions));
        if (e.isEmpty() || !Collections.disjoint(e, previous)) throw new AssertionError("Empty or overlapping transaction additions");
        Set<String> owners = e.stream().map(line -> line.substring(0,line.indexOf(" | "))).collect(java.util.stream.Collectors.toSet());
        if (!owners.equals(APPROVED_TRANSACTION_TYPES)) throw new AssertionError("Transaction owners differ from approved 22 types");
        for (String owner : owners) if (previous.stream().anyMatch(line -> line.startsWith(owner + " | ")))
            throw new AssertionError("Transaction addition to previous owner");
        SortedSet<String> remainder = new TreeSet<>(declarations(candidate));
        if (!remainder.containsAll(e)) throw new AssertionError("Missing transaction additions");
        remainder.removeAll(e);
        compareBearerAdditive(baseline, additions, bearerAdditions, String.join("\n",remainder)+"\n", label);
    }

    @Test
    void transactionInventoryIsExactDisjointAndCannotHidePreviousChanges() throws Exception {
        String b = Files.readString(Path.of("src/test/resources/compat/security-core-0.4.0-public-api.txt"));
        String a = Files.readString(Path.of("src/test/resources/compat/sec001-03-approved-api-additions.txt"));
        String d = Files.readString(Path.of("src/test/resources/compat/sec001-03b-approved-api-additions.txt"));
        String e = transactionInventory();
        String candidate = String.join("\n",declarations(b))+"\n"+String.join("\n",declarations(a))+"\n"
                +String.join("\n",declarations(d))+"\n"+String.join("\n",declarations(e))+"\n";
        assertDoesNotThrow(() -> compareTransactionAdditive(b,a,d,e,candidate,"fixture"));
        String header = e.substring(0,e.indexOf('\n',e.indexOf('\n')+1)+1);
        for (String bad : List.of("",header,e.replace("04A","04B"),e.replace(HASH,"bad"),
                e+declarations(e).first()+"\n",e+declarations(b).first()+"\n",e+declarations(a).first()+"\n",
                e+declarations(d).first()+"\n",e+"fixture.Unknown | CLASS modifiers=1\n"))
            assertThrows(AssertionError.class,()->compareTransactionAdditive(b,a,d,bad,candidate,"fixture"));
        assertThrows(AssertionError.class,()->compareTransactionAdditive(b,a,d,null,candidate,"fixture"));
        assertThrows(AssertionError.class,()->compareBearerAdditive(b,a,d,candidate,"strict old CLI"));
        // Removing/changing ANY declaration (including protected, generic, hierarchy, constant,
        // record components and enum order) is rejected, for all four inventories independently.
        for (String inventory : List.of(b,a,d,e)) for (String line : declarations(inventory)) {
            String missing = candidate.replace(line+"\n","");
            assertThrows(AssertionError.class,()->compareTransactionAdditive(b,a,d,e,missing,"missing"));
            String changed = candidate.replace(line+"\n",line+" changed\n");
            assertThrows(AssertionError.class,()->compareTransactionAdditive(b,a,d,e,changed,"changed"));
        }
        assertThrows(AssertionError.class,()->compareTransactionAdditive(b,a,d,e,candidate+"fixture.Extra | CLASS modifiers=1\n","extra"));
    }

    @Test
    void bearerInventoryIsSeparateExactAndCannotHideLegacyOrAccountChanges() {
        String b="fixture.Legacy | CLASS modifiers=1\n";
        String a="com.davidrr.security.account.SecurityIdentity | CLASS modifiers=17\n";
        String d="com.davidrr.security.spring.account.AuthoritativeBearerFilter | CLASS modifiers=17\n";
        String ah="# SEC-001-03A reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 "+HASH+"\n";
        String dh="# SEC-001-03B reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 "+HASH+"\n";
        assertDoesNotThrow(() -> compareBearerAdditive(b,ah+a,dh+d,b+a+d,"fixture"));
        for (String bad : List.of("",dh,dh+d+d,dh+a,dh+b,dh+"fixture.Other | CLASS modifiers=1\n",dh.replace(HASH,"bad")+d)) {
            assertThrows(AssertionError.class, () -> compareBearerAdditive(b,ah+a,bad,b+a+d,"fixture"));
        }
        assertThrows(AssertionError.class, () -> compareBearerAdditive(b,ah+a,null,b+a+d,"fixture"));
        for (String candidate : List.of(b+a,b+d,a+d,b+a+d+"fixture.Extra | CLASS modifiers=1\n",b.replace("=1","=17")+a+d)) {
            assertThrows(AssertionError.class, () -> compareBearerAdditive(b,ah+a,dh+d,candidate,"fixture"));
        }
        assertThrows(AssertionError.class, () -> compareAdditive(b,ah+a,b+a+d,"strict old form"));
    }

    @Test
    void additiveComparisonAllowsOnlyExactReviewedNewDeclarations() {
        String old = "fixture.Legacy | CLASS modifiers=1\nfixture.Legacy | METHOD run ()V modifiers=1\n";
        String added = "com.davidrr.security.account.SecurityIdentity | CLASS modifiers=17\n";
        String header = "# SEC-001-03A reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        assertDoesNotThrow(() -> compareAdditive(old,header+added,old+added,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added,old,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header,old,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added+added,old+added,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added+"fixture.Other | CLASS modifiers=1\n",old+added,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added+old,old+added,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added,old+added+"fixture.Other | CLASS modifiers=1\n","fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+added,old.replace("run", "removed")+added,"fixture"));
        assertThrows(AssertionError.class, () -> compareAdditive(old,header.replace(HASH,"bad")+added,old+added,"fixture"));
        String memberOnLegacy = "fixture.Legacy | METHOD newMethod ()V modifiers=1\n";
        assertThrows(AssertionError.class, () -> compareAdditive(old,header+memberOnLegacy,old+memberOnLegacy,"fixture"));
    }

    @Test
    void additiveInventoryCannotHideChangedLegacyContracts() {
        String header = "# SEC-001-03A reviewed public/protected API additions; JDK 17\n# Baseline SHA-256 " + HASH + "\n";
        String added = "com.davidrr.security.account.SecurityIdentity | CLASS modifiers=17\n";
        for (String declaration : List.of("CLASS modifiers=1", "METHOD protectedCall ()V modifiers=4", "RECORD 0 id java.lang.Long",
                "ENUM_ORDER [FIRST, SECOND]", "JAVAP public class fixture.Legacy extends fixture.Base",
                "JAVAP public java.util.List<java.lang.String> values(); | descriptor: ()Ljava/util/List;",
                "JAVAP public static final java.lang.String CODE = \"ORIGINAL\"; | descriptor: Ljava/lang/String;")) {
            String old = "fixture.Legacy | " + declaration + "\n";
            String changed = "fixture.Legacy | " + declaration + " changed\n";
            assertThrows(AssertionError.class, () -> compareAdditive(old,header+added,changed+added,"fixture"));
            assertThrows(AssertionError.class, () -> compareAdditive(old,header+added+changed,changed+added,"fixture"));
        }
    }
}
