package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.lifecycle.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.lang.invoke.MethodHandles;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** Seven reached backend/authority effect defects plus five compiled source variants of the REAL
 * coordinator. Defined in the candidate's runtime package, entirely in memory; no production hooks,
 * source modifications, permissive observer or exception-only mutants.
 */
class SessionLogoutMutationTest {
    enum Mutant { IDOR, OMIT_RETIRE, CURRENT_ONLY, ADVANCE_LOCAL, OMIT_GLOBAL_REVISION,
        AUTONOMOUS_JOURNAL, REPEAT_GLOBAL, EARLY_CONFIRM, UNKNOWN_AS_ROLLBACK, AUTO_RETRY,
        CLEAR_MARKER, OBSERVER_CHANGES }
    @ParameterizedTest @EnumSource(Mutant.class)
    void reachedDefectViolatesNamedInvariant(Mutant mutant) throws Exception {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            Class<?> source=null;
            switch(mutant) {
                case IDOR -> f.defect=Defect.IDOR;
                case CURRENT_ONLY -> f.defect=Defect.CURRENT_ONLY;
                case ADVANCE_LOCAL -> f.defect=Defect.ADVANCE_LOCAL;
                case OMIT_GLOBAL_REVISION -> f.defect=Defect.OMIT_GLOBAL_REVISION;
                case AUTONOMOUS_JOURNAL -> f.defect=Defect.AUTONOMOUS_JOURNAL;
                case REPEAT_GLOBAL -> f.defect=Defect.REPEAT_GLOBAL;
                case CLEAR_MARKER -> f.defect=Defect.CLEAR_MARKER;
                default -> {source=compile(mutant);f.coordinator=(TransactionalSessionLifecycle)source.getConstructors()[0].newInstance(
                        f.policy,f.authorityBinding,f.units,f.accounts,f.store,f.revisions,f.journal,f.order,f.observer,f.clock,f.nanos);}
            }
            String tag=switch(mutant) {
                case IDOR->"[OWNER-ISOLATION]";case OMIT_RETIRE->"[RETIRE]";case CURRENT_ONLY->"[LINEAGE]";
                case ADVANCE_LOCAL->"[REVISION-LOCAL]";case OMIT_GLOBAL_REVISION->"[REVISION-GLOBAL]";
                case AUTONOMOUS_JOURNAL->"[RECEIPT-ROLLBACK]";case REPEAT_GLOBAL->"[IDEMPOTENT]";
                case EARLY_CONFIRM->"[ACK]";case UNKNOWN_AS_ROLLBACK->"[UNKNOWN]";case AUTO_RETRY->"[NO-RETRY]";
                case CLEAR_MARKER->"[REPLAY-MARKER]";case OBSERVER_CHANGES->"[OBSERVATION]";
            };
            var killed=assertThrows(AssertionError.class,()->{
                switch(mutant) {
                    case IDOR -> foreignTarget(f);
                    case CURRENT_ONLY,ADVANCE_LOCAL -> local(f);
                    case OMIT_GLOBAL_REVISION -> global(f);
                    case AUTONOMOUS_JOURNAL -> rollbackReceipt(f);
                    case REPEAT_GLOBAL -> repeat(f);
                    case CLEAR_MARKER -> marker(f);
                    case OMIT_RETIRE -> {
                        var a=f.issue(ALICE,Optional.empty());f.logout(a,f.all());assertTrue(a.retired,"[RETIRE]");
                    }
                    case EARLY_CONFIRM -> {
                        var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());confirmed(f,out);
                    }
                    case UNKNOWN_AS_ROLLBACK -> {
                        f.mode=Mode.UNKNOWN_DURABLE;var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
                        assertEquals(SessionLifecycleOutcome.Status.COMMIT_UNKNOWN,out.status(),"[UNKNOWN]");
                    }
                    case AUTO_RETRY -> {
                        f.mode=Mode.UNKNOWN_DURABLE;f.logout(f.issue(ALICE,Optional.empty()),f.all());
                        assertEquals(1,f.counts().units(),"[NO-RETRY]");
                    }
                    case OBSERVER_CHANGES -> {
                        f.observerFails=true;var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
                        assertEquals(SessionLifecycleOutcome.Status.CONFIRMED,out.status(),"[OBSERVATION]");
                    }
                }
            });
            assertTrue(killed.getMessage().contains(tag),()->"Wrong invariant for "+mutant+": "+killed.getMessage());
            int hit=source==null?f.counts().hits():((AtomicInteger)source.getField("MUTATION_HITS").get(null)).get();
            assertTrue(hit>0,"Mutation must actually execute");
            System.out.println("MUTANT "+mutant+" REACHED="+hit+" KILLED_BY="+tag);
        }
    }
    static String replaceOne(String source,String old,String replacement) {
        int p=source.indexOf(old);
        assertTrue(p>=0&&source.indexOf(old,p+old.length())<0,"[MUTANT-SOURCE] exact unique site");
        return source.substring(0,p)+replacement+source.substring(p+old.length());
    }
    static Class<?> compile(Mutant mutant) throws Exception {
        String name="LifecycleMutant"+mutant.name();
        String source=Files.readString(Path.of("src/main/java/com/davidrr/security/auth/lifecycle/DefaultTransactionalSessionLifecycle.java"),StandardCharsets.UTF_8)
                .replace("DefaultTransactionalSessionLifecycle",name);
        source=replaceOne(source,"    private final SessionLifecyclePolicy policy;",
                "    public static final java.util.concurrent.atomic.AtomicInteger MUTATION_HITS=new java.util.concurrent.atomic.AtomicInteger();\n    private final SessionLifecyclePolicy policy;");
        switch(mutant) {
            case OMIT_RETIRE -> source=replaceOne(source,"authority.close();","MUTATION_HITS.incrementAndGet(); /* omit real retirement */");
            case EARLY_CONFIRM -> source=replaceOne(source,"op.budget=new Budget(policy.operationTimeout(),nanos);",
                    "MUTATION_HITS.incrementAndGet(); if(command!=null) return new SessionLifecycleOutcome(Status.CONFIRMED,Reason.NONE);\n            op.budget=new Budget(policy.operationTimeout(),nanos);");
            case UNKNOWN_AS_ROLLBACK -> source=replaceOne(source,
                    "return new SessionLifecycleOutcome(Status.COMMIT_UNKNOWN,technical(op.callbackReason));",
                    "{MUTATION_HITS.incrementAndGet();return new SessionLifecycleOutcome(Status.ROLLBACK_CONFIRMED,technical(op.callbackReason));}");
            case OBSERVER_CHANGES -> source=replaceOne(source,
                    "catch(RuntimeException ignored) { /* bounded best effort */ }",
                    "catch(RuntimeException ignored) {MUTATION_HITS.incrementAndGet();result=new SessionLifecycleOutcome(Status.FAILED_AFTER_COMMIT,Reason.UNEXPECTED);}");
            case AUTO_RETRY -> {
                source=replaceOne(source,"prepared=units.committed(op.budget,tx -> {","prepared=retryingUnits().committed(op.budget,tx -> {");
                int end=source.lastIndexOf('}');
                source=source.substring(0,end)+"""
                    private AuthUnitOfWork retryingUnits() {
                        return new AuthUnitOfWork() {
                            public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> callback) {
                                try{return units.committed(b,callback);}
                                catch(AuthTransitionException e) {
                                    if(e.failure()!=AuthTransitionFailure.COMMIT_UNKNOWN)throw e;
                                    MUTATION_HITS.incrementAndGet();return units.committed(b,callback);
                                }
                            }
                        };
                    }
                    """+source.substring(end);
            }
            default -> throw new AssertionError("Not a source mutant");
        }
        var compiler=ToolProvider.getSystemJavaCompiler();assertNotNull(compiler,"JDK required");
        var diagnostics=new DiagnosticCollector<JavaFileObject>();
        Map<String,ByteArrayOutputStream> compiled=new HashMap<>();
        try(var standard=compiler.getStandardFileManager(diagnostics,null,StandardCharsets.UTF_8);
            var manager=new ForwardingJavaFileManager<StandardJavaFileManager>(standard) {
                @Override public JavaFileObject getJavaFileForOutput(Location location,String className,JavaFileObject.Kind kind,FileObject sibling) {
                    return new SimpleJavaFileObject(URI.create("memory:///"+className.replace('.','/')+kind.extension),kind) {
                        @Override public OutputStream openOutputStream(){var out=new ByteArrayOutputStream();compiled.put(className,out);return out;}
                    };
                }
            }) {
            final String content=source;
            JavaFileObject input=new SimpleJavaFileObject(URI.create("string:///com/davidrr/security/auth/lifecycle/"+name+".java"),JavaFileObject.Kind.SOURCE) {
                @Override public CharSequence getCharContent(boolean ignore){return content;}
            };
            boolean ok=compiler.getTask(null,manager,diagnostics,List.of("--release","17","-proc:none","-classpath",System.getProperty("java.class.path")),null,List.of(input)).call();
            assertTrue(ok,()->"[MUTANT-COMPILE] "+diagnostics.getDiagnostics());
        }
        var lookup=MethodHandles.privateLookupIn(DefaultTransactionalSessionLifecycle.class,MethodHandles.lookup());
        Class<?> result=null;
        for(var className:compiled.keySet().stream().sorted(Comparator.comparingInt((String n)->n.endsWith("$Unresolved")||n.endsWith("$LocalFailure")?0:n.contains("$")?2:1).thenComparing(Comparator.naturalOrder())).toList()) {
            Class<?> type=lookup.defineClass(compiled.get(className).toByteArray());
            if(className.equals("com.davidrr.security.auth.lifecycle."+name))result=type;
        }
        assertNotNull(result);return result;
    }
}
