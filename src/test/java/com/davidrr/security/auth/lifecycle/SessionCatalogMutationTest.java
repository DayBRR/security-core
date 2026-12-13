package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.contract.lifecycle.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import javax.tools.*;
import java.io.*;
import java.net.URI;
import java.lang.invoke.MethodHandles;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.ReferenceCatalogFixture.all;
import static org.junit.jupiter.api.Assertions.*;

/** Compiles reached variants of the actual coordinator in memory; no production test hooks.
 * Each variant must violate its specific oracle and increment a hit at the changed behavior.
 */
class SessionCatalogMutationTest {
    enum Mutant { OWNER, CONTEXT, FILTER, ORDER, RETIRE, CURRENT, CURSOR, ACK, PRIVACY, LIMIT }
    @ParameterizedTest @EnumSource(Mutant.class)
    void realCoordinatorMutantsReachAndViolateSpecificOracle(Mutant mutant) throws Exception {
        Class<?> type=compile(mutant);
        try(var f=new ReferenceCatalogFixture()){
            f.insert("A",ALICE,START,START.plusSeconds(60));f.insert("B",ALICE,START,START.plusSeconds(60));
            var engine=(TransactionalSessionCatalog)type.getConstructors()[0].newInstance(f.policy,f.binding,f.units,f.accounts,f.store,f.keySource,f.real.clock,f.real.nanos);
            String tag="["+mutant+"]";
            var killed=assertThrows(AssertionError.class,()->{
                switch(mutant){
                    case OWNER,CONTEXT,FILTER->{
                        f.transform=rows->List.of(new SessionCatalogRecord(mutant==Mutant.CONTEXT?"other":CONTEXT,mutant==Mutant.OWNER?BOB:ALICE,
                                new com.davidrr.security.auth.transaction.SessionId("foreign"),START,START.plusSeconds(120),START.plusSeconds(60),
                                mutant==Mutant.FILTER?Optional.of(new SessionCatalogClosure(START,SessionCatalogClosure.Reason.SECURITY)):Optional.empty()));
                        var e=assertThrows(SessionCatalogException.class,()->engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.empty()),
                                new SessionCatalogFilter(Set.of(SessionCatalogState.ACTIVE))),tag+" foreign/filter row was exposed");
                        assertEquals(SessionCatalogException.Reason.INVALID_RESULT,e.reason(),tag);
                    }
                    case ORDER->{
                        f.transform=rows->List.of(rows.get(1),rows.get(0));
                        var e=assertThrows(SessionCatalogException.class,()->engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,2,Optional.empty()),all()),tag);
                        assertEquals(SessionCatalogException.Reason.INVALID_RESULT,e.reason(),tag);
                    }
                    case RETIRE->{
                        var a=f.real.issue(ALICE,Optional.empty());engine.query(a,f.query(ALICE,1,Optional.empty()),all());assertTrue(a.retired,tag);
                    }
                    case CURRENT->{
                        var p=engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.empty()),all());assertFalse(p.entries().get(0).currentSession(),tag);
                    }
                    case CURSOR->{
                        var cursor=f.page(ALICE,1,Optional.empty(),all()).nextCursor().orElseThrow();
                        byte[] raw=Base64.getUrlDecoder().decode(cursor);raw[raw.length-1]^=1;
                        var bad=Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
                        var e=assertThrows(SessionCatalogException.class,()->engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.of(bad)),all()),tag);
                        assertEquals(SessionCatalogException.Reason.INVALID_CURSOR,e.reason(),tag);
                    }
                    case ACK->{
                        int before=f.real.counts().callbacks();engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.empty()),all());
                        assertEquals(before+1,f.real.counts().callbacks(),tag+" no own resolving unit");
                    }
                    case PRIVACY->{
                        var p=engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.empty()),all());
                        assertFalse(p.entries().get(0).id().value().contains(ALICE.subjectId()),tag+" identity exposed as session id");
                    }
                    case LIMIT->{
                        var p=engine.query(f.real.issue(ALICE,Optional.empty()),f.query(ALICE,1,Optional.empty()),all());
                        assertTrue(p.entries().size()<=1,tag);
                    }
                }
            });
            assertTrue(killed.getMessage().contains(tag),"Wrong oracle: "+killed.getMessage());
            int hits=((AtomicInteger)type.getField("MUTATION_HITS").get(null)).get();assertTrue(hits>0,"Unreached mutant");
            System.out.println("CATALOG_MUTANT "+mutant+" REACHED="+hits+" KILLED_BY="+tag);
        }
    }
    static String replaceOne(String source,String old,String replacement){
        int p=source.indexOf(old);assertTrue(p>=0&&source.indexOf(old,p+old.length())<0,"Unique mutation site");
        return source.substring(0,p)+replacement+source.substring(p+old.length());
    }
    static Class<?> compile(Mutant mutant) throws Exception {
        String name="CatalogMutant"+mutant;
        String source=Files.readString(Path.of("src/main/java/com/davidrr/security/auth/lifecycle/DefaultTransactionalSessionCatalog.java"),StandardCharsets.UTF_8)
                .replace("DefaultTransactionalSessionCatalog",name);
        source=replaceOne(source,"    private final SessionCatalogPolicy policy;","""
                    public static final java.util.concurrent.atomic.AtomicInteger MUTATION_HITS=new java.util.concurrent.atomic.AtomicInteger();
                    private static boolean hitFalse(){MUTATION_HITS.incrementAndGet();return false;}
                    private static boolean hitTrue(){MUTATION_HITS.incrementAndGet();return true;}
                    private static com.davidrr.security.auth.transaction.SessionId expose(SessionCatalogRecord row){
                        MUTATION_HITS.incrementAndGet();return new com.davidrr.security.auth.transaction.SessionId("private-"+row.owner().subjectId());
                    }
                    private final SessionCatalogPolicy policy;""");
        source=switch(mutant){
            case OWNER->replaceOne(source,"!owner.equals(row.owner())","hitFalse()");
            case CONTEXT->replaceOne(source,"!query.securityContextId().equals(row.securityContextId())","hitFalse()");
            case FILTER->replaceOne(source,"!filter.states().contains(state)","hitFalse()");
            case ORDER->replaceOne(source,"(last!=null && row.position().compareTo(last)<=0)","hitFalse()");
            case RETIRE->replaceOne(source,"authority.close();","MUTATION_HITS.incrementAndGet();");
            case CURRENT->replaceOne(source,"facts.currentSession().filter(row.id()::equals).isPresent()","hitTrue()");
            case CURSOR->replaceOne(source,"op.continuation=cursors.read(query,filter,observedAt,op.budget);",
                    "MUTATION_HITS.incrementAndGet();op.continuation=new CatalogCursorCodec.Continuation(observedAt,observedAt.plusSeconds(120),Optional.empty());");
            case ACK->replaceOne(source,"op.budget=new Budget(policy.lifecycle().operationTimeout(),nanos); time(op);",
                    "if(query!=null){MUTATION_HITS.incrementAndGet();return new SessionCatalogPage(List.of(),Optional.empty(),clock.instant());}op.budget=new Budget(policy.lifecycle().operationTimeout(),nanos); time(op);");
            case PRIVACY->replaceOne(source,"new SessionCatalogEntry(row.id(),","new SessionCatalogEntry(expose(row),");
            case LIMIT->replaceOne(source,"entries.size()<query.pageSize()","hitTrue()");
        };
        var compiler=ToolProvider.getSystemJavaCompiler();assertNotNull(compiler);
        var diagnostics=new DiagnosticCollector<JavaFileObject>();Map<String,ByteArrayOutputStream> compiled=new HashMap<>();
        try(var standard=compiler.getStandardFileManager(diagnostics,null,StandardCharsets.UTF_8);
            var manager=new ForwardingJavaFileManager<StandardJavaFileManager>(standard){
                @Override public JavaFileObject getJavaFileForOutput(Location location,String className,JavaFileObject.Kind kind,FileObject sibling){
                    return new SimpleJavaFileObject(URI.create("memory:///"+className.replace('.','/')+kind.extension),kind){
                        @Override public OutputStream openOutputStream(){var out=new ByteArrayOutputStream();compiled.put(className,out);return out;}
                    };
                }
            }){
            final String content=source;
            JavaFileObject input=new SimpleJavaFileObject(URI.create("string:///com/davidrr/security/auth/lifecycle/"+name+".java"),JavaFileObject.Kind.SOURCE){
                @Override public CharSequence getCharContent(boolean ignore){return content;}
            };
            assertTrue(compiler.getTask(null,manager,diagnostics,List.of("--release","17","-proc:none","-classpath",System.getProperty("java.class.path")),null,List.of(input)).call(),
                    ()->"Mutation compilation failed: "+diagnostics.getDiagnostics());
        }
        var lookup=MethodHandles.privateLookupIn(DefaultTransactionalSessionCatalog.class,MethodHandles.lookup());Class<?> result=null;
        for(var className:compiled.keySet().stream().sorted().toList()){
            var type=lookup.defineClass(compiled.get(className).toByteArray());if(className.equals("com.davidrr.security.auth.lifecycle."+name))result=type;
        }
        assertNotNull(result);return result;
    }
}
