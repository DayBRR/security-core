package com.davidrr.security.contract.lifecycle;
import com.davidrr.security.auth.lifecycle.*;
import java.util.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static org.junit.jupiter.api.Assertions.*;
/** Reusable source assertions against the real catalog coordinator. Adapter physical proof is extra. */
public final class SessionCatalogContract {
    private SessionCatalogContract(){}
    public static void boundedOrdered(SessionCatalogFixture f) {
        f.insert("C",ALICE,START,START.plusSeconds(60));
        f.insert("A",ALICE,START,START.plusSeconds(60));
        f.insert("B",ALICE,START,START.plusSeconds(60));
        var one=f.page(ALICE,2,Optional.empty(),ReferenceCatalogFixture.all());
        assertEquals(List.of("A","B"),one.entries().stream().map(e->e.id().value()).toList(),"[ORDER]");
        assertTrue(one.nextCursor().isPresent(),"[LIMIT]");
        var two=f.page(ALICE,2,one.nextCursor(),ReferenceCatalogFixture.all());
        assertEquals(List.of("C"),two.entries().stream().map(e->e.id().value()).toList(),"[POSITION]");
        assertTrue(two.nextCursor().isEmpty());
    }
    public static void noForeignRows(SessionCatalogFixture f) {
        f.insert("foreign",BOB,START,START.plusSeconds(60));
        var page=f.page(ALICE,10,Optional.empty(),ReferenceCatalogFixture.all());
        assertTrue(page.entries().isEmpty(),"[OWNER]");
    }
}
