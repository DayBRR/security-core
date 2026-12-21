# SEC-001-04D-IV — Trazabilidad T-01 / T-02 / T-03

Fecha de recuperación: 21/12/2026.
Repositorio: `D:\Projects\security-core-dev`.
Rama: `feat/sec001-session-lifecycle-tck`.
HEAD de referencia: `2051629519b8e151fb417d00c38aec3bff5c1357`.

## Fuente y estado

Fuente de T-01, T-02 y T-03: plan de trabajo acordado el 17/12/2026, pendiente de formalización en repositorio, según las definiciones recuperadas y aportadas por el usuario el 21/12/2026. Este documento registra esa recuperación; no acredita haber consultado el artefacto original del plan.

La auditoría previa no encontró definiciones de T-01/T-02 en el árbol de trabajo. Su significado procede de la fuente recuperada, no de una inferencia a partir de tests existentes. Las referencias siguientes se contrastaron mediante lectura de código y documentación; las líneas corresponden al estado indicado, con las 18 líneas locales de T-03.

Actualización documental: 21/12/2026. T-01 y T-03 tienen cierre técnico sintético favorable, con integración pendiente, conforme al código local y a las ejecuciones históricas verificadas en [SEC-001-04D-IV-evidence.md](SEC-001-04D-IV-evidence.md). T-02 sigue experimental, no validado y excluido de esa integración. En esta intervención no se ejecutaron tests; se verificaron documentos, referencias, reportes y hashes.

## Contratos relacionados

Rutas relativas a la raíz del repositorio:

- C1 — `src/main/java/com/davidrr/security/auth/transaction/AuthOperationBudget.java:5`: deadline monotónico compartido, creado antes de autenticación o búsqueda de propietario, nunca reiniciado por un puerto; tiempo restante no creciente y agotamiento explícito.
- C2 — `src/main/java/com/davidrr/security/auth/transaction/AuthTransaction.java:3` y `AccountIssueStatePort.java:6`, en el mismo directorio: procedencia, unidad, recurso, hilo y lifecycle genuinos; validación de capacidades anterior a presupuesto/fence. Igualdad de contexto no prueba autoridad.
- C3 — `src/main/java/com/davidrr/security/auth/transaction/AuthUnitOfWork.java:5`: callback síncrono único, sin retry; retorno tras commit confirmado; retiro de capacidades en toda salida. Solo la UoW determina su destino transaccional.
- C4 — `src/main/java/com/davidrr/security/auth/coordination/DefaultTransactionalAuthentication.java:63`, `:93`, `:197`, `:317` y `:384`: creación del presupuesto, guardia de callback único, flujo refresh, igualdad por identidad `tx.budget() != op.budget` y clasificación de fallos.
- C5 — `src/main/java/com/davidrr/security/auth/coordination/LoginCredentialVerifier.java:19` y `src/main/java/com/davidrr/security/auth/transaction/CredentialIssueBinding.java:5`: retiro del registro real; referencias capturadas inutilizables; retiro independiente del presupuesto y persistente tras rollback.
- C6 — `src/main/java/com/davidrr/security/auth/coordination/AuthenticationEvidence.java:6`: evidencia obligatoria en la misma autoridad de commit; PREPARED no significa recepción por el cliente.
- C7 — `docs/SEC-001-04D-I-contracts.txt:143` y `docs/SEC-001-04D-II-design.txt:53`: límites sintéticos y obligaciones físicas pendientes de C29.

## T-01 — Presupuesto en refresh

### Definición recuperada

Fuente: plan de trabajo del 17/12/2026, pendiente de formalización en repositorio, recuperado según se indica arriba.

Una misma operación de refresh debe conservar la identidad del presupuesto. El escenario negativo debe alcanzar `context()` sin rechazo previo por procedencia. La sustitución indebida debe producir `FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE`, sin credenciales emitidas, publicaciones, efectos duraderos ni reintentos. Debe incluir control positivo con el presupuesto original.

### Coherencia contractual e implementación

Coherente con C1–C4 y C6. `prepareRefresh()` adquiere lease y ejecuta `accounts.requireActive(tx, lease)` antes de `context()` (`DefaultTransactionalAuthentication.java:197`). Por tanto, rechazar un handle falso en esos puertos no demuestra T-01. En `context()` deben mantenerse tx no nula y contexto correcto para que la discrepancia observada sea la identidad del presupuesto.

La instrumentación implementada delega las validaciones anteriores en capacidades reales, conserva sus controles y registra que concluyeron. No se admite convertir `requireActive` en no-op ni desactivar procedencia/fencing para alcanzar el punto de comparación.

### Implementación local y evidencia verificada

- `src/test/java/com/davidrr/security/auth/coordination/TransactionalRefreshTest.java:19`: control funcional de rotación y conservación del lifetime.
- `src/test/java/com/davidrr/security/auth/coordination/AuthenticationTimeTest.java:17`: controles temporales de refresh posteriores al ACK; no sustitución de presupuesto.
- `src/test/java/com/davidrr/security/auth/coordination/TransactionalLoginTest.java:382`: sustitución de presupuesto en login, relacionada pero distinta de T-01.

Implementación completada localmente: `TransactionalRefreshTest.java:321` y `:322` contienen el control positivo y adversarial; `:324` inicia el helper común. `ReferenceCoordinatorFixture.java:81` y `:188` exponen exclusivamente la vista del presupuesto. Las validaciones internas conservan el presupuesto genuino y sus comprobaciones de procedencia, hilo, lifecycle y fence.

La ruta acquire → requireActive → context se acredita tras delegar en los puertos reales y mediante StackWalker sobre context → prepareRefresh. El presupuesto adversarial cambia de identidad y conserva el deadline decreciente; no representa el reinicio pendiente de T-02. El control positivo autoriza un par completo con rotación coherente. El negativo exige FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE, credenciales ausentes, agregado duradero intacto, una entrada UoW y un callback, sin reintentos, generación, firma, consumo ni publicaciones indebidas. Las mediciones excluyen el login de preparación.

Ejecuciones históricas verificadas: ambos controles individuales satisfactorios y 31 tests de TransactionalRefreshTest satisfactorios. Compatibilidad API/ABI y consumidores legacy PASS. Identificadores, comandos, logs, XML y límites figuran en el documento de evidencias.

### Oráculos exigidos y cierre

1. Preparar refresh válido y capturar el agregado y contadores tras el setup.
2. Control positivo con presupuesto original: `AUTHORIZED`, par completo y rotación coherente.
3. Caso negativo: registrar finalización de `acquire`/`requireActive`, contexto correcto y lectura del presupuesto sustituido desde el camino de `context()`; un getter invocado por otro camino no basta.
4. Exigir exactamente `FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE`, credenciales ausentes y cero publicaciones, incluidas anticipadas.
5. Comparar el agregado duradero completo antes/después; medir deltas de la operación, sin incluir login de preparación. Exigir una entrada UoW y un callback, sin segunda ejecución, generación, firma ni consumo posteriores al punto de rechazo.
6. No aceptar `INVALID_CAPABILITY`, excepción genérica, agotamiento incidental o fallo de infraestructura como evidencia de sustitución detectada.

Estado T-01: cierre técnico sintético favorable, integración pendiente. Los controles positivo y adversarial y los oráculos anteriores están respaldados por código y ejecuciones históricas; no se desactivaron los controles genuinos anteriores a context(). Límite: TCK sintético, sin certificación física ni C29.

## T-02 — Sensibilidad al reinicio

### Definición recuperada

Fuente: plan de trabajo del 17/12/2026, pendiente de formalización en repositorio, recuperado según se indica arriba.

Demostrar que el oráculo distingue conservación y reinicio indebido del presupuesto. El defecto adversarial debe ser alcanzado y detectado. Registrar condición alcanzada, observación y oráculo específico. Un rechazo genérico o correcto no basta para certificar detección. Revisar la cobertura existente de `RESET_BUDGET` y sus limitaciones.

### Coherencia contractual y cobertura existente

Coherente con C1, C3 y C4. La cobertura localizada es `restartedBudget()` y `c19c28RestartedBudgetCompositionMutant()`, en `src/test/java/com/davidrr/security/contract/coordination/ReferenceCoordinatorContractsTest.java:146` y `:159`. El marcador emitido es `RESET_BUDGET_COMPOSITION` (`:162`); no es un defecto independiente del enum `CoordinatorFixture.Defect`.

Condición programada: agotar una sola vez en `AFTER_BIND`. Sin mutante se exige `FAILED_BEFORE_COMMIT / BUDGET_EXHAUSTED` y tokens vacíos. Con mutante, el wrapper llama otra vez a `engine.login(input)` tras el primer resultado y aumenta `hits`; la prueba exige `hits == 1` y fallo etiquetado `[C19-MUTANT]`.

Limitaciones: reproduce repetición exterior de login, que crea otra operación y otro presupuesto. No demuestra directamente reinicio dentro de una operación ni equivalencia para refresh. `hits` acredita la rama de repetición; no sustituye un registro explícito del agotamiento, identidad/tiempo del presupuesto y observación tras el reinicio. El marcador impreso no es por sí solo evidencia de detección. La cobertura se inspeccionó, no se ejecutó aquí.

### Estado experimental, evidencia pendiente y cierre

Diseño y código experimental presentes localmente en `src/test/java/com/davidrr/security/auth/coordination/AuthenticationBudgetConservationTest.java`, sin seguimiento y sin staging. Implementación no validada: el reporte histórico disponible contiene dos errores de carga/enlace, NoClassDefFoundError y LinkageError; no acredita detección del reinicio. No se ejecutó ni modificó T-02 en esta intervención. SHA-256 verificado: `981217d68cce8a4a9adbe294722a39b9bbd99381da38c9b03483485d76844c90`.

No está autorizado su cierre. T-02 queda expresamente excluido de la integración de T-01 y T-03; conserva pendientes los siguientes oráculos.

- Mantener caso de conservación con resultado específico y estado esperado.
- Registrar separadamente condición alcanzada, identidad y tiempo del presupuesto antes/después, defecto ejecutado y observación resultante, correlacionados con la operación.
- Exigir contador del defecto y fallo de la aserción específica de conservación; distinguirlo de rechazos por procedencia, contexto, capacidad, infraestructura o presupuesto ya agotado antes de alcanzar el defecto.
- Mostrar por qué conservar y reiniciar producen observaciones distinguibles para el mismo oráculo; un rechazo correcto en ambos casos no demuestra sensibilidad.
- Delimitar expresamente si la evidencia corresponde a repetición exterior o reinicio interno. No atribuir al test existente una garantía que no ejercita ni redefinir T-02 para ajustarlo a él.

Cierre: control correcto que satisface el oráculo, defecto alcanzado con observación trazable y detección específica, con las limitaciones anteriores resueltas o explícitamente delimitadas en la evidencia revisada. Límite: sensibilidad del TCK sintético; no prueba de timeouts físicos ni C29.

## T-03 — Integridad de login

### Definición recuperada

Fuente: plan de trabajo del 17/12/2026, pendiente de formalización en repositorio, recuperado según se indica arriba.

`FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE`. Sin credenciales, generaciones ni publicaciones. Estado duradero intacto. Una única ejecución de intento, unidad transaccional y callback. Proof retirado e inutilizable. Sin reintentos. Las sondas posteriores no deben contaminar los contadores de la operación original.

### Coherencia contractual y tests existentes

Coherente con C1–C6. `src/test/java/com/davidrr/security/auth/coordination/TransactionalLoginTest.java:382` contiene `loginC23TransactionCannotReplaceTheOperationBudget()`; las aserciones `[T03]` comienzan en `:411`.

Las 18 líneas locales añaden snapshot previo, contadores de `VERIFIED`/`POOL`, ausencia de publicaciones, unicidad de intento/UoW/callback, igualdad del agregado y sondas de retiro. `src/test/java/com/davidrr/security/contract/coordination/CredentialProofRetirementContract.java:16` exige `INVALID_CAPABILITY`; `:28` sondea binding e issuer en una unidad nueva válida.

### Oráculos, evidencia verificada y cierre

- Exigir status/reason exactos y credenciales ausentes, generaciones, firmas y publicaciones cero, incluidas anticipadas.
- Exigir snapshot duradero completo intacto y contadores de intento, UoW y callback iguales a uno antes de iniciar sondas.
- Capturar proof no nulo; exigir inutilización mediante `identity`, `requireCurrent` e issuer real, sin firma ni cambios duraderos.
- Separar explícitamente las sondas posteriores de las mediciones de la operación original.

Estado T-03: cierre técnico sintético favorable, integración pendiente. Las 18 líneas añadidas al test existente exigen FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE, una sola ejecución de intento, unidad y callback, sin credenciales, generación, firma, publicaciones ni efectos duraderos. El proof capturado queda efectivamente inutilizable para identity, requireCurrent e issuer; las sondas posteriores se ejecutan en una unidad nueva válida después de medir la operación original.

Evidencia histórica verificada: 30 tests de TransactionalLoginTest satisfactorios, incluido loginC23TransactionCannotReplaceTheOperationBudget. El contrato compartido de retiro tiene evidencia de sensibilidad frente a CLOSE_NO_OP y CLOSE_WRAPPER_ONLY con fallo específico [P01]; no equivale a una campaña de mutación específica de todas las aserciones T-03. Véase el documento de evidencias.

Integridad preservada: 18 adiciones y cero eliminaciones en el archivo; SHA-256 del archivo completo verificado antes de documentar: `ae5c6c38f5b1a8311db7ed54492154a68e17d16f9f66849136432fd79f8725b8`. No se modifica T-03. Límite: registro/commit sintéticos; no acreditación del retiro de un proveedor físico ni C29.

## Límite de certificación y decisión

Los coordinadores e issuers reales pueden ejercitarse sobre fixtures sintéticos. `ReferenceCoordinatorFixture.java:263`, `:340` y `:551`, en `src/test/java/com/davidrr/security/contract/coordination/`, implementan serialización local, snapshot durable simulado y observación del agregado. Esa observación es independiente del estado pendiente del callback, pero no es persistencia física ni recuperación tras caída.

C29 permanece pendiente: autoridad efectiva de commit, constraints, fencing, participación de todos los writers, pool/locks/queries/flush/commit reales, procesos, restore y pérdida de conexión/ACK. No se inicia C29 ni se afirma certificación multinodo o productiva.

Dictamen de trazabilidad: GO para preparar la integración selectiva de T-01, su instrumentación, T-03 y estos dos documentos. Cierre técnico sintético favorable para T-01 y T-03; integración pendiente. T-02 queda expresamente fuera y sin cierre autorizado. Las evidencias son locales e históricas: logs/ y target/ están ignorados por Git y su permanencia no queda garantizada por estos documentos. Debe preservarse su disponibilidad para revisión antes de integrar. C29 continúa pendiente y sin certificar; no se inicia en esta intervención.
