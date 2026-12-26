# SEC-001-04D-IV — Evidencias de T-01, T-02 y T-03

Revisión documental de T-02: 26/12/2026. Rama actual: `feat/sec001-04d-iv-t02`. HEAD: `43b332bb1b78a903c3b3447649435fd0b0b566fd`.

Se conserva el registro histórico de T-01/T-03 revisado el 21/12/2026 sobre `2051629519b8e151fb417d00c38aec3bff5c1357`, en `feat/sec001-session-lifecycle-tck`. Ambos casos están integrados mediante PR #20; `fa1635f857ab3cdc21f3ae9780be16b03e9c941d` es ancestro del HEAD actual. Las ejecuciones corregidas de T-02 se realizaron el 26/12/2026 en esa rama anterior, con HEAD `43b332bb1b78a903c3b3447649435fd0b0b566fd` y el hash de T-02 que figura abajo. Esta intervención solo verifica artefactos y actualiza los dos documentos; no ejecuta pruebas ni modifica Java.

## Procedencia y herramientas

Todas las ejecuciones citadas son anteriores a esta revisión documental y no se vuelven a ejecutar. Las secciones históricas de T-01/T-03 conservan la revisión del 21/12/2026 de invocaciones, salidas, logs y XML, con identificador base `sec00104div-t01-20261221T093229Z-bb251314ae9d4aaa8b5a9daca5265e15`. La sección T-02 identifica los artefactos externos verificados ahora y distingue las ejecuciones fallidas antiguas de las corregidas.

R es el directorio relativo `logs/sec00104div-t01-20261221T093229Z-bb251314ae9d4aaa8b5a9daca5265e15`. Las rutas de las tablas históricas de T-01/T-03 son relativas a R salvo indicación expresa. Herramientas históricas: OpenJDK Microsoft 17.0.18, Maven 3.9.6, Maven Surefire 3.5.4 y JUnit Jupiter; compatibilidad mediante PowerShell y `scripts/verify-sec001-compatibility.ps1`. Versiones registradas en `full/java-version.txt` y `full/maven-version.txt`.

## Ejecuciones históricas de T-01/T-03 (21/12/2026)

Todos los resultados satisfactorios de pruebas de esta tabla tienen cero fallos, errores y omitidos. La salida indicada procede del archivo exit-code.txt de cada ejecución.

| Escenario | Identificador dentro de R / inicio UTC del 21/12/2026 | Pruebas | Resultado | Salida |
|---|---|---:|---|---:|
| T-01 positivo original | positive / 09:32:30 | 1 | PASS | 0 |
| T-01 adversarial original | adversarial / 09:36:41 | 1 | PASS | 0 |
| Clase refresh original | class / 09:36:51 | 31 | PASS | 0 |
| Suite completa histórica, incluye T-03 | full / 09:37:01 | 1.274; login: 30 | PASS | 0 |
| API/ABI y consumidores legacy | compatibility / 09:42:28 | No consta un total de tests | PASS | 0 |
| T-01 positivo con XML retenido | retained-xml-reruns/positive / 09:42:44 | 1 | PASS | 0 |
| T-01 adversarial con XML retenido | retained-xml-reruns/adversarial / 09:42:53 | 1 | PASS | 0 |
| Clase refresh con XML retenido | retained-xml-reruns/class / 09:43:03 | 31 | PASS | 0 |

Cada identificador remite a sus `invocation.txt`, `execution.log` y `exit-code.txt`. Los comandos siguientes normalizan únicamente la ruta del ejecutable Maven y el directorio R; las invocaciones originales constan en esos archivos:

```text
positive y retained-xml-reruns/positive:
mvn -B -ntp -Dtest=TransactionalRefreshTest#t01OriginalBudgetAuthorizesRefresh -Dsurefire.reportsDirectory=<R>/<identificador>/xml test
adversarial y retained-xml-reruns/adversarial:
mvn -B -ntp -Dtest=TransactionalRefreshTest#t01SubstitutedBudgetReachesContextAndFailsClosed -Dsurefire.reportsDirectory=<R>/<identificador>/xml test
class y retained-xml-reruns/class:
mvn -B -ntp -Dtest=TransactionalRefreshTest -Dsurefire.reportsDirectory=<R>/<identificador>/xml test
full:
mvn -B -ntp -Dsurefire.reportsDirectory=<R>/full/xml clean verify
```

Compatibilidad: la invocación exacta se conserva en `compatibility/invocation.txt`; ejecutó PowerShell con `scripts/verify-sec001-compatibility.ps1` y parámetros BaselineJar, CandidateClasses, DependencyClasspath y JavaHome. Se omite la expansión voluminosa del classpath y las rutas de usuario. `compatibility/summary.txt` registra SEC-001-02A PASS, api-abi=PASS, legacy-public=PASS, legacy-sensitive=PASS, candidate-origins=PASS y baseline-before-after=PASS.

## Garantías observadas y referencias

| Escenario | Código relativo a la raíz | Evidencia local |
|---|---|---|
| T-01 positivo y adversarial | `src/test/java/com/davidrr/security/auth/coordination/TransactionalRefreshTest.java:321`, `:322`, helper `:324` | `retained-xml-reruns/{positive,adversarial,class}/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml` |
| Instrumentación T-01 | `src/test/java/com/davidrr/security/contract/coordination/ReferenceCoordinatorFixture.java:81` y `:188` | `t01-complete.diff`, cotejado con el diff local |
| T-03 | `src/test/java/com/davidrr/security/auth/coordination/TransactionalLoginTest.java:382` | `full/xml/TEST-com.davidrr.security.auth.coordination.TransactionalLoginTest.xml`, testcase loginC23TransactionCannotReplaceTheOperationBudget |
| Retiro y sensibilidad compartida | `src/test/java/com/davidrr/security/contract/coordination/CredentialProofRetirementContract.java:16`, `:28`; `ReferenceCoordinatorContractsTest.java:104` en el mismo directorio | `full/execution.log` y `full/xml/TEST-com.davidrr.security.contract.coordination.ReferenceCoordinatorContractsTest.xml`: 85 tests PASS, mutantes CLOSE_NO_OP y CLOSE_WRAPPER_ONLY detectados con [P01] |

T-01 acredita acquire → requireActive → context con validaciones genuinas y StackWalker; el control positivo autoriza y rota coherentemente. El adversarial registra FAILED_BEFORE_COMMIT / INTEGRITY_FAILURE, presupuesto distinto, UoW=1, callbacks=1, generates=0, signatures=0, consumes=0, earlyPublications=0 y durableUnchanged=true. Las aserciones exigen además credenciales ausentes y ninguna publicación; los deltas excluyen el login inicial.

T-03 añade 18 líneas sin eliminaciones: exige el mismo rechazo exacto, una sola ejecución, agregado intacto y ausencia de emisiones/publicaciones. identity, requireCurrent e issuer rechazan el proof retirado con INVALID_CAPABILITY. Las sondas posteriores están separadas de las mediciones de la operación. La sensibilidad [P01] corresponde al contrato compartido, no a una campaña específica de todas las aserciones T-03.

## T-02 — Evidencias conservadas y cierre sintético (26/12/2026)

### Ubicación y procedencia verificadas

Artefactos locales externos al repositorio, conservados en `D:\Projects\security-core-backups\sec001-04d-iv`:

| Artefacto | Ubicación completa | SHA-256 verificado |
|---|---|---|
| Informe con diff completo | `D:\Projects\security-core-backups\sec001-04d-iv\T02-REPORT.md` | `d6100d898b1ef9ca38f82490045dd1cc34480efb87423ef713518a8e1e54fcb6` |
| Logs, comandos, salidas, XML, snapshots y manifiesto de hashes | `D:\Projects\security-core-backups\sec001-04d-iv\T02-evidence.zip` | `80844eb719336e327d0ba34e263f2685ec4872aa94bf6dd4a1ba0b3ac3c76438` |
| Diff externo de la corrección | `D:\Projects\security-core-backups\sec001-04d-iv\T02-load-fix.diff` | `059c531bfb70cc393dfe270c872ff5bdada60ce33c855db940762d4fb0930206` |

E designa entradas dentro de `T02-evidence.zip`, bajo la raíz `security-core-t02-load-99910874475a4a4babb1fe39d3b8fa5b/`. No designa un directorio incorporado al repositorio Git. Se leyeron los artefactos directamente del ZIP, sin ejecutar sus scripts. Se verificaron los 959 archivos de `E/evidence-sha256.json`; `E/REPORT.md` coincide byte a byte con el informe externo. El diff externo tiene cabeceras y codificación distintas de `E/T02-vs-external-backup.diff`, pero coinciden sus tres bloques de cambios tras normalizar esas diferencias. Los hashes distinguen ambos artefactos; no se afirma igualdad binaria de los diffs.

`E/T02-after.java` coincide por SHA-256 con el archivo local corregido: `5e0a59b06daef2a222463be72f8f058912713cf9aa32d336fe124e068c49d743`. `E/T02-before.java` conserva el original `981217d68cce8a4a9adbe294722a39b9bbd99381da38c9b03483485d76844c90`. Los 270 archivos seguidos de `E/tracked-before.json` coinciden con el árbol actual antes de esta edición documental. `E/integrity-after.json` acredita HEAD sin cambios, staging vacío y ningún cambio en archivos seguidos durante la corrección; su rama histórica es `feat/sec001-session-lifecycle-tck`, distinta de la rama documental actual. Esta correlación permite revisar la evidencia existente sin atribuir nuevas ejecuciones a la rama actual.

Herramientas acreditadas por `E/00-toolchain/full.log` y `maven-version.log`: Microsoft OpenJDK 17.0.18+8-LTS (Microsoft-13106358), Maven 3.9.6; Surefire 3.5.4 y JUnit Jupiter constan en los logs/XML. Maven operó offline, con UTF-8 configurado en la ejecución y sin dependencias nuevas.

### Resultados contrastados con comandos, salidas, logs y XML

Cada etapa conserva `command.json`, `full.log` y `exit-code.txt`. Las etapas de pruebas 02–07 contienen además `surefire-reports/`. Antes de clean, esos snapshots completos también incluyen XML heredados: para 02–05 se comprobó exclusivamente el XML nuevo de T-02; para 06, exclusivamente los dos XML de login/refresh. Para 07 se sumaron los 61 XML de suites de la ejecución limpia: 1.282 tests y 1.282 testcases. Los totales siguientes coinciden con sus logs y XML; las pruebas tienen cero fallos, errores y omitidas.

| Etapa dentro de E | Comando o acción resumida | Resultado verificado | Salida |
|---|---|---|---:|
| 00-toolchain | `java --version`; versión Maven conservada aparte | Microsoft JDK 17.0.18; Maven 3.9.6 | 0 |
| 01-test-compile | `mvn -o -B -ntp -DskipTests test-compile` | Compilación PASS; 87 fuentes de test | 0 |
| 02-equivalent | `mvn -o -B -ntp -Dtest=AuthenticationBudgetConservationTest#renamedCopyIsEquivalent test` | 2 casos: LOGIN y REFRESH; calendarios de 9 y 11 s | 0 |
| 03-reset-detection | `mvn -o -B -ntp -Dtest=AuthenticationBudgetConservationTest#internalResetIsReachedAndDetected test` | 2 casos: equivalencia previa y reinicio interno detectado | 0 |
| 04-t02-full | `mvn -o -B -ntp -Dtest=AuthenticationBudgetConservationTest test` | 8 casos PASS | 0 |
| 05-t02-repeat | Mismo comando de T-02 en otra invocación Maven/JVM | 8 casos PASS | 0 |
| 06-t01-t03-regression | `mvn -o -B -ntp -Dtest=TransactionalLoginTest,TransactionalRefreshTest test` | 61 casos PASS: login 30, refresh 31 | 0 |
| 07-clean-verify | `mvn -o -B -ntp clean verify` | 1.282 casos PASS, incluidos los 8 de T-02 | 0 |
| 08-external-classpath | `maven-dependency-plugin:3.8.1:build-classpath`, invocación completa en command.json | Classpath externo explícito generado; no es una ejecución de tests | 0 |
| 09-api-abi-legacy | `scripts/verify-sec001-compatibility.ps1` con baseline 0.4.0, candidato y JDK 17; parámetros completos en command.json | API/ABI y ambos consumidores legacy PASS | 0 |

Los XML focalizados de T-02 se denominan `TEST-com.davidrr.security.auth.coordination.AuthenticationBudgetConservationTest.xml`. Los de regresión son `TEST-com.davidrr.security.auth.coordination.TransactionalLoginTest.xml` y `TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml`. Sus ubicaciones son `E/<etapa>/surefire-reports/<nombre>`. La suma de 61 corresponde a ambos archivos, no a cada uno por separado.

`E/09-api-abi-legacy/full.log` confirma superficie legacy preservada, adiciones explícitas verificadas, ambos consumidores compilados contra el baseline original y origen candidato de 50 clases de Security Core en cada modo. El resumen `E/compatibility-sec001-02a-93775181cc4a44a485cf5b072c34ea8b.txt` registra `api-abi=PASS`, `legacy-public=PASS`, `legacy-sensitive=PASS`, `candidate-origins=PASS` y `baseline-before-after=PASS`, además de las capas acumulativas aprobadas. El baseline conserva `8d42c42359160d48dd79b6d1f5b042dd8a7b3d9e37ac5a1ab6ed3a2d9f3f4e22`.

### Equivalencia, defecto alcanzado y detección específica

`E/02-equivalent/full.log` muestra las ocho observaciones ORIGINAL/EQUIVALENT × LOGIN/REFRESH × POOL 3/5 s. A los 9 s ambos autorizan con 1 s restante; a los 11 s ambos rechazan con `FAILED_BEFORE_COMMIT / BUDGET_EXHAUSTED`, sin credenciales ni efectos. Las aserciones comparan sus reportes completos y exigen conservación de identidad y cero reinicios. Los marcadores de aislamiento registran `equivalent=true productionIntact=true`: fuente productivo `83f14df7be482224afdf0b600c6bc38420f837c4af7c9f7a34df02baa9abf8b7`, clase productiva `4cdda085618c34d1e27bab62cfbc57af1b7519ed3bbca4d2ca09132cbe0c759b`.

`E/03-reset-detection/full.log` y su XML acreditan, para ambas operaciones, un reinicio dentro de una sola ejecución: coordinador=1, UoW=1, callbacks=1, restarts=1, identidad de presupuesto distinta, restante anterior 4.000.000.000 ns y nuevo 10.000.000.000 ns; tras 11.000.000.000 ns transcurridos, restante final 5.000.000.000 ns. El mutante devuelve `AUTHORIZED / NONE`, credenciales presentes, commits=1, generates=1, signatures=1 y consumes=0 en LOGIN o 1 en REFRESH. La equivalencia se exige antes de evaluar el mutante, incluso al seleccionar solo este método.

Tras comprobar alcance y resultado adversarial, el mismo oráculo acumulativo falla con `[T02-CUMULATIVE-DEADLINE]` para LOGIN y REFRESH: esperaba `FAILED_BEFORE_COMMIT/BUDGET_EXHAUSTED/no-effects` y obtuvo `AUTHORIZED/NONE commits=1`. Solo se captura ese fallo de aserción; ni errores de carga/enlace ni fallos previos de capacidad o infraestructura cuentan como detección. Las ejecuciones completas 04, 05 y 07 también incluyen ambas detecciones. No se confunde este reinicio interno con la repetición exterior del antiguo `RESET_BUDGET_COMPOSITION`.

### Corrección de carga y límites acreditados

El diff modifica solo `compile()` de T-02. El primer fallo histórico se desencadenaba al definir la exterior antes de `$LocalFailure`; la JVM no podía obtener sus bytes del mapa en memoria. Tras el fallo, `$Transition` seguía definido, pero la caché no se había actualizado; el reintento producía definición duplicada. El XML histórico fallido, con 2 tests y 2 errores, está preservado en `E/historical-surefire-reports/TEST-com.davidrr.security.auth.coordination.AuthenticationBudgetConservationTest.xml`. No se atribuye a ese intento un comando o código global que no estén correlacionados ni se lo cuenta como sensibilidad acreditada.

La corrección conserva `MethodHandles.Lookup.defineClass()` en el cargador principal. Valida salidas CLASS, nombres del prefijo, duplicados, aperturas repetidas, inventario completo y buffers no vacíos antes de comenzar definiciones. Orden real: `Transition → LocalFailure → Timing → PendingTransition → Denial → Views → Operation → $1 → exterior`; cada prefijo contiene un UUID nuevo por intento no servido por caché. Se comprueban cargador, módulo, nest, identidad contractual, resolución de clases, firmas y tipos permitidos de la interfaz sellada; `TYPES` se publica al terminar esas comprobaciones. Los nombres efectivos constan en los marcadores `T02 COMPILED` de cada log.

Se preservan los accesos package-private a `MonotonicAuthBudget`, `RefreshClassifier` y sus miembros y a los constructores de los tipos públicos `AuthenticationOutcome` y `AuthorizedCredentials`; no se crean copias de contratos en otro cargador. Las operaciones satisfactorias y la equivalencia corroboran esos accesos y la identidad de tipos compartidos. No se modificaron producción, contratos, calendarios ni oráculos.

Límites: inventario/orden auditados para este fuente y javac 17; otra emisión requiere revisión. UUID significa unicidad práctica, no garantía matemática absoluta. Las definiciones parciales no pueden revertirse ni descargarse individualmente del cargador principal y permanecen hasta finalizar la JVM; se evita reutilizarlas con nombres nuevos y caché tardía. No se inyectó un fallo parcial para probar recuperación. La repetición 05 usa otra JVM; dentro de las ejecuciones completas se reutiliza la caché por variante. La custodia y la correlación por hashes son locales, sin atestación independiente.

Estado T-02: cierre técnico sintético favorable, integración pendiente. Esta revisión documental no ejecuta nuevas pruebas ni modifica su implementación. Los artefactos anteriores permanecen fuera del repositorio Git.

## Integridad registrada en la revisión histórica del 21/12/2026

Se conservan los hashes SHA-256 calculados con PowerShell Get-FileHash en la revisión del 21/12/2026; no son hashes publicados ni evidencia de custodia permanente. El hash original de T-02 no corresponde a su versión corregida. La fila del XML fallido identifica su ubicación preservada en E, no el target actual.

| Archivo | SHA-256 |
|---|---|
| T-03: TransactionalLoginTest.java | `ae5c6c38f5b1a8311db7ed54492154a68e17d16f9f66849136432fd79f8725b8` |
| T-02 original, antes de la corrección (preservado en E/T02-before.java) | `981217d68cce8a4a9adbe294722a39b9bbd99381da38c9b03483485d76844c90` |
| ci/baselines/security-core-0.4.0.jar | `8d42c42359160d48dd79b6d1f5b042dd8a7b3d9e37ac5a1ab6ed3a2d9f3f4e22` |
| R/full/execution.log | `880249d4c180795db94eef85788133a1110671a4114c49171c3e6810b72dcc24` |
| R/full/xml/TEST-com.davidrr.security.auth.coordination.TransactionalLoginTest.xml | `746ed3f4ce636a88f03c9923041584e927ddd4ea493b27cb455e4a85145d27c7` |
| R/retained-xml-reruns/positive/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `e066fd376ec5c19999a2f68d024ae7b47b6679bc6b1c5e23a675a71411372f10` |
| R/retained-xml-reruns/adversarial/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `728243840d43a8669cecf8f428953acd7abb9e67bd2f12573f757bb844f1bf47` |
| R/retained-xml-reruns/class/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `20d91829cafd1a7264dba70d304bd6168a445fd41d45d776cd149034e9a2e0ba` |
| R/compatibility/summary.txt | `610e00d5685da2e717fbc8e183b2ef6abce94785ea97526f3b46bf7d58af0950` |
| R/t01-complete.diff | `6d0092b6dde9086728ae87396987d530ed581a1cf354ca1ca6f5e77a43ea9c5b` |
| E/historical-surefire-reports/TEST-com.davidrr.security.auth.coordination.AuthenticationBudgetConservationTest.xml (XML fallido histórico) | `88629a221a31693fd4e6aab749cd7b0519022abe60432b6606bc51e04fdd2f94` |

La evidencia generada en aquella revisión del 21/12/2026 fue documental: preflight Git y hashes coincidentes, inspección de reportes históricos, cotejo del diff T-01 archivado, verificación de referencias existentes y revisión de las diferencias documentales. No se generaron nuevas ejecuciones de tests. Aquella validación documental comprendió git diff --check, whitespace de los documentos entonces sin seguimiento, hashes de T-02/T-03 y estado Git con staging vacío; no describe su estado Git actual.

## Integridad y matriz de cierre de esta revisión documental

Preflight actual: rama `feat/sec001-04d-iv-t02`, HEAD esperado, staging vacío y únicamente T-02 sin seguimiento. Antes de editar documentación, los 270 archivos seguidos coincidían con el snapshot de la ejecución corregida. Esta intervención solo actualiza `docs/SEC-001-04D-IV-traceability.md` y `docs/SEC-001-04D-IV-evidence.md`; T-02 conserva SHA-256 `5e0a59b06daef2a222463be72f8f058912713cf9aa32d336fe124e068c49d743`. T-03 conserva `ae5c6c38f5b1a8311db7ed54492154a68e17d16f9f66849136432fd79f8725b8`; T-01, `f99b154a7af34e1d829c47edaf288884ad7224d5d73e9569fba111f29744fde9`. No se alteran producción, fixture, baseline ni manifiestos API/ABI. Los dos documentos ya estaban seguidos; los informes y archivos externos no se añaden a Git.

| Caso | Cierre técnico sintético | Estado de integración | Evidencia |
|---|---|---|---|
| T-01 | Favorable | Integrado mediante PR #20 | Registro histórico de controles positivo/adversarial; regresión archivada de 31 tests de refresh PASS |
| T-02 | Favorable | Pendiente; Java sin seguimiento y sin staging | Equivalencia, detección específica, 8 + 8 tests, suite 1.282 y compatibilidad PASS verificadas en E |
| T-03 | Favorable | Integrado mediante PR #20 | Registro histórico de integridad/retiro; regresión archivada de 30 tests de login PASS |

## Límites y decisión

Según `xml-provenance.txt`, el clean histórico eliminó los XML de las primeras ejecuciones focalizadas; no se les atribuyen los XML de las repeticiones. La suite completa conservó sus XML antes de esas repeticiones.

Los 1.274 tests históricos corresponden al estado anterior a T-02 y no se confunden con los 1.282 de la ejecución corregida del 26/12/2026. La revisión histórica correlacionó el diff T-01 y el hash T-03 con sus artefactos; la revisión actual añade la correlación del archivo T-02 corregido y los 270 archivos seguidos con los snapshots de E. Es evidencia local, no atestación independiente del entorno.

logs/ y target/ están ignorados por Git. El informe, ZIP y diff de T-02 se conservan en `D:\Projects\security-core-backups\sec001-04d-iv`, fuera del repositorio; no están incorporados a Git. Estos documentos registran referencias y hashes, no garantizan custodia permanente de los artefactos externos ni de las evidencias históricas. Debe preservarse su disponibilidad para revisión antes de integrar.

Dictamen: GO para el cierre documental técnico sintético de T-02, con integración pendiente. T-01 y T-03 ya están integrados mediante PR #20. Candidatos de una futura PR: `src/test/java/com/davidrr/security/auth/coordination/AuthenticationBudgetConservationTest.java`, `docs/SEC-001-04D-IV-traceability.md` y `docs/SEC-001-04D-IV-evidence.md`. Esta intervención se detiene después de documentar: no ejecuta pruebas, staging, commit, push ni merge. La futura integración requiere conservar evidencia revisable.

El coordinador y el issuer se ejercitan sobre fixtures sintéticos: registro, estado duradero y ACK locales simulados. No se certifican persistencia física, recuperación tras caída, constraints/fencing reales, todos los writers, multinodo ni pérdida real de conexión/ACK. C29 sigue pendiente y sin certificar; no se inicia.
