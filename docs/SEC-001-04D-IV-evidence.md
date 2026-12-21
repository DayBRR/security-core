# SEC-001-04D-IV — Evidencias de T-01 y T-03

Fecha de revisión documental: 21/12/2026. Rama: `feat/sec001-session-lifecycle-tck`. HEAD: `2051629519b8e151fb417d00c38aec3bff5c1357`.

## Procedencia y herramientas

Todas las ejecuciones de pruebas siguientes son históricas, anteriores a esta intervención. Se revisaron sus invocaciones, códigos de salida, logs y XML; no se volvieron a ejecutar. Identificador base: `sec00104div-t01-20261221T093229Z-bb251314ae9d4aaa8b5a9daca5265e15`.

R es el directorio relativo `logs/sec00104div-t01-20261221T093229Z-bb251314ae9d4aaa8b5a9daca5265e15`. Las rutas de las tablas siguientes son relativas a R salvo indicación expresa. Herramientas históricas: OpenJDK Microsoft 17.0.18, Maven 3.9.6, Maven Surefire 3.5.4 y JUnit Jupiter; compatibilidad mediante PowerShell y `scripts/verify-sec001-compatibility.ps1`. Versiones registradas en `full/java-version.txt` y `full/maven-version.txt`.

## Ejecuciones históricas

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

## T-02: evidencia de error, sin cierre

Diseño y código experimental locales en `src/test/java/com/davidrr/security/auth/coordination/AuthenticationBudgetConservationTest.java`. Implementación no validada, sin cierre autorizado y excluida de la integración T-01/T-03.

Reporte histórico posterior, fuera de R: `target/surefire-reports/TEST-com.davidrr.security.auth.coordination.AuthenticationBudgetConservationTest.xml`. Contiene 2 pruebas, 2 errores, 0 fallos y 0 omitidos: NoClassDefFoundError y LinkageError por definición duplicada. No se ha establecido un identificador de ejecución correlacionado con invocación y código de salida; no se atribuyen comando ni salida global. No acredita sensibilidad al reinicio ni invalida retroactivamente la suite histórica anterior. No se ejecutó T-02 en esta intervención.

## Integridad verificada en esta intervención

Hashes SHA-256 calculados con PowerShell Get-FileHash sobre los archivos locales existentes; no son hashes publicados ni evidencia de custodia permanente.

| Archivo | SHA-256 |
|---|---|
| T-03: TransactionalLoginTest.java | `ae5c6c38f5b1a8311db7ed54492154a68e17d16f9f66849136432fd79f8725b8` |
| T-02: AuthenticationBudgetConservationTest.java | `981217d68cce8a4a9adbe294722a39b9bbd99381da38c9b03483485d76844c90` |
| ci/baselines/security-core-0.4.0.jar | `8d42c42359160d48dd79b6d1f5b042dd8a7b3d9e37ac5a1ab6ed3a2d9f3f4e22` |
| R/full/execution.log | `880249d4c180795db94eef85788133a1110671a4114c49171c3e6810b72dcc24` |
| R/full/xml/TEST-com.davidrr.security.auth.coordination.TransactionalLoginTest.xml | `746ed3f4ce636a88f03c9923041584e927ddd4ea493b27cb455e4a85145d27c7` |
| R/retained-xml-reruns/positive/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `e066fd376ec5c19999a2f68d024ae7b47b6679bc6b1c5e23a675a71411372f10` |
| R/retained-xml-reruns/adversarial/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `728243840d43a8669cecf8f428953acd7abb9e67bd2f12573f757bb844f1bf47` |
| R/retained-xml-reruns/class/xml/TEST-com.davidrr.security.auth.coordination.TransactionalRefreshTest.xml | `20d91829cafd1a7264dba70d304bd6168a445fd41d45d776cd149034e9a2e0ba` |
| R/compatibility/summary.txt | `610e00d5685da2e717fbc8e183b2ef6abce94785ea97526f3b46bf7d58af0950` |
| R/t01-complete.diff | `6d0092b6dde9086728ae87396987d530ed581a1cf354ca1ca6f5e77a43ea9c5b` |
| target/surefire-reports/TEST-com.davidrr.security.auth.coordination.AuthenticationBudgetConservationTest.xml | `88629a221a31693fd4e6aab749cd7b0519022abe60432b6606bc51e04fdd2f94` |

La evidencia generada en esta intervención es documental: preflight Git y hashes coincidentes, inspección de reportes históricos, cotejo del diff T-01 archivado, verificación de referencias existentes y revisión de las diferencias documentales. No se generaron nuevas ejecuciones de tests. La validación final comprende git diff --check, whitespace de ambos documentos sin seguimiento, hashes de T-02/T-03 y estado Git con staging vacío.

## Límites y decisión

Según `xml-provenance.txt`, el clean histórico eliminó los XML de las primeras ejecuciones focalizadas; no se les atribuyen los XML de las repeticiones. La suite completa conservó sus XML antes de esas repeticiones.

Los 1.274 tests describen una ejecución anterior a T-02; no certifican el árbol experimental actual completo. El diff T-01 archivado coincide con el local y el hash T-03 coincide con input-hashes.txt y final-hashes.txt; esto aporta correlación local, no una atestación independiente del entorno.

logs/ y target/ están ignorados por Git. Estos documentos contienen referencias y hashes, no un archivo permanente de los logs en Git; las rutas pueden desaparecer. Debe preservarse la disponibilidad de las evidencias antes de integrar.

Cierre técnico sintético favorable para T-01 y T-03; integración pendiente. GO para preparar integración selectiva de T-01, instrumentación, T-03 y los dos documentos, excluyendo T-02. La integración requiere conservar evidencia revisable.

El coordinador y el issuer se ejercitan sobre fixtures sintéticos: registro, estado duradero y ACK locales simulados. No se certifican persistencia física, recuperación tras caída, constraints/fencing reales, todos los writers, multinodo ni pérdida real de conexión/ACK. C29 sigue pendiente y sin certificar; no se inicia.
