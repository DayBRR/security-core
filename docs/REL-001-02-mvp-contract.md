# REL-001-02 — Contrato de alcance del MVP Security Core 0.5.0

**Estado:** contrato de alcance aprobado para planificación. No constituye certificación de implementación ni autorización para implementar o activar capacidades en consumidores.

**Base:** `main` en `2deeb58f02366693dc2fc36f04a365548833769e`, que incluye PR #20 y PR #21. Fecha de incorporación documental: 26/12/2026.

**Plataforma objetivo:** Java 17 y Spring Security servlet, sobre Spring Boot.

Este documento define un perfil mínimo soportado como objetivo de 0.5.0. Las capacidades y pruebas pendientes se describen como trabajo futuro: aprobar el alcance no acredita que estén implementadas, verificadas o publicadas. Su incorporación no autoriza cambios productivos, de tests, POM, workflows, endpoints, consumidores o migraciones, ni inicia C29.

## 1. Alcance soportado de 0.5.0

El perfil MVP proporcionará autenticación de API mediante access JWT y una composición Spring explícita. Solo podrá anunciarse como soportado después de cumplir los criterios de aceptación de este contrato.

| ID | Capacidad soportada | Contrato mínimo |
|---|---|---|
| MVP-01 | Autenticación de credenciales | Delegada a `AuthenticationManager` y proveedores estándar o propios del consumidor. Core no define entidades ni endpoints |
| MVP-02 | Emisión de access JWT | Solo después de autenticación satisfactoria y comprobación de cuenta utilizable |
| MVP-03 | Validación de access JWT | Firma válida, issuer esperado, sujeto válido y expiración vigente, con validación completa centralizada en `JwtService` |
| MVP-04 | Autenticación bearer | Únicamente mediante `Authorization: Bearer`; sin fallback a cookies, parámetros o formularios |
| MVP-05 | Estado de cuenta | Consulta actual del proveedor durante cada autenticación bearer; rechazo de cuentas ausentes, deshabilitadas, bloqueadas o expiradas |
| MVP-06 | Autorización | Autoridades actuales proporcionadas por el consumidor y evaluadas mediante Spring Security |
| MVP-07 | Errores controlados | Rechazo seguro, clasificación coherente y respuestas sin secretos ni causas internas |
| MVP-08 | Configuración por aplicación | Clave, issuer, duración, rutas y proveedores explícitos |

El perfil no requiere refresh store, registro de usuarios, journal, JPA ni los SPI transaccionales nuevos para arrancar.

### 1.1. Componentes reutilizables

Se reutilizan:

- `JwtService`, su biblioteca JWT y el formato de access token compatible.
- `UserProvider` y la posibilidad de adaptarlo a `UserDetailsService`.
- `ApiError`, códigos existentes y escritores HTTP seguros.
- `AuthenticationManager`, `AuthenticationProvider`, `PasswordEncoder` y autorización de Spring.
- Infraestructura existente de tests y compatibilidad.

Se propone un adaptador bearer MVP pequeño, creado explícitamente y sin `@Component`. Reutilizará `JwtService` y los escritores existentes. Su separación permite definir el tratamiento de contextos del perfil MVP conservando el contrato de contexto del filtro legacy.

La validación completa del token, incluida la comprobación final de vigencia, pertenece a `JwtService`. El adaptador solo resuelve la cabecera, delega la validación, consulta el proveedor y construye la autenticación. No se duplican parsers, reglas de validación JWT ni bibliotecas, y no se introduce otro framework de autenticación.

### 1.2. Correcciones estrictamente necesarias

Antes de declarar soportado el perfil deberán cerrarse:

1. Comprobación de flags de cuenta antes de autenticar o emitir mediante el flujo soportado.
2. Validación de configuración JWT y tratamiento controlado de claims inválidos, centralizados en `JwtService`.
3. Ausencia de aceptación por un contexto autenticado residual.
4. Registro único del filtro en la composición elegida.
5. Tratamiento seguro de fallos de identidad y dependencia.
6. Eliminación de mensajes de excepción o entradas sin sanear de las respuestas y logs afectados.

Los nombres de componentes y firmas nuevos de este documento son propuestas de implementación. La aprobación del alcance no aprueba unilateralmente nuevas firmas ni cambios en las API existentes.

## 2. Exclusiones y garantías no prometidas

| Capacidad | Tratamiento en 0.5.0 |
|---|---|
| Refresh y rotación persistente | Fuera del perfil MVP soportado. Las API existentes permanecen empaquetadas por compatibilidad |
| Logout y revocación | No se ofrece revocación persistente dentro del perfil. Eliminar el token del cliente no invalida otras copias |
| Registro de usuarios | Responsabilidad del consumidor. Los contratos legacy se conservan |
| Sesiones administrativas y catálogo | Fuera del perfil MVP |
| SPI transaccionales y coordinadores nuevos | Se conservan; su presencia en el JAR no acredita una integración física válida |
| C29 | Pendiente de certificación física y fuera de este release mínimo |
| Recuperación multinodo y restore avanzado | No soportados por este perfil |

No se promete:

- Invalidación universal e inmediata de JWT por logout o cambio de contraseña.
- Revisionado de seguridad, máximo absoluto de sesión o deduplicación durable.
- Atomicidad conjunta de cuenta, sesiones, tokens y evidencia.
- Garantías físicas de timeout, rollback, UNKNOWN o recuperación multinodo.
- Que un JWT anterior permanezca invalidado después de reactivar una cuenta.

El sujeto debe ser estable y no reasignarse mientras puedan existir tokens válidos. Si un consumidor necesita garantías superiores, deberá adoptar y validar el mecanismo correspondiente.

**Una funcionalidad excluida no puede mantenerse activa y anunciarse como segura únicamente mediante una advertencia documental.** Empaquetar API por compatibilidad no certifica el camino legacy ni lo convierte en funcionalidad soportada del perfil MVP.

## 3. Responsabilidades

| Responsabilidad | Security Core | Consumidor |
|---|---|---|
| Credenciales | Integración con mecanismos Spring | Proveedor, usuarios, credenciales y codificación persistida |
| Identidad | Trabajar con sujeto textual y `UserDetails` | Mapeo estable y correspondencia con su identidad |
| Estado | Comprobar el resultado actual del proveedor | Obtener y mapear correctamente los flags reales |
| Autoridades | Copiarlas y entregarlas a Spring | Definir permisos, roles y reglas de negocio |
| JWT | Emisión y validación completa del perfil en `JwtService` | Clave, issuer, duración y custodia |
| HTTP | Componentes integrables y errores seguros | Rutas, cadenas, CORS y endpoints |
| Persistencia | Ninguna obligatoria para el MVP | Implementación y fiabilidad del proveedor |
| Operación | Límites documentados | HTTPS, protección del login, despliegue y observabilidad |

No se imponen entidades de Grind Protocol, identificadores `Long`, roles `ADMIN/USER`, PostgreSQL ni JPA. Security Core no adquiere dependencias hacia Grind Protocol, Meeplarium u otros consumidores.

Un consumidor puede aportar:

- `UserDetailsService`, adaptado a `UserProvider`; o
- una implementación propia de `UserProvider`.

Puede usar un `AuthenticationProvider` propio para login. Esto no sustituye la obligación de disponer de una consulta de estado para bearer.

### 3.1. Contrato del proveedor de estado

Para el perfil MVP:

- Se consulta una vez por intento bearer válido que alcance esta etapa.
- La ausencia de usuario se expresa mediante el mecanismo estándar acordado.
- Una cuenta encontrada pero no utilizable se distingue internamente de un token inválido.
- La indisponibilidad conocida se distingue de credenciales incorrectas y de una cuenta no utilizable.
- No se permite continuar con un usuario anterior ante un fallo.
- Core no añade caché positiva.
- Los flags de `UserDetails` deben representar el estado real del consumidor, incluidos habilitación, bloqueo y expiraciones aplicables.
- Las autoridades proceden del proveedor, no del claim `roles`.

No se certifica con ello la consistencia física de cualquier adaptador, réplica o caché externa. Cada consumidor debe demostrar su comportamiento mediante pruebas de integración.

## 4. Composición Spring propuesta

La activación es explícita. No se recomienda escanear indiscriminadamente `com.davidrr.security` para activar este perfil.

| Componente | Responsable |
|---|---|
| `AuthenticationManager` y proveedores de credenciales | Consumidor |
| `UserProvider` o adaptación de `UserDetailsService` | Consumidor |
| `JwtService` configurado | Core, importado explícitamente |
| Adaptador bearer MVP | Core, instalado explícitamente |
| Escritores de errores | Componentes reutilizados, configurados explícitamente |
| `SecurityFilterChain` y matchers | Consumidor |
| Prevención del registro servlet independiente del filtro | Composición del consumidor |

La integración inicial será pequeña y agnóstica: importación o creación explícita de los componentes necesarios, sin imponer un starter, auto-configuración general, nuevas entidades o múltiples módulos.

### 4.1. Reglas de la cadena

1. El segmento protegido tiene un único aceptador de bearer MVP.
2. No utiliza autenticación recuperada de `HttpSession`, remember-me, Basic u otro mecanismo alternativo.
3. Utiliza política stateless y repositorio de contexto que no recupere autenticaciones anteriores.
4. El filtro actúa después de establecer el contexto y antes de autenticación anónima y autorización.
5. Una autenticación previa no evita validar el bearer.
6. El contexto instalado se limpia al finalizar, también ante errores.
7. Si el filtro es un bean, su registro servlet automático se desactiva cuando ya está instalado en Spring Security.
8. No se mezclan el filtro legacy y el MVP para aceptar las mismas rutas.
9. Las rutas públicas son explícitas, por método y patrón. No se incorporan automáticamente `/auth/**`, documentación o consola H2.
10. Pueden existir otras cadenas, siempre que sus límites estén definidos y no proporcionen un bypass del segmento MVP.

La primera aceptación cubrirá peticiones servlet síncronas. Otros dispatchers o flujos asíncronos no quedan certificados implícitamente; una ruta declarada protegida no puede eludir la composición.

### 4.2. Procesamiento bearer

```text
Cabecera
  → validación de forma y límites
  → validación JWT completa en JwtService
  → consulta actual de identidad
  → comprobación de estado y autoridades
  → comprobación final de vigencia delegada en JwtService
  → autenticación Spring
  → autorización del consumidor
```

Reglas:

- Cabecera ausente: continúa sin autenticar; Spring decide según la ruta.
- Bearer presente e inválido: rechazo controlado, sin fallback.
- Cabeceras de autorización duplicadas o ambiguas: rechazo.
- El token compacto tiene un límite documentado; se propone un máximo de 8.192 caracteres, cuya aplicación se verificará con tests de frontera.
- Los errores de autenticación no deben capturar y reclasificar excepciones del negocio ejecutado posteriormente.
- Las credenciales JWT no se conservan en el objeto de autenticación.

### 4.3. Configuración

El perfil exige explícitamente:

- `security.jwt.secret-key`.
- `security.jwt.issuer`.
- `security.jwt.expiration`, conservando la unidad existente en milisegundos.

La duración debe ser positiva y representable. Las claves deben ser válidas para el mecanismo utilizado y no proceder de valores de ejemplo.

Cada aplicación utiliza issuer y material de firma propios. El perfil no admite reutilización indiscriminada de claves entre proyectos.

El default legacy `code-diary` no constituye configuración suficiente del perfil MVP. Los defaults históricos se distinguen de los requisitos de activación del nuevo perfil.

Para un segmento exclusivamente bearer, CSRF puede configurarse conforme a ese canal. Esta decisión no se extiende a endpoints que acepten cookies como autoridad.

### 4.4. Clasificación de fallos y semántica HTTP

Se distinguen internamente tres causas: credenciales inválidas, cuenta no utilizable y dependencia indisponible. No se convertirán todos los fallos en credenciales incorrectas, ni la indisponibilidad en permiso para autenticar.

| Causa | Tratamiento requerido | Correspondencia HTTP propuesta, pendiente de validar con tests |
|---|---|---|
| Credencial inválida, malformada o expirada | Rechazo sin autenticar ni fallback | 401 |
| Cuenta ausente o no utilizable | Rechazo; causa interna diferenciada sin revelar existencia o estado al cliente | 401, con respuesta pública no enumerativa |
| Dependencia de seguridad indisponible, identificada de forma conocida | Fallo cerrado, sin reutilizar identidad anterior | 503 |
| Autoridad insuficiente después de autenticar | Denegar acceso al recurso | 403 |
| Fallo inesperado no clasificado | Fallo seguro sin causas internas ni autenticación parcial | 500 |

La semántica HTTP definitiva —status, códigos, cabeceras, cuerpo y comportamiento del cliente— se validará mediante tests focalizados y de integración antes de aceptar la implementación. La tabla no certifica handlers existentes ni autoriza a cambiar unilateralmente códigos o endpoints de Grind. Dos causas internas distintas pueden compartir una respuesta pública para evitar enumeración.

## 5. Contratos y compatibilidad legacy

Se mantienen:

- Firmas públicas, constructores y tipos existentes.
- DTOs y contratos JSON existentes.
- Unidades de propiedades.
- Baseline 0.4.0 y manifiestos históricos.
- Componentes legacy necesarios para sus composiciones actuales.

Las ampliaciones públicas necesarias serán aditivas y tendrán inventario revisado. No se añadirán métodos abstractos obligatorios a interfaces antiguas. No se eliminan ni modifican unilateralmente las API existentes.

La propuesta contempla:

- Una operación aditiva de validación completa y extracción del sujeto en `JwtService`, para que el adaptador MVP no duplique el parser ni las reglas JWT.
- Un adaptador bearer MVP explícito.

`generateToken(String, List<String>)` sigue siendo una operación de firma para código confiable; no autentica por sí misma ni consulta el estado de cuenta.

Se documentarán los cambios intencionados de seguridad: una cuenta no utilizable o una entrada inválida no conserva un comportamiento permisivo por compatibilidad. Tales cambios deberán autorizarse y verificarse en las unidades correspondientes.

No se retiran anotaciones, beans, rutas o defaults legacy como efecto lateral de introducir el perfil MVP.

**Compatibilidad API/ABI no implica adopción automática de configuración ni certificación productiva del camino legacy.**

### 5.1. Tratamiento de Grind Protocol

Grind utiliza actualmente refresh y cookies HttpOnly. Este documento:

- No autoriza eliminarlos, desactivarlos ni activarlos como parte del nuevo perfil.
- No autoriza modificar sus endpoints ni su cliente.
- No declara resueltos sus riesgos P0.
- No incorpora esos flujos al perfil soportado por el hecho de actualizar el JAR.
- No autoriza su uso productivo como parte del nuevo perfil sin las garantías correspondientes.

Integración gradual propuesta:

1. Mantener el comportamiento actual de Grind durante el trabajo, sin presentarlo como certificado.
2. Desarrollar y validar el perfil en un fixture independiente.
3. Preparar una adopción de Grind mediante un encargo separado y autorizado.
4. Elegir expresamente entre una adopción bearer acotada o conservar refresh con sus garantías básicas demostradas; no aplicar esa elección unilateralmente.
5. Validar estado de cuenta, cookies, errores y cliente antes de activar cambios.

No se activarán ambos caminos como fallback para las mismas rutas. La posibilidad de rollback no justifica volver a un comportamiento inseguro conocido.

## 6. Matriz de requisitos P0/P1

| ID | Prioridad | Requisito | Evidencia necesaria |
|---|---|---|---|
| P0-01 | P0 | JWT y configuración válidos | Tests de firma, issuer, sujeto, tiempo, claims incompletos y configuración inválida; todas las reglas JWT centralizadas en `JwtService` |
| P0-02 | P0 | Cuenta utilizable | Login/emisión y bearer rechazan flags inválidos y usuario ausente |
| P0-03 | P0 | Una composición efectiva | Tests de cadena, contexto residual, registro único y ausencia de mecanismos alternativos |
| P0-04 | P0 | Fallo cerrado | Proveedor caído o incoherente no autentica ni usa datos anteriores; causas internas diferenciadas |
| P0-05 | P0 | Errores y logs seguros | Estados y códigos HTTP validados mediante tests; sin tokens, contraseñas, claves o causas internas |
| P0-06 | P0 | Autoridades del consumidor | Cambio de permisos reflejado por el proveedor; claims de roles no conceden permisos |
| P1-01 | P1 | Activación mínima | Contexto arranca sin refresh, registro, JPA o journal |
| P1-02 | P1 | Reutilización independiente | Fixture sin clases de Grind, con principal y autoridades propios |
| P1-03 | P1 | Compatibilidad | API/ABI, consumidores legacy y contratos existentes satisfactorios |
| P1-04 | P1 | Release identificable | Versión 0.5.0, documentación, artefacto y evidencia correlacionados |

Refresh y protección del canal cookie son P0 adicionales si se decide activarlos como capacidades soportadas. No forman parte de estas unidades M1–M3 ni quedan autorizados por este documento.

## 7. Implementación incremental propuesta

Todas las pruebas siguientes son futuras. No se ejecutan por la aprobación o incorporación documental de este contrato.

Rutas Java relativas a `src/main/java/com/davidrr/security/`. Los nombres de nuevos archivos son propuestas sujetas a revisión al autorizar cada unidad.

| Unidad | Archivos afectados | Cambio mínimo y pruebas necesarias | Riesgo y compatibilidad | Criterio GO / NO-GO |
|---|---|---|---|---|
| M1.1 — JWT y configuración | `jwt/JwtService.java`; `JwtServiceContractTest` | Validar duración y claims; añadir validación completa del sujeto reutilizando el parser. Probar tokens válidos, inválidos, expirados y configuración inválida | Mantener constructores y métodos existentes; inventariar la adición pública. Evitar reglas JWT en el filtro | GO sin errores sin controlar ni pérdida de rechazo. NO-GO si cambia silenciosamente formato o unidades |
| M1.2 — Estado de cuenta | `jwt/JwtService.java`, `jwt/JwtAuthenticationFilter.java`; tests correspondientes | Comprobar flags antes de emitir por el flujo soportado y cuando el filtro legacy crea autenticación. Probar cada flag y ausencia de usuario | Endurecimiento intencionado y autorizado; no transforma el legacy en un perfil autoritativo | GO si una cuenta no utilizable no recibe autenticación por esos caminos. NO-GO si se omite un flag o se confía en un valor ficticio |
| M2.1 — Adaptador bearer MVP | Nuevo `spring/mvp/MvpBearerFilter.java`; tests focalizados | Implementar el flujo de 4.2, sin `@Component`, parser duplicado ni aceptación de contextos previos. Probar cabeceras, consulta, vigencia final y limpieza | Nueva API aditiva. No cambia la política de contexto del filtro legacy | GO si solo instala autenticación tras validar JWT y estado. NO-GO ante fallback, reglas JWT duplicadas o fuga de contexto |
| M2.2 — Composición explícita | Fixture Spring nuevo y documentación de configuración | Instalar cadena, contexto stateless y registro único. Probar ausencia de refresh store y mezcla inválida de aceptadores | No modificar unilateralmente `config/SecurityConfig.java` ni sus beans históricos | GO si el perfil mínimo arranca y las rutas protegidas no eluden el filtro. NO-GO con filtros duplicados o dependencias de sesión obligatorias |
| M2.3 — Consumidor independiente | Fixture de tests sin dependencias Grind | Principal propio, sujeto no ligado a `Long`, autoridades distintas y proveedor reemplazable | No crear otro producto ni introducir un framework de adaptadores | GO si funciona sin entidades, roles o persistencia de Grind. NO-GO si exige clases del consumidor inicial |
| M3.1 — Traducción de errores | Adaptador MVP; tests HTTP; escritores existentes reutilizados | Diferenciar credencial inválida, cuenta no utilizable y dependencia indisponible; validar la tabla HTTP de 4.4 mediante tests | Conservar códigos y campos existentes; no convertir excepciones de negocio en errores de autenticación. La correspondencia propuesta no se da por demostrada | GO si clasificación y respuesta son deterministas y sin detalles internos. NO-GO si todos los fallos se convierten en 401 o si se cambia el contrato del consumidor sin autorización |
| M3.2 — Logs seguros | Filtros afectados y tests de captura | Sustituir mensajes brutos por razones fijas; comprobar ausencia de credenciales y saneamiento de entradas registradas | Sin nuevo subsistema de auditoría ni cambios generales de logging | GO sin secretos, causas o entradas capaces de alterar el registro. NO-GO si se registra el token o el mensaje bruto de una excepción |
| M3.3 — Aceptación y compatibilidad | Tests de contexto/HTTP, comparador e inventario aditivo que corresponda | Integrar escenarios negativos y ejecutar posteriormente regresión completa y compatibilidad | No alterar baseline ni relajar oráculos históricos | GO con evidencias completas. NO-GO si solo pasan mocks aislados o faltan pruebas de composición |

Orden mínimo:

1. M1.1 y M1.2.
2. M2.1 con la traducción segura de M3.1.
3. M2.2 y M3.2.
4. M2.3.
5. M3.3.

No se considera publicable un estado intermedio con filtro instalado pero errores, composición o estado de cuenta incompletos. Cada unidad requiere autorización de implementación; este contrato no autoriza su ejecución.

## 8. Riesgos pendientes y límites

- Los adaptadores pueden devolver flags incorrectos o datos obsoletos. La responsabilidad de mapeo debe probarse en cada consumidor.
- La reactivación puede permitir JWT anteriores todavía vigentes; no hay revisión de seguridad en este perfil.
- El cambio de composición Spring requiere validación: no es una actualización transparente por dependencia.
- Las API legacy permanecen disponibles y pueden activarse mediante escaneo incorrecto. La integración soportada debe demostrar su aislamiento; no se consideran certificadas para producción.
- Las dependencias y la combinación Boot/Core del release necesitan revisión y validación antes de publicar.
- No se certifica cualquier cadena, filtro externo o dispatcher del contenedor.
- La custodia de claves, HTTPS y protección del endpoint público de login pertenecen al despliegue.
- Las funcionalidades de sesión no demostradas no pueden anunciarse como seguras para producción.
- La semántica HTTP propuesta necesita pruebas y revisión de compatibilidad; no se presupone que los handlers actuales la cumplan.

No se implementarán para resolver estos puntos C29 completo, revisionado obligatorio, nuevos stores, un starter general, múltiples módulos o una infraestructura distribuida. C29 permanece expresamente pendiente y no se inicia.

## 9. Criterios de aceptación del MVP

Se podrá proponer la publicación de 0.5.0 cuando:

1. Este alcance aprobado para planificación y la matriz de soporte estén reflejados en la documentación del release.
2. Todos los P0 y P1 definidos estén satisfechos.
3. El perfil arranque sin módulos de refresh o registro.
4. La composición tenga un único aceptador y registro efectivo.
5. JWT inválidos y cuentas no utilizables no alcancen recursos protegidos; la validación JWT completa esté centralizada en `JwtService`.
6. Un fallo del proveedor no autentique ni reutilice datos anteriores y se distinga de credenciales inválidas o cuenta no utilizable.
7. Las autoridades procedan del consumidor.
8. Los errores y logs cumplan las reglas de seguridad y la semántica HTTP definitiva esté validada mediante tests.
9. Pase el fixture independiente de Grind.
10. Pasen los tests nuevos, la regresión existente, API/ABI y consumidores legacy.
11. La revisión de dependencias no deje bloqueantes del alcance soportado.
12. El artefacto, documentación, configuración y evidencias identifiquen la misma versión.
13. La documentación distinga soporte MVP, compatibilidad legacy y capacidades no certificadas, sin presentar el legacy como certificado para producción.
14. No se atribuya certificación de C29 al release ni se active o elimine refresh de Grind sin autorización y garantías correspondientes.

Los 1.282 tests históricos son una base de regresión; no sustituyen estas comprobaciones ni fijan el número final de pruebas.

## 10. Decisión y límite de esta incorporación

GO para utilizar este contrato de alcance aprobado como base de planificación de Security Core 0.5.0. La implementación, activación y publicación permanecen condicionadas al cierre de los criterios anteriores y a sus autorizaciones específicas.

La incorporación documental no acredita correcciones P0 implementadas, pruebas nuevas satisfactorias, integración de consumidores ni certificación de C29. No modifica ni activa el flujo de autenticación, refresh o cookies de Grind Protocol.
