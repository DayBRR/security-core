# REL-001-05 / M3 — Errores seguros y aceptación del MVP

Implementación de M3 sobre `31986367f954e6b9020de94c8f124a893af0a186`, conforme a [REL-001-02](REL-001-02-mvp-contract.md), con el [adaptador M2](REL-001-04-m2-bearer-adapter.md). No prepara ni publica el release 0.5.0. La versión y el POM permanecen intactos.

## Clasificación y política HTTP validada

El adaptador no escribe respuestas ni instala cadenas globales: entrega excepciones saneadas al `AuthenticationFailureHandler` elegido por el consumidor. La siguiente política se valida en `MvpBearerAcceptanceTest`, con `JwtService`, un proveedor reemplazable, un principal propio y una cadena Spring Security reales, sin mocks de autenticación.

| Situación | Clasificación interna y diagnóstico fijo | HTTP de la composición validada |
|---|---|---|
| Cabecera ausente | Continúa sin autenticación; `MVP_AUTH_BEARER_ABSENT` en DEBUG | Ruta protegida: 401 por el entry point; una ruta pública puede continuar |
| Transporte o JWT inválido, firma inválida o issuer distinto | `BadCredentialsException`; `MVP_AUTH_TOKEN_INVALID` | 401 |
| JWT expirado | Marcador privado de `BadCredentialsException`; `MVP_AUTH_TOKEN_EXPIRED` | 401 |
| Proveedor devuelve null o lanza `UsernameNotFoundException` | Familia `AccountStatusException`; `MVP_AUTH_IDENTITY_ABSENT` | 401 |
| Cuenta deshabilitada, bloqueada, cuenta expirada o credenciales de cuenta expiradas | Familia `AccountStatusException`; `MVP_AUTH_ACCOUNT_DISABLED`, `MVP_AUTH_ACCOUNT_LOCKED`, `MVP_AUTH_ACCOUNT_EXPIRED` o `MVP_AUTH_ACCOUNT_CREDENTIALS_EXPIRED` | 401 |
| Indisponibilidad conocida comunicada por `UserProvider` con `AuthenticationServiceException`, sin ser `InternalAuthenticationServiceException` | `AuthenticationServiceException` saneada; `MVP_AUTH_DEPENDENCY_UNAVAILABLE` | 503 |
| `InternalAuthenticationServiceException`, otro fallo inesperado del proveedor/adaptador o datos/accesores incoherentes | `InternalAuthenticationServiceException` saneada; `MVP_AUTH_INTERNAL_ERROR` | 500 |
| Autenticación válida sin la autoridad actual requerida | Autorización de Spring | 403 |

La indisponibilidad conocida debe expresarse explícitamente en el proveedor. Una excepción arbitraria de programación no se considera prueba de indisponibilidad temporal. Una excepción `BadCredentialsException` lanzada por la consulta o por los accesores de autoridades del proveedor tampoco se convierte en un JWT inválido.

Todas las excepciones entregadas al callback tienen mensajes fijos sin datos externos y sin causa adjunta. Los marcadores privados mantienen las familias Spring de M2 y no añaden API pública; los consumidores no deben depender de nombres de clases privadas ni analizar mensajes para tomar decisiones.

Las respuestas 401 no distinguen existencia, estado de cuenta, expiración ni detalle del token. Comparten status, código, mensaje, cuerpo y cabecera `WWW-Authenticate: Bearer`, salvo el timestamp. No se incluyen `error_description`, identificadores, detalles de firmas, configuración, nombres de excepciones o trazas. Los tests fijan el reloj del escritor para comparar los cuerpos completos byte a byte. Esto no promete igualar tiempos de respuesta ni ocultar diferencias inevitables entre una validación de JWT y una consulta al proveedor.

En la composición de ejemplo se reutiliza el escritor opt-in `AccountAuthenticationFailureHandler`, que produce el DTO y los códigos ya existentes:

| HTTP | Código | Mensaje |
|---|---|---|
| 401 | `AUTH_UNAUTHORIZED` | `No autorizado` |
| 403 | `AUTH_FORBIDDEN` | `Acceso denegado` |
| 503 | `SECURITY_DEPENDENCY_UNAVAILABLE` | `Servicio de seguridad no disponible` |
| 500 | `SECURITY_INTERNAL_ERROR` | `Error interno` |

El cuerpo es JSON UTF-8 con `timestamp`, `status`, `error`, `code`, `message` y `path`. El path se fija a `/`: nunca se copia la URL, query string ni cabeceras del cliente. Los errores 403/503/500 no envían un challenge bearer. No se inventa una estimación de recuperación mediante `Retry-After`.

## Adaptación explícita en el consumidor

El siguiente fragmento pertenece a la configuración del consumidor. No constituye un bean ni una cadena autoactivada por Security Core. El `ObjectMapper` debe tener soporte para `Instant`, como el mapper de Boot con Java Time. Solo se reutiliza el escritor: no se activan los filtros, verificadores ni SPI del canal autoritativo.

```java
var writer = new AccountAuthenticationFailureHandler(mapper, Clock.systemUTC());
AuthenticationFailureHandler failures = (request, response, failure) -> {
    // La subclase debe evaluarse antes que AuthenticationServiceException.
    if (failure instanceof InternalAuthenticationServiceException) {
        writer.writeUnexpectedFailure(request, response);
    } else if (failure instanceof AuthenticationServiceException) {
        writer.write(request, response, new AuthoritativeAuthenticationServiceException());
    } else if (failure instanceof BadCredentialsException || failure instanceof AccountStatusException) {
        writer.write(request, response, new BadCredentialsException("Unauthorized"));
    } else {
        writer.writeUnexpectedFailure(request, response);
    }
};
var bearer = new MvpBearerFilter(jwt, users, failures); // inline: no es un bean servlet

http.securityContext(c -> c.securityContextRepository(new NullSecurityContextRepository())
                           .requireExplicitSave(true))
    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
    .requestCache(AbstractHttpConfigurer::disable)
    .csrf(AbstractHttpConfigurer::disable) // solo para este segmento exclusivamente bearer
    .httpBasic(AbstractHttpConfigurer::disable)
    .formLogin(AbstractHttpConfigurer::disable)
    .logout(AbstractHttpConfigurer::disable)
    .exceptionHandling(e -> e.authenticationEntryPoint((request, response, ignored) ->
            writer.write(request, response, new BadCredentialsException("Unauthorized")))
        .accessDeniedHandler(writer))
    .addFilterBefore(bearer, AnonymousAuthenticationFilter.class);
// El consumidor define deliberadamente securityMatcher, rutas públicas y autorización.
```

La prueba de aceptación incluye otra integración válida con respuestas vacías y solo status: el adaptador no impone JSON ni un formato global. Si se usa un escritor propio, debe conservar la clasificación segura, evitar copiar request/excepciones y detener el flujo tras el fallo. Las excepciones de los handlers y del negocio posterior no se capturan como credenciales inválidas; el contexto se limpia igualmente. El tratamiento HTTP general del negocio y del contenedor sigue siendo responsabilidad de la aplicación.

## Logging seguro

`JwtService` no registra tokens ni claims. M2 registra únicamente los códigos anteriores, con WARN para rechazo/fallo y DEBUG para bearer ausente. No añade un sistema de auditoría, identificadores, parámetros ni stack traces. No registra éxitos con datos del principal. El contexto queda limpio al salir y la autenticación no retiene el JWT como credencial.

Se corrige una filtración legacy concreta: `JwtAuthenticationFilter` ya no registra `ex.getMessage()` de excepciones JWT/argumentos; registra únicamente `JWT_REJECTED`. Se conservan su continuación de cadena, política de contexto y clasificación legacy. No se alteran sus respuestas, beans, constructores ni contratos. Los diagnósticos del proveedor que el legacy propaga a su llamador conservan su contrato anterior y no deben serializarse por aplicaciones consumidoras.

La captura de logs de M3 activa TRACE para el paquete Core y comprueba mensajes fijos, ausencia de throwable adjunto y de tokens, cabeceras, claves, contraseñas, claims, datos de proveedor y CR/LF. `JwtSafeLoggingTest` inyecta mensajes arbitrarios en la frontera del parser para demostrar que el legacy no los registra. Los parsers reales se prueban separadamente en aceptación y en las regresiones M1/M2.

No se puede controlar el logging que haga una implementación externa de `UserProvider`, un proxy, un access log o una configuración DEBUG/TRACE de Spring que imprima request/principales. Esas configuraciones deben revisarse en el despliegue. Los códigos de rechazo pueden producir volumen bajo tráfico hostil; no se añade throttling ni telemetría en esta unidad.

## Cobertura de aceptación y compatibilidad

- Cuenta activa, JWT real válido, principal textual independiente y autoridades actuales; credenciales nulas.
- 401 homogéneo para ausencia, JWT inválido/expirado, firma/issuer incorrectos, identidad ausente y cada flag de cuenta.
- Mismo JWT: permiso actualizado produce 403; deshabilitación produce rechazo en la petición siguiente.
- Autenticación residual instalada después del filtro de contexto: nunca evita revalidar; una sesión almacenada, cookies o parámetros tampoco autentican.
- Indisponibilidad conocida produce 503; fallos internos, identidad incoherente y accesores defectuosos producen 500; sin ejecución del endpoint ni autenticación parcial.
- Recuperación de dependencia: una cuenta posteriormente deshabilitada continúa rechazada.
- Cuerpo y cabeceras sin secretos ni datos del request, incluso con entradas y excepciones que contienen CR/LF.
- Una cadena stateless con un único M2 inline, sin registro automático del filtro como bean servlet ni aceptadores legacy/Basic/remember-me para el segmento. El filtro adicional de identidad residual es un inyector exclusivo del test.
- Arranque sin refresh store ni persistencia. El consumidor del fixture no impone IDs numéricos, roles ni entidades de Grind o Meeplarium.
- Se conservan íntegros catálogo cerrado, baseline 0.4.0, comparadores, pruebas negativas y ambos consumidores legacy. No se introduce API pública nueva.

Los comandos, resultados, XML, logs y hashes de cada validación se conservan fuera de Git y se identifican en el informe de entrega.

## Límites para el release

Esta aceptación cubre peticiones servlet síncronas de la composición demostrada. Cada aplicación debe verificar sus matchers, inventario de filtros real, registro servlet único, proveedores, HTTPS, login y configuración explícita de clave/issuer/duración. No certifica otros dispatchers, flujos asíncronos ni cadenas o contenedores arbitrarios.

No se añaden refresh, rotación, sesiones autenticadas, revocación física, persistencia, Redis, cachés ni C29. Deshabilitar una cuenta se observa en la siguiente consulta; no existe atomicidad con el negocio posterior ni revocación universal de JWT. Reactivar una cuenta puede readmitir JWT aún vigentes.

El cierre técnico de M3 no equivale a autorización de publicación ni a certificación de un consumidor productivo. Permanecen para el release la revisión de dependencias, la identificación/versionado del artefacto y la aceptación del despliegue consumidor, con sus respectivas autorizaciones.