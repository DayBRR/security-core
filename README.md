# Security Core

Candidato local **0.5.0** de la biblioteca `com.davidrr:security-core`.
La preparación local no implica publicación ni disponibilidad en Maven Central.

El perfil MVP cubre autenticación bearer JWT stateless, validación de firma y
claims en `JwtService`, y consulta del estado y permisos actuales de la cuenta
por petición. El consumidor configura explícitamente su cadena de seguridad,
rutas, proveedor de identidad y política HTTP.

```xml
<dependency>
  <groupId>com.davidrr</groupId>
  <artifactId>security-core</artifactId>
  <version>0.5.0</version>
</dependency>
```

La composición candidata validada usa **Java 17, Spring Boot 4.1.4 OSS,
Framework 7.0.12, Security 7.1.4, Jackson 3.1.10 y 2.21.10**
(annotations 2.21). Tomcat Core/WebSocket se declaran solo para tests;
el consumidor elige y mantiene su contenedor.

Consulta las [notas de 0.5.0 y el ejemplo de integración](docs/releases/0.5.0.md)
para configurar JWT, registrar el filtro una sola vez, aplicar errores seguros
y revisar la matriz y los riesgos residuales de dependencias.

## Alcance y compatibilidad

| Plataforma | Estado |
|---|---|
| Java 17 + Boot 4.1.4 + dependencias corregidas | Candidato validado en la composición descrita |
| Boot 3.5.8 | Compatibilidad funcional limitada; no certificado como configuración segura |
| Otros Boot 3.x y Boot 4.x | No certificados |

API/ABI y consumidores legacy se verifican contra el baseline histórico 0.4.0;
ese resultado no garantiza compatibilidad universal entre Spring 6 y Spring 7.
JJWT 0.11.5 sigue señalado por un aviso de descompresión. Las entradas revisadas
de Core rechazan compresión antes del parser; la dependencia no está parcheada.

El MVP no ofrece refresh avanzado, sesiones autenticadas, revocación universal,
rotación ni C29. Las clases legacy permanecen por compatibilidad y su presencia
no certifica ni activa esas capacidades. Los despliegues no probados requieren
validación propia.

## Contratos de integración

- [Alcance del MVP](docs/REL-001-02-mvp-contract.md).
- [Adaptador bearer opt-in M2](docs/REL-001-04-m2-bearer-adapter.md).
- [Errores y aceptación HTTP M3](docs/REL-001-05-m3-errors-acceptance.md).

Autor: [David Ruiz](https://www.davidrr.com).
