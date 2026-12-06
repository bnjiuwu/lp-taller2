# DSL de Reglas de Firewall y Filtrado de Tráfico en Scala

Prototipo desarrollado para la asignatura **Lenguajes de Programación** (Ingeniería Civil en Computación e Informática). Implementa un Lenguaje Específico de Dominio (DSL) embebido para analizar y validar reglas de firewall mediante **Extractor Objects (`unapply`)** y **clases implícitas de valor (`implicit class ... extends AnyVal`)** en **Scala 2.13.14**.

## Gramática EBNF

```ebnf
regla     ::= accion, espacios, protocolo, espacios, punto_red, espacios, "->", espacios, punto_red ;
accion    ::= "ALLOW" | "DENY" ;
protocolo ::= "TCP" | "UDP" | "ICMP" ;
punto_red ::= direccion, [ ":", puerto ] ;
direccion ::= octeto, ".", octeto, ".", octeto, ".", octeto, [ "/", cidr ] ;
octeto    ::= "0".."255" ;
cidr      ::= "0".."32" ;
puerto    ::= "0".."65535" ;
