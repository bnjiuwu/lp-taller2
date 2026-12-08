# DSL de Reglas de Firewall y Filtrado de Tráfico en Scala

Prototipo desarrollado para la asignatura **Lenguajes de Programación** (Ingeniería Civil en Computación e Informática). Implementa un Lenguaje Específico de Dominio (DSL) embebido para analizar y validar reglas de firewall mediante **Extractor Objects (`unapply`)** y **clases implícitas de valor (`implicit class ... extends AnyVal`)** en **Scala 2.13.14**.

## Gramática Formal (EBNF ISO/IEC 14977)

Tras la fase léxica previa (eliminación de espacios extremos con `trim` y normalización de mayúsculas en palabras clave), el analizador reconoce exactamente el siguiente lenguaje:

```ebnf
regla     = accion , sep , protocolo , sep , punto_red , sep , "->" , sep , punto_red ;
accion    = "ALLOW" | "DENY" ;
protocolo = "TCP" | "UDP" | "ICMP" ;
punto_red = direccion , [ ":" , puerto ] ;
direccion = octeto , "." , octeto , "." , octeto , "." , octeto , [ "/" , cidr ] ;
octeto    = "0".."255" ; (* acepta ceros a la izquierda, ej. "001" *)
cidr      = "0".."32" ;
puerto    = "0".."65535" ;
sep       = ws , { ws } ;
ws        = " " | "\t" | "\n" | "\r" ;