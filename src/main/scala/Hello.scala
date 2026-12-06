package cl.universidad.lp.firewall

// ============================================================================
// 1. MODELO DE DOMINIO (AST del DSL de Reglas de Firewall)
// ============================================================================
object modelo {

  /** Accion de filtrado permitida por el firewall. */
  sealed trait Accion
  case object Allow extends Accion
  case object Deny  extends Accion

  /** Protocolo de transporte o red soportado por la gramatica. */
  sealed trait Protocolo
  case object Tcp  extends Protocolo
  case object Udp  extends Protocolo
  case object Icmp extends Protocolo

  /** Direccion IPv4 representada por sus 4 octetos (0..255) y mascara CIDR opcional (0..32). */
  final case class Direccion(
      octeto1: Int,
      octeto2: Int,
      octeto3: Int,
      octeto4: Int,
      cidr: Option[Int]
  ) {
    override def toString: String = {
      val ip = s"$octeto1.$octeto2.$octeto3.$octeto4"
      cidr.fold(ip)(mascara => s"$ip/$mascara")
    }
  }

  /** Punto de conexion de red: direccion IPv4 y puerto opcional (0..65535). */
  final case class PuntoRed(direccion: Direccion, puerto: Option[Int]) {
    override def toString: String =
      puerto.fold(direccion.toString)(p => s"$direccion:$p")
  }

  /** Nodo raiz del AST que representa una regla de firewall sintactica y semanticamente valida. */
  final case class ReglaFirewall(
      accion: Accion,
      protocolo: Protocolo,
      origen: PuntoRed,
      destino: PuntoRed
  ) {
    override def toString: String =
      s"ReglaFirewall($accion, $protocolo, $origen -> $destino)"
  }
}

// ============================================================================
// 2. ANALIZADOR SINTACTICO BASADO EN EXTRACTOR OBJECTS (unapply)
// ============================================================================
object parser {
  import modelo._

  /** Convierte de forma segura un String decimal no negativo a Int sin lanzar excepciones. */
  private def parseEnteroEstricto(texto: String): Option[Int] =
    if (texto.nonEmpty && texto.forall(_.isDigit)) texto.toIntOption
    else None

  /** Extractor parametrico para validar y descomponer direcciones IPv4 con CIDR opcional. */
  object DireccionExtractor {
    def unapply(raw: String): Option[Direccion] = {
      val partesCidr = raw.split("/", -1)
      if (partesCidr.length > 2) return None

      val ipStr = partesCidr(0)
      val cidrOpt: Option[Option[Int]] =
        if (partesCidr.length == 1) Some(None)
        else {
          parseEnteroEstricto(partesCidr(1))
            .filter(m => m >= 0 && m <= 32)
            .map(Some(_))
        }

      val octetosStr = ipStr.split("\\.", -1)
      if (octetosStr.length != 4) return None

      val octetosOpt = octetosStr.map(parseEnteroEstricto)
      if (octetosOpt.exists(_.isEmpty)) return None

      val octetos = octetosOpt.map(_.get)
      if (octetos.exists(o => o < 0 || o > 255)) return None

      cidrOpt.map { mascara =>
        Direccion(octetos(0), octetos(1), octetos(2), octetos(3), mascara)
      }
    }
  }

  /** Extractor parametrico para validar y descomponer puertos TCP/UDP (0..65535). */
  object PuertoExtractor {
    def unapply(raw: String): Option[Int] =
      parseEnteroEstricto(raw).filter(p => p >= 0 && p <= 65535)
  }

  /** Extractor auxiliar para el par <DIRECCION>[:<PUERTO>]. */
  object PuntoRedExtractor {
    def unapply(raw: String): Option[PuntoRed] = {
      val partes = raw.split(":", -1)
      partes match {
        case Array(DireccionExtractor(dir)) =>
          Some(PuntoRed(dir, None))
        case Array(DireccionExtractor(dir), PuertoExtractor(puerto)) =>
          Some(PuntoRed(dir, Some(puerto)))
        case _ =>
          None
      }
    }
  }

  /**
   * Extractor principal de la regla completa.
   * Politica de sensibilidad a mayusculas/minusculas (case-sensitivity):
   * Las palabras clave de accion (ALLOW/DENY) y protocolo (TCP/UDP/ICMP) se normalizan
   * a mayusculas (.toUpperCase) para tolerar entradas mixtas (ej. "allow tcp ..."),
   * manteniendo estricto el formato estructural y los rangos numericos.
   */
  object ReglaExtractor {
    def unapply(entrada: String): Option[ReglaFirewall] = {
      val limpia = entrada.trim
      if (limpia.isEmpty) return None

      // Se colapsan multiples espacios o tabulaciones consecutivas en un separador unico.
      val tokens = limpia.split("\\s+")
      if (tokens.length != 5 || tokens(3) != "->") return None

      val accionOpt: Option[Accion] = tokens(0).toUpperCase match {
        case "ALLOW" => Some(Allow)
        case "DENY"  => Some(Deny)
        case _       => None
      }

      val protoOpt: Option[Protocolo] = tokens(1).toUpperCase match {
        case "TCP"  => Some(Tcp)
        case "UDP"  => Some(Udp)
        case "ICMP" => Some(Icmp)
        case _      => None
      }

      (accionOpt, protoOpt, tokens(2), tokens(4)) match {
        case (Some(acc), Some(proto), PuntoRedExtractor(orig), PuntoRedExtractor(dest)) =>
          // Restriccion de dominio: ICMP opera en capa de red (capa 3) y no admite puertos.
          if (proto == Icmp && (orig.puerto.isDefined || dest.puerto.isDefined)) None
          else Some(ReglaFirewall(acc, proto, orig, dest))
        case _ =>
          None
      }
    }
  }

  /** Punto de entrada funcional del parser con diagnostico descriptivo de errores. */
  object ReglaParser {
    /*
     * Justificacion del tipo de retorno Either[String, ReglaFirewall]:
     * A diferencia de Option[ReglaFirewall], Either permite transportar en su rama izquierda (Left)
     * el motivo preciso del rechazo sintactico o semantico sin recurrir a excepciones impuras
     * (try/catch), preservando la transparencia referencial y facilitando la composicion funcional.
     */
    def analizar(entrada: String): Either[String, ReglaFirewall] = {
      val limpia = entrada.trim
      if (limpia.isEmpty) {
        return Left("Error sintactico: la regla esta vacia.")
      }

      val tokens = limpia.split("\\s+")
      if (tokens.length != 5 || tokens(3) != "->") {
        return Left(
          s"Error estructural: formato esperado '<ACCION> <PROTOCOLO> <ORIGEN> -> <DESTINO>', recibido '$limpia'."
        )
      }

      val accionValida = Set("ALLOW", "DENY").contains(tokens(0).toUpperCase)
      if (!accionValida) {
        return Left(s"Error lexico: accion invalida '${tokens(0)}'. Se esperaba ALLOW o DENY.")
      }

      val protoUpper = tokens(1).toUpperCase
      val protoValido = Set("TCP", "UDP", "ICMP").contains(protoUpper)
      if (!protoValido) {
        return Left(s"Error lexico: protocolo invalido '${tokens(1)}'. Se esperaba TCP, UDP o ICMP.")
      }

      val origValido = PuntoRedExtractor.unapply(tokens(2)).isDefined
      if (!origValido) {
        return Left(s"Error de direccion/puerto en origen: '${tokens(2)}' fuera de rango o mal formado.")
      }

      val destValido = PuntoRedExtractor.unapply(tokens(4)).isDefined
      if (!destValido) {
        return Left(s"Error de direccion/puerto en destino: '${tokens(4)}' fuera de rango o mal formado.")
      }

      // Invocacion central del Pattern Matching con el Extractor Object principal
      limpia match {
        case ReglaExtractor(regla) =>
          Right(regla)
        case _ if protoUpper == "ICMP" =>
          Left("Error semantico: el protocolo ICMP no admite especificacion de puertos.")
        case _ =>
          Left(s"Error desconocido al analizar la regla: '$limpia'.")
      }
    }
  }
}

// ============================================================================
// 3. SINTAXIS DE EXTENSION (Implicit Value Class con AnyVal)
// ============================================================================
object sintaxis {
  import modelo.ReglaFirewall
  import parser.ReglaParser

  /**
   * Clase implicita que enriquece el tipo estandar java.lang.String con el metodo
   * `.analizarRegla()`. Al extender `AnyVal`, el compilador de Scala (fases extmethods
   * y erasure) evita instanciar objetos envoltorio en el heap durante la ejecucion.
   */
  implicit class ReglaStringOps(private val raw: String) extends AnyVal {
    def analizarRegla(): Either[String, ReglaFirewall] =
      ReglaParser.analizar(raw)
  }
}

// ============================================================================
// 4. DEMOSTRACION Y MICROBENCHMARK ORIENTATIVO
// ============================================================================
object Hello {
  import sintaxis._

  def main(args: Array[String]): Unit = {
    println("=== DSL DE REGLAS DE FIREWALL EN SCALA ===")

    val ejemplos = List(
      "ALLOW TCP 192.168.1.10 -> 10.0.0.5:443",
      "DENY UDP 0.0.0.0/0 -> 172.16.0.0/16:53",
      "DENY TCP 203.0.113.7 -> 10.0.0.5:22",
      "allow icmp 192.168.1.1 -> 8.8.8.8",
      "PERMIT TCP 192.168.1.10 -> 10.0.0.5:80",
      "ALLOW ICMP 192.168.1.10 -> 8.8.8.8:80",
      "DENY TCP 256.0.0.1 -> 10.0.0.5:22",
      "ALLOW TCP 192.168.1 -> 10.0.0.5:443"
    )

    ejemplos.foreach { texto =>
      texto.analizarRegla() match {
        case Right(ast)  => println(f"[VALIDA]   $texto%-42s => $ast")
        case Left(error) => println(f"[INVALIDA] $texto%-42s => $error")
      }
    }
  }
}

object Benchmark {
  import parser.ReglaParser
  import sintaxis._

  /**
   * Nota metodologica: Este bloque constituye un microbenchmark orientativo basado en
   * System.nanoTime() para observar la ausencia de penalizacion por boxing en AnyVal.
   * No reemplaza a JMH (Java Microbenchmark Harness), herramienta requerida en produccion
   * para controlar dead-code elimination (DCE) y optimizaciones del compilador JIT C2.
   */
  def main(args: Array[String]): Unit = {
    val reglaMuestra = "ALLOW TCP 192.168.1.10/24 -> 10.0.0.5:443"
    val iteracionesCalentamiento = 100000
    val iteracionesMedicion      = 1000000

    // Fase de calentamiento (warm-up) para permitir compilacion JIT de HotSpot
    var i = 0
    while (i < iteracionesCalentamiento) {
      reglaMuestra.analizarRegla()
      ReglaParser.analizar(reglaMuestra)
      i += 1
    }

    // Medicion 1: Llamada directa sobre el objeto parser
    val inicioDirecta = System.nanoTime()
    var j = 0
    var accDirecta = 0
    while (j < iteracionesMedicion) {
      if (ReglaParser.analizar(reglaMuestra).isRight) accDirecta += 1
      j += 1
    }
    val tiempoDirectaNs = System.nanoTime() - inicioDirecta

    // Medicion 2: Llamada mediante clase implicita (AnyVal)
    val inicioExtension = System.nanoTime()
    var k = 0
    var accExtension = 0
    while (k < iteracionesMedicion) {
      if (reglaMuestra.analizarRegla().isRight) accExtension += 1
      k += 1
    }
    val tiempoExtensionNs = System.nanoTime() - inicioExtension

    println(s"Iteraciones medidas: $iteracionesMedicion (check: $accDirecta / $accExtension)")
    println(f"Llamada directa   (ReglaParser.analizar): ${tiempoDirectaNs / 1e6}%.2f ms")
    println(f"Metodo extension  (.analizarRegla()):     ${tiempoExtensionNs / 1e6}%.2f ms")
  }
}
