package cl.universidad.lp.firewall

// ============================================================================
// 1. MODELO DE DOMINIO (AST inmutable con invariantes protegidas)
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

  /** Direccion IPv4 con 4 octetos (0..255) y mascara CIDR opcional (0..32). */
  final case class Direccion(
      octeto1: Int,
      octeto2: Int,
      octeto3: Int,
      octeto4: Int,
      cidr: Option[Int]
  ) {
    require(
      Seq(octeto1, octeto2, octeto3, octeto4).forall(o => o >= 0 && o <= 255),
      "Los octetos IPv4 deben estar en el rango 0..255."
    )
    require(
      cidr.forall(m => m >= 0 && m <= 32),
      "La mascara CIDR debe estar en el rango 0..32."
    )

    override def toString: String = {
      val ip = s"$octeto1.$octeto2.$octeto3.$octeto4"
      cidr.fold(ip)(mascara => s"$ip/$mascara")
    }
  }

  /** Punto de conexion de red: direccion IPv4 y puerto opcional (0..65535). */
  final case class PuntoRed(direccion: Direccion, puerto: Option[Int]) {
    require(
      puerto.forall(p => p >= 0 && p <= 65535),
      "El puerto debe estar en el rango 0..65535."
    )

    override def toString: String =
      puerto.fold(direccion.toString)(p => s"$direccion:$p")
  }

  /** Nodo raiz del AST que garantiza invariantes sintacticas y semanticas del dominio. */
  final case class ReglaFirewall(
      accion: Accion,
      protocolo: Protocolo,
      origen: PuntoRed,
      destino: PuntoRed
  ) {
    require(
      protocolo != Icmp || (origen.puerto.isEmpty && destino.puerto.isEmpty),
      "El protocolo ICMP no admite puertos en origen ni en destino."
    )

    override def toString: String =
      s"ReglaFirewall($accion, $protocolo, $origen -> $destino)"
  }
}

// ============================================================================
// 2. ANALIZADOR SINTACTICO (Validacion pura + Extractor Objects unapply)
// ============================================================================
object parser {
  import modelo._

  /** Convierte un token decimal no negativo a Int sin excepciones (acepta ceros a la izquierda). */
  private def parseEnteroEstricto(texto: String): Option[Int] =
    if (texto.nonEmpty && texto.forall(_.isDigit)) texto.toIntOption
    else None

  /** Valida direccion IPv4 y CIDR opcional en una sola pasada funcional. */
  def validarDireccion(raw: String, contexto: String): Either[String, Direccion] = {
    val partesCidr = raw.split("/", -1)
    if (partesCidr.length > 2)
      Left(s"Error de direccion en $contexto: '$raw' contiene multiples '/' o formato invalido.")
    else {
      val cidrEither: Either[String, Option[Int]] =
        if (partesCidr.length == 1) Right(None)
        else
          parseEnteroEstricto(partesCidr(1))
            .filter(m => m >= 0 && m <= 32)
            .map(Some(_))
            .toRight(s"Error de direccion en $contexto: mascara CIDR invalida en '$raw' (esperado /0..32).")

      val octetosStr = partesCidr(0).split("\\.", -1)
      val octetosEither: Either[String, Array[Int]] =
        if (octetosStr.length != 4)
          Left(s"Error de direccion en $contexto: '$raw' debe tener exactamente 4 octetos IPv4.")
        else {
          val parseados = octetosStr.map(parseEnteroEstricto)
          if (parseados.exists(_.isEmpty))
            Left(s"Error de direccion en $contexto: octeto no numerico o negativo en '$raw'.")
          else {
            val valores = parseados.map(_.get)
            if (valores.exists(o => o < 0 || o > 255))
              Left(s"Error de direccion en $contexto: octeto fuera de rango (0..255) en '$raw'.")
            else Right(valores)
          }
        }

      for {
        octs <- octetosEither
        masc <- cidrEither
      } yield Direccion(octs(0), octs(1), octs(2), octs(3), masc)
    }
  }

  /** Valida puerto TCP/UDP en rango 0..65535. */
  def validarPuerto(raw: String, contexto: String): Either[String, Int] =
    parseEnteroEstricto(raw)
      .filter(p => p >= 0 && p <= 65535)
      .toRight(s"Error de puerto en $contexto: '$raw' fuera de rango (0..65535) o mal formado.")

  /** Valida un punto de red <DIRECCION>[:<PUERTO>]. */
  def validarPuntoRed(raw: String, contexto: String): Either[String, PuntoRed] =
    raw.split(":", -1) match {
      case Array(dirStr) =>
        validarDireccion(dirStr, contexto).map(dir => PuntoRed(dir, None))
      case Array(dirStr, puertoStr) =>
        for {
          dir    <- validarDireccion(dirStr, contexto)
          puerto <- validarPuerto(puertoStr, contexto)
        } yield PuntoRed(dir, Some(puerto))
      case _ =>
        Left(s"Error de formato en $contexto: '$raw' contiene multiples ':' o delimitador invalido.")
    }

  /** Extractor parametrico para IPv4 con CIDR opcional. */
  object DireccionExtractor {
    def unapply(raw: String): Option[Direccion] =
      validarDireccion(raw, "direccion").toOption
  }

  /** Extractor parametrico para puertos 0..65535. */
  object PuertoExtractor {
    def unapply(raw: String): Option[Int] =
      validarPuerto(raw, "puerto").toOption
  }

  /** Extractor auxiliar para el par <DIRECCION>[:<PUERTO>] compuesto mediante extractores hijos. */
  object PuntoRedExtractor {
    def unapply(raw: String): Option[PuntoRed] =
      raw.split(":", -1) match {
        case Array(DireccionExtractor(dir)) =>
          Some(PuntoRed(dir, None))
        case Array(DireccionExtractor(dir), PuertoExtractor(puerto)) =>
          Some(PuntoRed(dir, Some(puerto)))
        case _ =>
          None
      }
  }

  /**
   * Extractor principal de la regla completa.
   * Normaliza espacios consecutivos (\s+) y mayusculas/minusculas en palabras clave.
   */
  object ReglaExtractor {
    def unapply(entrada: String): Option[ReglaFirewall] = {
      val limpia = entrada.trim
      val tokens = limpia.split("\\s+")
      if (limpia.isEmpty || tokens.length != 5 || tokens(3) != "->") None
      else {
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
          case (Some(acc), Some(proto), PuntoRedExtractor(orig), PuntoRedExtractor(dest))
              if proto != Icmp || (orig.puerto.isEmpty && dest.puerto.isEmpty) =>
            Some(ReglaFirewall(acc, proto, orig, dest))
          case _ =>
            None
        }
      }
    }
  }

  /**
   * Punto de entrada funcional del parser en una unica pasada sin doble analisis.
   * Utiliza el extractor ReglaExtractor como via rapida y desglosa el diagnostico
   * exacto solo cuando la entrada presenta un error.
   */
  object ReglaParser {
    def analizar(entrada: String): Either[String, ReglaFirewall] =
      entrada match {
        case ReglaExtractor(regla) =>
          Right(regla)
        case _ =>
          diagnosticarError(entrada)
      }

    private def diagnosticarError(entrada: String): Either[String, ReglaFirewall] = {
      val limpia = entrada.trim
      if (limpia.isEmpty) Left("Error sintactico: la regla esta vacia.")
      else {
        val tokens = limpia.split("\\s+")
        if (tokens.length != 5 || tokens(3) != "->")
          Left(
            s"Error estructural: formato esperado '<ACCION> <PROTOCOLO> <ORIGEN> -> <DESTINO>', recibido '$limpia'."
          )
        else {
          val accionEither: Either[String, Accion] = tokens(0).toUpperCase match {
            case "ALLOW" => Right(Allow)
            case "DENY"  => Right(Deny)
            case otro    => Left(s"Error lexico: accion invalida '$otro'. Se esperaba ALLOW o DENY.")
          }
          val protoEither: Either[String, Protocolo] = tokens(1).toUpperCase match {
            case "TCP"  => Right(Tcp)
            case "UDP"  => Right(Udp)
            case "ICMP" => Right(Icmp)
            case otro   => Left(s"Error lexico: protocolo invalido '$otro'. Se esperaba TCP, UDP o ICMP.")
          }
          for {
            acc   <- accionEither
            proto <- protoEither
            orig  <- validarPuntoRed(tokens(2), "origen")
            dest  <- validarPuntoRed(tokens(4), "destino")
            regla <-
              if (proto == Icmp && (orig.puerto.isDefined || dest.puerto.isDefined))
                Left("Error semantico: el protocolo ICMP no admite especificacion de puertos.")
              else
                Right(ReglaFirewall(acc, proto, orig, dest))
          } yield regla
        }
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
   * Clase implicita que inyecta `.analizarRegla()` en String.
   * Al extender `AnyVal` (SIP-15), el compilador evita instanciar objetos envoltorio
   * en el heap cuando se invoca directamente como metodo de extension.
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
      "ALLOW ICMP 192.168.1.10:1234 -> 8.8.8.8",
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
   * Microbenchmark orientativo basado en System.nanoTime() tras calentamiento JIT.
   * No sustituye a JMH (Java Microbenchmark Harness) ni mide varianza estadistica formal.
   */
  def main(args: Array[String]): Unit = {
    val reglaMuestra = "ALLOW TCP 192.168.1.10/24 -> 10.0.0.5:443"
    val iteracionesCalentamiento = 100000
    val iteracionesMedicion      = 1000000

    var i = 0
    while (i < iteracionesCalentamiento) {
      reglaMuestra.analizarRegla()
      ReglaParser.analizar(reglaMuestra)
      i += 1
    }

    val inicioDirecta = System.nanoTime()
    var j = 0
    var accDirecta = 0
    while (j < iteracionesMedicion) {
      if (ReglaParser.analizar(reglaMuestra).isRight) accDirecta += 1
      j += 1
    }
    val tiempoDirectaNs = System.nanoTime() - inicioDirecta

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