package cl.universidad.lp.firewall

import munit.FunSuite
import modelo._
import sintaxis._

class HelloSpec extends FunSuite {

  // ==========================================================================
  // 1. CASOS VALIDOS (Protocolos, acciones, CIDR y puertos)
  // ==========================================================================

  test("Regla valida: ALLOW TCP con puerto en destino") {
    val res = "ALLOW TCP 192.168.1.10 -> 10.0.0.5:443".analizarRegla()
    val esperado = Right(
      ReglaFirewall(
        Allow,
        Tcp,
        PuntoRed(Direccion(192, 168, 1, 10, None), None),
        PuntoRed(Direccion(10, 0, 0, 5, None), Some(443))
      )
    )
    assertEquals(res, esperado)
  }

  test("Regla valida: DENY UDP con CIDR en origen y destino mas puerto") {
    val res = "DENY UDP 0.0.0.0/0 -> 172.16.0.0/16:53".analizarRegla()
    val esperado = Right(
      ReglaFirewall(
        Deny,
        Udp,
        PuntoRed(Direccion(0, 0, 0, 0, Some(0)), None),
        PuntoRed(Direccion(172, 16, 0, 0, Some(16)), Some(53))
      )
    )
    assertEquals(res, esperado)
  }

  test("Regla valida: ALLOW ICMP sin puertos con CIDR") {
    val res = "ALLOW ICMP 10.1.0.0/24 -> 192.168.100.1".analizarRegla()
    val esperado = Right(
      ReglaFirewall(
        Allow,
        Icmp,
        PuntoRed(Direccion(10, 1, 0, 0, Some(24)), None),
        PuntoRed(Direccion(192, 168, 100, 1, None), None)
      )
    )
    assertEquals(res, esperado)
  }

  test("Regla valida: DENY TCP sin CIDR y con puertos en origen y destino") {
    val res = "DENY TCP 203.0.113.7:50120 -> 10.0.0.5:22".analizarRegla()
    assert(res.isRight)
  }

  // ==========================================================================
  // 2. CASOS LIMITE (Valores frontera, espacios multiples y case-insensitivity)
  // ==========================================================================

  test("Caso limite: octetos extremos 0 y 255, CIDR /0 y /32, puertos 0 y 65535") {
    val res = "ALLOW UDP 0.0.0.0/0:0 -> 255.255.255.255/32:65535".analizarRegla()
    val esperado = Right(
      ReglaFirewall(
        Allow,
        Udp,
        PuntoRed(Direccion(0, 0, 0, 0, Some(0)), Some(0)),
        PuntoRed(Direccion(255, 255, 255, 255, Some(32)), Some(65535))
      )
    )
    assertEquals(res, esperado)
  }

  test("Caso limite: tolerancia a multiples espacios y tabulaciones") {
    val res = "   DENY    TCP   192.168.0.1   ->   10.0.0.2:8080   ".analizarRegla()
    assert(res.isRight)
  }

  test("Caso limite: normalizacion de mayusculas y minusculas en accion y protocolo") {
    val res = "allow tcp 192.168.1.50 -> 10.0.0.1:80".analizarRegla()
    assertEquals(
      res,
      Right(
        ReglaFirewall(
          Allow,
          Tcp,
          PuntoRed(Direccion(192, 168, 1, 50, None), None),
          PuntoRed(Direccion(10, 0, 0, 1, None), Some(80))
        )
      )
    )
  }

  // ==========================================================================
  // 3. CASOS ERRONEOS (Verificacion de rechazo y mensaje de error descriptivo)
  // ==========================================================================

  test("Error: octeto fuera de rango (256)") {
    val res = "ALLOW TCP 256.168.1.1 -> 10.0.0.5:443".analizarRegla()
    assertEquals(
      res,
      Left("Error de direccion/puerto en origen: '256.168.1.1' fuera de rango o mal formado.")
    )
  }

  test("Error: puerto fuera de rango (65536)") {
    val res = "ALLOW TCP 192.168.1.1 -> 10.0.0.5:65536".analizarRegla()
    assertEquals(
      res,
      Left("Error de direccion/puerto en destino: '10.0.0.5:65536' fuera de rango o mal formado.")
    )
  }

  test("Error: mascara CIDR fuera de rango (/33)") {
    val res = "DENY UDP 10.0.0.0/33 -> 172.16.0.1:53".analizarRegla()
    assertEquals(
      res,
      Left("Error de direccion/puerto en origen: '10.0.0.0/33' fuera de rango o mal formado.")
    )
  }

  test("Error: accion no soportada (PERMIT)") {
    val res = "PERMIT TCP 192.168.1.1 -> 10.0.0.5:80".analizarRegla()
    assertEquals(
      res,
      Left("Error lexico: accion invalida 'PERMIT'. Se esperaba ALLOW o DENY.")
    )
  }

  test("Error: protocolo invalido (HTTP)") {
    val res = "ALLOW HTTP 192.168.1.1 -> 10.0.0.5:80".analizarRegla()
    assertEquals(
      res,
      Left("Error lexico: protocolo invalido 'HTTP'. Se esperaba TCP, UDP o ICMP.")
    )
  }

  test("Error semantico: protocolo ICMP con puerto especificado") {
    val res = "ALLOW ICMP 192.168.1.1 -> 8.8.8.8:53".analizarRegla()
    assertEquals(
      res,
      Left("Error semantico: el protocolo ICMP no admite especificacion de puertos.")
    )
  }

  test("Error: direccion IPv4 incompleta (3 octetos)") {
    val res = "DENY TCP 192.168.1 -> 10.0.0.5:22".analizarRegla()
    assertEquals(
      res,
      Left("Error de direccion/puerto en origen: '192.168.1' fuera de rango o mal formado.")
    )
  }

  test("Error: cadena vacia o solo espacios") {
    val res = "    ".analizarRegla()
    assertEquals(
      res,
      Left("Error sintactico: la regla esta vacia.")
    )
  }

  test("Error estructural: ausencia del operador direccional '->'") {
    val res = "ALLOW TCP 192.168.1.1 10.0.0.5:443".analizarRegla()
    assertEquals(
      res,
      Left("Error estructural: formato esperado '<ACCION> <PROTOCOLO> <ORIGEN> -> <DESTINO>', recibido 'ALLOW TCP 192.168.1.1 10.0.0.5:443'.")
    )
  }
}
