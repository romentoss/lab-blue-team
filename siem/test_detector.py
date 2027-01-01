import unittest

import detector

from unittest.mock import patch


class TestObtenerCodigoHttp(unittest.TestCase):

    def test_codigo_http_valido(self):
        evento = {"status_code": 401}
        self.assertEqual(detector.obtener_codigo_http(evento), 401)

    def test_codigo_http_ausente(self):
        evento = {}
        self.assertEqual(detector.obtener_codigo_http(evento), 0)

    def test_codigo_http_invalido(self):
        evento = {"status_code": "invalido"}
        self.assertEqual(detector.obtener_codigo_http(evento), 0)


class TestExtraerCaracteristicas(unittest.TestCase):

    def test_eventos_vacios(self):
        resultado = detector.extraer_caracteristicas([])

        self.assertEqual(
            resultado,
            [0, 0, 0, 0, 0, 0, 0.0, 0]
        )

    def test_calculo_de_caracteristicas(self):

        eventos = [
            {
                "status": "FAILED",
                "status_code": 401,
                "endpoint": "/login",
                "username": "alice",
                "response_time_ms": 100,
                "method": "POST"
            },
            {
                "status": "FAILED",
                "status_code": 403,
                "endpoint": "/admin",
                "username": "alice",
                "response_time_ms": 300,
                "method": "GET"
            },
            {
                "status": "SUCCESS",
                "status_code": 200,
                "endpoint": "/home",
                "username": "bob",
                "response_time_ms": 200,
                "method": "GET"
            }
        ]

        resultado = detector.extraer_caracteristicas(eventos)

        esperado = [3, 2, 2, 0, 3, 2, 200.0, 2]

        self.assertEqual(resultado, esperado)

class TestProcesarEvento(unittest.TestCase):

    def setUp(self):
        detector.intentos_fallidos.clear()
        detector.ips_bloqueadas.clear()
        detector.fallos_por_ip.clear()
        detector.fallos_por_usuario.clear()
        detector.ultima_alerta_usuario.clear()
        detector.eventos_por_ip.clear()

        detector.SOAR_REGLAS_MODO_SIMULACION = True

    def tearDown(self):
        detector.SOAR_REGLAS_MODO_SIMULACION = True

    def test_tres_fallos_desde_misma_ip(self):
        ip = "192.0.2.10"

        with patch.object(detector, "registrar_alerta_usuario") as alerta:
            for _ in range(3):
                detector.procesar_evento({
                    "source_ip": ip,
                    "username": "alice",
                    "status": "FAILED",
                    "status_code": 401
                })

        self.assertEqual(detector.intentos_fallidos[ip], 3)
        self.assertEqual(len(detector.fallos_por_ip[ip]), 3)
        alerta.assert_called_once()

    def test_acceso_correcto_reinicia_contadores(self):
        ip = "192.0.2.20"
        usuario = "alice"

        for _ in range(2):
            detector.procesar_evento({
                "source_ip": ip,
                "username": usuario,
                "status": "FAILED"
            })

        detector.procesar_evento({
            "source_ip": ip,
            "username": usuario,
            "status": "SUCCESS"
        })

        self.assertEqual(detector.intentos_fallidos[ip], 0)
        self.assertEqual(detector.fallos_por_ip[ip], [])
        self.assertEqual(
            detector.fallos_por_usuario[(ip, usuario)],
            []
        )
        self.assertNotIn(
            (ip, usuario),
            detector.ultima_alerta_usuario
        )

    def test_fallos_separados_por_usuario(self):
        ip = "192.0.2.30"

        for usuario in ("alice", "bob"):
            for _ in range(2):
                detector.procesar_evento({
                    "source_ip": ip,
                    "username": usuario,
                    "status": "FAILED"
                })

        self.assertEqual(
            len(detector.fallos_por_usuario[(ip, "alice")]),
            2
        )
        self.assertEqual(
            len(detector.fallos_por_usuario[(ip, "bob")]),
            2
        )
        self.assertEqual(detector.intentos_fallidos[ip], 4)

    def test_ip_protegida_no_se_bloquea(self):
        ip = "172.18.0.1"

        detector.SOAR_REGLAS_MODO_SIMULACION = False

        with patch.object(detector, "bloquear_ip_atacante") as bloquear:
            for _ in range(3):
                detector.procesar_evento({
                    "source_ip": ip,
                    "username": "alice",
                    "status": "FAILED"
                })

        bloquear.assert_not_called()
        self.assertNotIn(ip, detector.ips_bloqueadas)

    def test_evento_administrativo_no_se_agrega_a_ventana(self):
        ip = "192.0.2.40"

        detector.procesar_evento({
            "source_ip": ip,
            "status": "SUCCESS",
            "event": "soar_response"
        })

        self.assertNotIn(ip, detector.eventos_por_ip)

    @patch("detector.time.time")
    def test_intentos_antiguos_caducan(self, tiempo):
        ip = "192.0.2.50"
        tiempo.return_value = 1000

        detector.procesar_evento({
            "source_ip": ip,
            "username": "alice",
            "status": "FAILED"
        })

        detector.procesar_evento({
            "source_ip": ip,
            "username": "alice",
            "status": "FAILED"
        })

        self.assertEqual(detector.intentos_fallidos[ip], 2)

        # Han pasado 61 segundos.
        tiempo.return_value = 1061

        detector.procesar_evento({
            "source_ip": ip,
            "username": "alice",
            "status": "FAILED"
        })

        self.assertEqual(detector.intentos_fallidos[ip], 1)
        self.assertEqual(len(detector.fallos_por_ip[ip]), 1)

    @patch("detector.time.time")
    def test_intentos_en_limite_de_60_segundos_se_conservan(self, tiempo):
        ip = "192.0.2.60"
        tiempo.return_value = 2000

        detector.procesar_evento({
            "source_ip": ip,
            "username": "alice",
            "status": "FAILED"
        })

        # Exactamente 60 segundos: todavía debe contar.
        tiempo.return_value = 2060

        detector.procesar_evento({
            "source_ip": ip,
            "username": "alice",
            "status": "FAILED"
        })

        self.assertEqual(detector.intentos_fallidos[ip], 2)
        self.assertEqual(len(detector.fallos_por_ip[ip]), 2)

    @patch("detector.time.time")
    def test_intentos_antiguos_caducan_por_usuario(self, tiempo):
        ip = "192.0.2.70"
        usuario = "alice"

        tiempo.return_value = 3000

        detector.procesar_evento({
            "source_ip": ip,
            "username": usuario,
            "status": "FAILED"
        })

        detector.procesar_evento({
            "source_ip": ip,
            "username": usuario,
            "status": "FAILED"
        })

        clave = (ip, usuario)

        self.assertEqual(
            len(detector.fallos_por_usuario[clave]), 2
        )

        tiempo.return_value = 3061

        detector.procesar_evento({
            "source_ip": ip,
            "username": usuario,
            "status": "FAILED"
        })

        self.assertEqual(
            len(detector.fallos_por_usuario[clave]), 1
        )

    def test_evento_invalido_se_ignora(self):
        detector.procesar_evento("evento_invalido")

        self.assertEqual(len(detector.intentos_fallidos), 0)
        self.assertEqual(len(detector.eventos_por_ip), 0)

    def test_evento_sin_ip_se_ignora(self):
        detector.procesar_evento({
            "username": "alice",
            "status": "FAILED"
        })

        self.assertEqual(len(detector.intentos_fallidos), 0)
        self.assertEqual(len(detector.fallos_por_ip), 0)
        self.assertEqual(len(detector.eventos_por_ip), 0)

if __name__ == "__main__":
    unittest.main()