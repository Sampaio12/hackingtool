import unittest
import tempfile
import subprocess
import sys
from pathlib import Path

from hackingtool import (
    SIMBOLOS,
    TAMANHO_MAXIMO,
    TAMANHO_MINIMO,
    avaliar_senha,
    gerar_senha,
)


class GeradorSenhaTests(unittest.TestCase):
    def test_default_password_is_strong_and_has_all_classes(self):
        senha = gerar_senha()
        self.assertEqual(len(senha), 16)
        self.assertRegex(senha, r"[a-z]")
        self.assertRegex(senha, r"[A-Z]")
        self.assertRegex(senha, r"\d")
        self.assertTrue(any(c in SIMBOLOS for c in senha))
        self.assertTrue(avaliar_senha(senha)[0].startswith("Forte"))

    def test_valid_lengths(self):
        for tamanho in (TAMANHO_MINIMO, 12, 32, TAMANHO_MAXIMO):
            with self.subTest(tamanho=tamanho):
                self.assertEqual(len(gerar_senha(tamanho)), tamanho)

    def test_invalid_lengths_fail_immediately(self):
        for tamanho in (0, 1, 7, -1, TAMANHO_MAXIMO + 1, 3.5, True, "16"):
            with self.subTest(tamanho=tamanho):
                with self.assertRaises(ValueError):
                    gerar_senha(tamanho)

    def test_cli_reports_invalid_length_cleanly(self):
        script = Path(__file__).resolve().parents[1] / "hackingtool.py"
        result = subprocess.run(
            [sys.executable, str(script), "senha", "--gerar", "7"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("entre 8 e 1024", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_many_generated_passwords_are_strong(self):
        for _ in range(100):
            self.assertTrue(avaliar_senha(gerar_senha())[0].startswith("Forte"))


class InputAndLogSafetyTests(unittest.TestCase):
    def test_scan_accepts_only_private_local_ip_literals(self):
        from hackingtool import parse_private_host
        self.assertEqual(parse_private_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(parse_private_host("192.168.1.1"), "192.168.1.1")
        self.assertEqual(parse_private_host("::1"), "::1")
        self.assertEqual(parse_private_host("fc00::1"), "fc00::1")
        for host in ("example.com", "8.8.8.8", "0.0.0.0", "224.0.0.1", "192.0.0.9"):
            with self.subTest(host=host):
                with self.assertRaises(Exception):
                    parse_private_host(host)

    def test_port_parser_rejects_invalid_and_unbounded_lists(self):
        from hackingtool import parse_portas
        self.assertEqual(parse_portas("22,80,443"), [22, 80, 443])
        for value in ("0", "65536", "22,22", "22,,80", ",".join(["22"] * 257), "abc"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    parse_portas(value)

    def test_positive_limit_rejects_zero_and_negative(self):
        from hackingtool import positive_int
        self.assertEqual(positive_int("5"), 5)
        for value in ("0", "-1", "x"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    positive_int(value)

    def test_log_detector_validates_ipv4_and_ipv6(self):
        from hackingtool import cmd_log
        import argparse
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text(
                "Failed password for root from 203.0.113.8 port 22 ssh2\\n"
                "Failed password for root from 2001:db8::8 port 22 ssh2\\n"
                "Failed password for root from 999.999.999.999 port 22 ssh2\\n",
                encoding="utf-8",
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                cmd_log(argparse.Namespace(log=str(log), limite=1))
            self.assertIn("203.0.113.8", output.getvalue())
            self.assertIn("2001:db8::8", output.getvalue())
            self.assertNotIn("999.999.999.999", output.getvalue())

    def test_password_evaluation_uses_hidden_prompt(self):
        from unittest.mock import patch
        from hackingtool import cmd_senha
        import argparse
        import contextlib
        import io
        output = io.StringIO()
        with patch("hackingtool.getpass.getpass", return_value="Teste123!"):
            with contextlib.redirect_stdout(output):
                cmd_senha(argparse.Namespace(avaliar=True, gerar=None))
        self.assertIn("Nota:", output.getvalue())
        self.assertNotIn("Teste123!", output.getvalue())

    def test_cli_rejects_password_as_command_line_argument(self):
        script = Path(__file__).resolve().parents[1] / "hackingtool.py"
        result = subprocess.run(
            [sys.executable, str(script), "senha", "--avaliar", "SenhaReal123!"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("SenhaReal123!", result.stdout)




if __name__ == "__main__":
    unittest.main()
