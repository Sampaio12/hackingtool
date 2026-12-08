import unittest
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


if __name__ == "__main__":
    unittest.main()
