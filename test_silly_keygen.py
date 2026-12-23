import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import silly_keygen as sk


class SillyKeygenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.openssl = sk.find_openssl(None)
        except sk.KeygenError as exc:
            raise unittest.SkipTest(str(exc)) from exc
        version_text, cls.openssl_version = sk.openssl_version(cls.openssl)
        if cls.openssl_version is None:
            raise unittest.SkipTest(f"Could not determine OpenSSL version: {version_text}")

    def require_pqc(self):
        if self.openssl_version < sk.PQC_MIN_VERSION:
            self.skipTest("PQC key types require OpenSSL 3.5 or newer")

    def invoke(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = sk.main([str(item) for item in argv])
        return code, stdout.getvalue(), stderr.getvalue()

    def write_art(self, directory: Path, lines: list[str]) -> Path:
        path = directory / "art.txt"
        path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
        return path

    def openssl_pkey(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.openssl, "pkey", *args], capture_output=True, text=True, timeout=30
        )

    def test_inline_rsa_art_is_visible_and_loadable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = ["i" * 32, "MERRY" + "i" * 27]
            art = self.write_art(root, rows)
            out = root / "out"

            code, stdout, stderr = self.invoke(
                [
                    art,
                    "--type",
                    "rsa",
                    "--bits",
                    "2048",
                    "--width",
                    "32",
                    "--style",
                    "inline",
                    "-o",
                    out,
                ]
            )

            self.assertEqual(code, 0, stderr)
            self.assertIn("Placement: inline", stdout)
            public_lines = (out / "art.pub.pem").read_text(encoding="ascii").splitlines()
            self.assertEqual(public_lines[0], "-----BEGIN PUBLIC KEY-----")
            self.assertEqual(public_lines[3], rows[0])
            self.assertEqual(public_lines[4], rows[1])
            self.assertEqual(self.openssl_pkey("-pubin", "-in", str(out / "art.pub.pem"), "-noout").returncode, 0)

            derived = self.openssl_pkey("-in", str(out / "art.private.pem"), "-pubout")
            self.assertEqual(derived.returncode, 0)
            self.assertEqual(derived.stdout, (out / "art.real.pub.pem").read_text(encoding="ascii"))

    def test_ed25519_inline_art_uses_opaque_payload(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            row = "MMMMiiiiMMMMiiii"
            art = self.write_art(root, [row])
            out = root / "out"

            code, stdout, stderr = self.invoke(
                [
                    art,
                    "--type",
                    "ed25519",
                    "--width",
                    "16",
                    "--style",
                    "inline",
                    "-o",
                    out,
                ]
            )

            self.assertEqual(code, 0, stderr)
            self.assertIn("Placement: inline", stdout)
            public_lines = (out / "art.pub.pem").read_text(encoding="ascii").splitlines()
            self.assertEqual(public_lines[2], row)
            self.assertEqual(self.openssl_pkey("-pubin", "-in", str(out / "art.pub.pem"), "-noout").returncode, 0)

    def test_ec_auto_falls_back_to_verbatim_preamble(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = ["  #  #  ", " ####### ", "  MERRY  "]
            art = self.write_art(root, rows)
            out = root / "out"

            code, stdout, stderr = self.invoke(
                [art, "--type", "ec", "--curve", "prime256v1", "--style", "auto", "--strict", "-o", out]
            )

            self.assertEqual(code, 0, stderr)
            self.assertIn("auto selected preamble", stdout)
            public_text = (out / "art.pub.pem").read_text(encoding="ascii")
            self.assertTrue(public_text.startswith("\n".join(rows) + "\n\n-----BEGIN PUBLIC KEY-----\n"))

            loaded = self.openssl_pkey("-pubin", "-in", str(out / "art.pub.pem"), "-pubout")
            self.assertEqual(loaded.returncode, 0)
            self.assertEqual(loaded.stdout, (out / "art.real.pub.pem").read_text(encoding="ascii"))

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            art = self.write_art(root, ["M" * 16])
            code, _, stderr = self.invoke(
                [art, "--type", "ec", "--style", "inline", "-o", root / "rejected"]
            )
            self.assertEqual(code, 2)
            self.assertIn("not supported for ec", stderr)

    def test_pqc_inline_art_for_ml_dsa_and_slh_dsa(self):
        self.require_pqc()
        rows = ["MMMMiiiiMMMMiiii", "iiiiMMMMiiiiMMMM"]
        for key_type in ("ml-dsa-65", "slh-dsa-sha2-256f"):
            with self.subTest(key_type=key_type), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                art = self.write_art(root, rows)
                out = root / "out"

                code, stdout, stderr = self.invoke(
                    [
                        art,
                        "--type",
                        key_type.upper(),
                        "--width",
                        "16",
                        "--style",
                        "inline",
                        "-o",
                        out,
                    ]
                )

                self.assertEqual(code, 0, stderr)
                self.assertIn("Placement: inline", stdout)
                public_lines = (out / "art.pub.pem").read_text(encoding="ascii").splitlines()
                body = public_lines[1:-1]
                first = body.index(rows[0])
                self.assertEqual(body[first + 1], rows[1])
                self.assertEqual(
                    self.openssl_pkey(
                        "-pubin", "-in", str(out / "art.pub.pem"), "-noout"
                    ).returncode,
                    0,
                )

    def test_pqc_ml_kem_uses_preamble(self):
        self.require_pqc()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = ["MMMMiiii", "iiiiMMMM"]
            art = self.write_art(root, rows)
            out = root / "out"

            code, stdout, stderr = self.invoke(
                [art, "--type", "ml-kem-768", "--style", "auto", "-o", out]
            )

            self.assertEqual(code, 0, stderr)
            self.assertIn("Placement: preamble", stdout)
            self.assertIn("ML-KEM", stdout)
            public_text = (out / "art.pub.pem").read_text(encoding="ascii")
            self.assertTrue(public_text.startswith("\n".join(rows) + "\n\n-----BEGIN PUBLIC KEY-----\n"))

            code, _, stderr = self.invoke(
                [art, "--type", "ml-kem-768", "--style", "inline", "-o", root / "rejected"]
            )
            self.assertEqual(code, 2)
            self.assertIn("not supported for ML-KEM", stderr)

    def test_openssl_selection_prefers_newest_version(self):
        self.assertGreaterEqual(self.openssl_version, (3, 0))
        self.assertEqual(
            sk.parse_openssl_version("OpenSSL 4.1.1 1 Dec 2026"), (4, 1, 1)
        )
        self.assertIsNone(sk.parse_openssl_version("not openssl"))

    def test_inline_capacity_error_and_allow_more_override(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = ["M" * 64, "i" * 64, "M" * 64]
            art = self.write_art(root, rows)
            out = root / "out"
            base = [
                art,
                "--type",
                "rsa",
                "--bits",
                "2048",
                "--width",
                "64",
                "--style",
                "inline",
                "-o",
                out,
            ]

            code, _, stderr = self.invoke(base)
            self.assertEqual(code, 2)
            self.assertIn("3 art rows", stderr)
            self.assertIn("2 row(s) allowed", stderr)
            self.assertIn("5 row(s) available", stderr)
            self.assertIn("--allow-more", stderr)

            code, stdout, stderr = self.invoke([*base, "--allow-more"])
            self.assertEqual(code, 0, stderr)
            self.assertIn("Placement: inline", stdout)
            public_lines = (out / "art.pub.pem").read_text(encoding="ascii").splitlines()
            self.assertEqual(public_lines[2:5], rows)

    def test_all_supported_key_types_generate_loadable_preamble(self):
        for key_type in sk.KEY_TYPES:
            if key_type in sk.PQC_ALGORITHMS and self.openssl_version < sk.PQC_MIN_VERSION:
                continue
            with self.subTest(key_type=key_type), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                art = self.write_art(root, ["MMMMiiii", "iiiiMMMM"])
                out = root / "out"
                argv = [art, "--type", key_type, "--style", "preamble", "-o", out]
                if key_type in ("rsa", "rsa-pss"):
                    argv += ["--bits", "2048"]

                code, _, stderr = self.invoke(argv)
                self.assertEqual(code, 0, stderr)
                self.assertEqual(
                    self.openssl_pkey("-pubin", "-in", str(out / "art.pub.pem"), "-noout").returncode,
                    0,
                )
                self.assertEqual(
                    self.openssl_pkey("-in", str(out / "art.private.pem"), "-pubout").stdout,
                    (out / "art.real.pub.pem").read_text(encoding="ascii"),
                )

    def test_transliteration_and_strict_mode(self):
        rows, mapped = sk.make_inline_rows(["# M"], width=4, fill="i", strict=False)
        self.assertEqual(rows, ["MiMi"])
        self.assertEqual(mapped, 1)

        with self.assertRaises(sk.KeygenError):
            sk.make_inline_rows(["# M"], width=4, fill="i", strict=True)

        unsupported = sk.PRINTABLE_ASCII - sk.BASE64_CHARS - {" "}
        self.assertFalse(unsupported - sk.LOOKALIKE.keys())


if __name__ == "__main__":
    unittest.main()
