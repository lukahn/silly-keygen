#!/usr/bin/env python3
"""Generate OpenSSL key pairs whose public-key text contains ASCII art."""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import string
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

BASE64_CHARS = frozenset(string.ascii_letters + string.digits + "+/")
PRINTABLE_ASCII = frozenset(string.printable[:-5])  # digits, letters, punctuation, space
MAX_WIDTH = 64
CLASSIC_KEY_TYPES = ("rsa", "rsa-pss", "ec", "ed25519", "ed448", "x25519", "x448")
PQC_ALGORITHMS = {
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "ml-kem-512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
    "slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s",
    "slh-dsa-sha2-128f": "SLH-DSA-SHA2-128f",
    "slh-dsa-sha2-192s": "SLH-DSA-SHA2-192s",
    "slh-dsa-sha2-192f": "SLH-DSA-SHA2-192f",
    "slh-dsa-sha2-256s": "SLH-DSA-SHA2-256s",
    "slh-dsa-sha2-256f": "SLH-DSA-SHA2-256f",
    "slh-dsa-shake-128s": "SLH-DSA-SHAKE-128s",
    "slh-dsa-shake-128f": "SLH-DSA-SHAKE-128f",
    "slh-dsa-shake-192s": "SLH-DSA-SHAKE-192s",
    "slh-dsa-shake-192f": "SLH-DSA-SHAKE-192f",
    "slh-dsa-shake-256s": "SLH-DSA-SHAKE-256s",
    "slh-dsa-shake-256f": "SLH-DSA-SHAKE-256f",
}
ML_KEM_TYPES = frozenset(("ml-kem-512", "ml-kem-768", "ml-kem-1024"))
KEY_TYPES = CLASSIC_KEY_TYPES + tuple(PQC_ALGORITHMS)
INLINE_TYPES = frozenset(
    ("rsa", "rsa-pss", "ed25519", "ed448", "x25519", "x448")
    + tuple(name for name in PQC_ALGORITHMS if name not in ML_KEM_TYPES)
)
PQC_MIN_VERSION = (3, 5)

# Inline art lives inside Base64, which has no spaces or punctuation. These
# substitutions keep the shape of ordinary ASCII art while staying printable.
LOOKALIKE = {
    "#": "M",
    "@": "M",
    "%": "M",
    "&": "M",
    "$": "M",
    "=": "M",
    "(": "M",
    ")": "M",
    "[": "M",
    "]": "M",
    "{": "M",
    "}": "M",
    "?": "M",
    "*": "+",
    "!": "I",
    "|": "I",
    "<": "I",
    ">": "I",
    "\\": "/",
    ".": "i",
    ",": "i",
    "-": "i",
    "_": "i",
    ":": "i",
    ";": "i",
    "'": "i",
    '"': "i",
    "`": "i",
    "~": "i",
    "^": "i",
}


class KeygenError(Exception):
    """An error that should be shown to the user without a traceback."""


@dataclass(frozen=True)
class InlinePlan:
    pem: str
    encoded: str
    width: int
    prefix_chars: int
    gap_chars: int
    max_rows: int
    default_rows: int
    payload_bytes: int
    replaced_bytes: int


@dataclass(frozen=True)
class InlineCapacityError(Exception):
    message: str

    def __str__(self) -> str:
        return self.message


def read_art_file(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError as exc:
        raise KeygenError(f"Input file not found: {path}") from exc
    except UnicodeDecodeError as exc:
        raise KeygenError(f"{path} is not valid UTF-8 text") from exc

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise KeygenError("The input file is empty")

    for number, line in enumerate(lines, 1):
        if len(line) > MAX_WIDTH:
            raise KeygenError(
                f"Line {number} is {len(line)} characters long; the maximum is {MAX_WIDTH}. "
                "Split the artwork into shorter lines."
            )
        for column, char in enumerate(line, 1):
            if char not in PRINTABLE_ASCII:
                shown = repr(char)
                raise KeygenError(
                    f"Line {number}, column {column}: unsupported character {shown}. "
                    "Only printable ASCII (no tabs or non-ASCII characters) is supported."
                )

    if not any(line.strip() for line in lines):
        raise KeygenError("The input file contains only blank lines")
    return lines


def resolve_width(lines: list[str], requested: int | None) -> int:
    longest = max(len(line) for line in lines)
    if requested is None:
        auto = max(4, ((longest + 3) // 4) * 4)
        if auto > MAX_WIDTH:
            raise KeygenError(
                f"The longest line is {longest} characters; the maximum width is {MAX_WIDTH}"
            )
        return auto

    if requested < 4 or requested > MAX_WIDTH or requested % 4 != 0:
        raise KeygenError("--width must be a multiple of 4 between 4 and 64")
    if longest > requested:
        raise KeygenError(
            f"The longest input line is {longest} characters, which exceeds --width {requested}"
        )
    return requested


def make_inline_rows(
    lines: list[str], width: int, fill: str, strict: bool
) -> tuple[list[str], int]:
    rows: list[str] = []
    mapped = 0
    for number, line in enumerate(lines, 1):
        out: list[str] = []
        for char in line:
            if char in BASE64_CHARS:
                out.append(char)
            elif char == " ":
                out.append(fill)
            elif char in LOOKALIKE and not strict:
                out.append(LOOKALIKE[char])
                mapped += 1
            else:
                raise KeygenError(
                    f"Line {number}: {char!r} is not in the Base64 alphabet (A-Z, a-z, 0-9, +, /). "
                    "Use --fill/art characters from that alphabet, drop --strict, or use --style preamble."
                )
        out.extend(fill * (width - len(out)))
        rows.append("".join(out))
    return rows, mapped


def normalize_key_type(raw: str) -> str:
    key_type = raw.strip().lower()
    if key_type not in KEY_TYPES:
        raise KeygenError(
            f"unsupported key type {raw!r}. Choose from: {', '.join(KEY_TYPES)}"
        )
    return key_type


def parse_openssl_version(text: str) -> tuple[int, int, int] | None:
    match = re.search(r"\bOpenSSL\s+(\d+)\.(\d+)\.(\d+)", text)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def openssl_version(openssl: str) -> tuple[str, tuple[int, int, int] | None]:
    result = subprocess.run(
        [openssl, "version"], capture_output=True, text=True, timeout=10
    )
    if result.returncode != 0:
        return "", None
    line = result.stdout.strip().splitlines()[0] if result.stdout.strip() else ""
    return line, parse_openssl_version(line)


def find_openssl(explicit: str | None) -> str:
    if explicit:
        candidates = [explicit]
    else:
        candidates = []
        for env_name in ("OPENSSL_BIN", "OPENSSL"):
            value = os.environ.get(env_name)
            if value:
                candidates.append(value)
        found = shutil.which("openssl")
        if found:
            candidates.append(found)

        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        candidates.extend(
            [
                os.path.join(program_files, "OpenSSL-Win64", "bin", "openssl.exe"),
                os.path.join(program_files, "OpenSSL", "bin", "openssl.exe"),
                os.path.join(program_files, "Git", "usr", "bin", "openssl.exe"),
                os.path.join(program_files, "Git", "mingw64", "bin", "openssl.exe"),
                os.path.join(program_files_x86, "Git", "usr", "bin", "openssl.exe"),
                "/usr/bin/openssl",
                "/usr/local/bin/openssl",
                "/opt/homebrew/bin/openssl",
            ]
        )

    seen: set[str] = set()
    working: list[tuple[tuple[int, int, int], str]] = []
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)
        resolved = shutil.which(candidate) or candidate
        try:
            result = subprocess.run(
                [resolved, "version"], capture_output=True, text=True, timeout=10
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0:
            version = parse_openssl_version(result.stdout) or (0, 0, 0)
            working.append((version, resolved))
            if explicit:
                return resolved

    if working:
        # Prefer the newest OpenSSL available so PQC-capable installs are used
        # over older bundled copies (for example the one shipped with Git).
        return max(working, key=lambda item: item[0])[1]

    if explicit:
        raise KeygenError(f"Could not run OpenSSL at {explicit!r}")
    raise KeygenError(
        "OpenSSL was not found. Install OpenSSL 3, add it to PATH, or pass --openssl PATH "
        "(you can also set the OPENSSL_BIN environment variable)."
    )


def run_openssl(
    openssl: str, args: list[str], *, what: str
) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            [openssl, *args],
            capture_output=True,
            timeout=900,
        )
    except FileNotFoundError as exc:
        raise KeygenError(f"Could not execute OpenSSL at {openssl!r}") from exc
    except subprocess.TimeoutExpired as exc:
        raise KeygenError(f"OpenSSL timed out while {what}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise KeygenError(f"OpenSSL failed while {what}: {stderr or 'unknown error'}")
    return result


def generate_real_key(
    openssl: str,
    key_type: str,
    bits: int,
    curve: str,
    workdir: Path,
) -> tuple[Path, bytes, str]:
    private_path = workdir / "real.private.pem"
    args = ["genpkey"]

    if key_type in ("rsa", "rsa-pss"):
        algorithm = "RSA" if key_type == "rsa" else "RSA-PSS"
        args += ["-algorithm", algorithm, "-pkeyopt", f"rsa_keygen_bits:{bits}"]
    elif key_type == "ec":
        args += [
            "-algorithm",
            "EC",
            "-pkeyopt",
            f"ec_paramgen_curve:{curve}",
        ]
    else:
        algorithms = {
            "ed25519": "ED25519",
            "ed448": "ED448",
            "x25519": "X25519",
            "x448": "X448",
            **PQC_ALGORITHMS,
        }
        args += ["-algorithm", algorithms[key_type]]

    args += ["-out", str(private_path)]
    run_openssl(openssl, args, what=f"generating the {key_type} private key")

    der_result = run_openssl(
        openssl,
        ["pkey", "-in", str(private_path), "-pubout", "-outform", "DER"],
        what="deriving the public key",
    )
    pem_result = run_openssl(
        openssl,
        ["pkey", "-in", str(private_path), "-pubout"],
        what="exporting the public key",
    )
    return private_path, der_result.stdout, pem_result.stdout.decode("ascii")


def read_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) for one DER TLV."""
    if offset + 2 > len(data):
        raise KeygenError("OpenSSL returned a truncated DER public key")
    tag = data[offset]
    first_length = data[offset + 1]
    if first_length < 0x80:
        length = first_length
        header_length = 2
    else:
        count = first_length & 0x7F
        if count == 0 or count > 4 or offset + 2 + count > len(data):
            raise KeygenError("OpenSSL returned an unsupported DER length")
        length = int.from_bytes(data[offset + 2 : offset + 2 + count], "big")
        header_length = 2 + count
    start = offset + header_length
    end = start + length
    if end > len(data):
        raise KeygenError("OpenSSL returned a truncated DER public key")
    return tag, start, end


def inspect_payload(der: bytes, key_type: str) -> tuple[int, int]:
    """Locate the opaque public-key material in a SubjectPublicKeyInfo."""
    tag, outer_start, outer_end = read_tlv(der, 0)
    if tag != 0x30 or outer_end != len(der):
        raise KeygenError("Unexpected public key encoding from OpenSSL (outer sequence)")

    tag, _, algorithm_end = read_tlv(der, outer_start)
    if tag != 0x30:
        raise KeygenError("Unexpected public key encoding from OpenSSL (algorithm)")

    tag, bits_start, bits_end = read_tlv(der, algorithm_end)
    if tag != 0x03 or bits_end != outer_end or der[bits_start] != 0:
        raise KeygenError("Unexpected public key encoding from OpenSSL (bit string)")

    inner = bits_start + 1
    if key_type in ("rsa", "rsa-pss"):
        tag, sequence_start, sequence_end = read_tlv(der, inner)
        if tag != 0x30 or sequence_end != bits_end:
            raise KeygenError("Unexpected RSA public key encoding from OpenSSL")
        tag, integer_start, integer_end = read_tlv(der, sequence_start)
        if tag != 0x02:
            raise KeygenError("Unexpected RSA modulus encoding from OpenSSL")
        payload_start = integer_start
        if der[payload_start] == 0:
            payload_start += 1
        return payload_start, integer_end

    if key_type == "ec":
        # OpenSSL validates that this point lies on the curve, so there is no
        # safe inline-art region for EC keys.
        return inner + 1, bits_end

    # Ed25519/Ed448/X25519/X448, ML-DSA, ML-KEM and SLH-DSA carry their raw
    # public value in the bit string.
    return inner, bits_end


def inline_unsupported_reason(key_type: str) -> str | None:
    if key_type not in INLINE_TYPES:
        if key_type == "ec":
            return (
                "Inline art is not supported for ec keys because OpenSSL validates that an "
                "EC point lies on its curve."
            )
        if key_type in ML_KEM_TYPES:
            return (
                "Inline art is not supported for ML-KEM keys because OpenSSL validates "
                "their public-key coefficients."
            )
    return None


def plan_inline(
    der: bytes,
    key_type: str,
    rows: list[str],
    width: int,
    fill: str,
    allow_more: bool,
) -> InlinePlan:
    unsupported = inline_unsupported_reason(key_type)
    if unsupported:
        raise InlineCapacityError(
            f"{unsupported} Use --style auto or --style preamble."
        )

    payload_start, payload_end = inspect_payload(der, key_type)

    # Base64 groups begin at byte offsets divisible by 3. If the payload starts
    # partway through a group, leave its first bytes untouched and start art at
    # the next complete Base64 group.
    aligned_start = payload_start + (-payload_start) % 3
    prefix_chars = (aligned_start // 3) * 4
    payload_bytes = payload_end - aligned_start
    available_chars = (payload_bytes // 3) * 4
    if available_chars == 0:
        raise InlineCapacityError("The key has no complete Base64 groups usable for art")

    gap_chars = (-prefix_chars) % width
    if available_chars < gap_chars:
        max_rows = 0
        default_rows = 0
    else:
        max_rows = (available_chars - gap_chars) // width
        default_rows = max(1, max_rows // 2) if max_rows else 0

    row_count = len(rows)
    if max_rows == 0:
        raise InlineCapacityError(
            f"This key has no room for a {width}-column art row. "
            "Use a larger key (for example --bits 4096), a smaller --width, "
            "or --style preamble."
        )
    if not allow_more and row_count > default_rows:
        raise InlineCapacityError(
            f"{row_count} art rows do not fit within the default half-key budget for this "
            f"{key_type} key at width {width}: {default_rows} row(s) allowed, {max_rows} "
            "row(s) available if all usable key bytes are replaced. Shorten the art, use a "
            "narrower --width, choose a larger key, use --allow-more, or use --style preamble."
        )
    if row_count > max_rows:
        raise InlineCapacityError(
            f"{row_count} art rows are too many for this {key_type} key at width {width}: "
            f"the absolute maximum is {max_rows} row(s). Use a narrower --width, a larger "
            "key, or --style preamble."
        )

    filler = fill * gap_chars
    art_text = "".join(rows)
    replacement_text = filler + art_text
    replacement_bytes = base64.b64decode(replacement_text, validate=True)
    if len(replacement_bytes) > payload_bytes:
        raise InlineCapacityError("The art replacement does not fit in the public key payload")

    patched = bytearray(der)
    patched[aligned_start : aligned_start + len(replacement_bytes)] = replacement_bytes
    encoded = base64.b64encode(patched).decode("ascii")

    art_start = prefix_chars + gap_chars
    if encoded[prefix_chars:art_start] != filler:
        raise KeygenError("Internal error: fixed Base64 prefix changed while embedding art")
    if encoded[art_start : art_start + len(art_text)] != art_text:
        raise KeygenError("Internal error: rendered art did not match the requested rows")

    body_lines = [encoded[i : i + width] for i in range(0, len(encoded), width)]
    pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + "\n".join(body_lines)
        + "\n-----END PUBLIC KEY-----\n"
    )
    return InlinePlan(
        pem=pem,
        encoded=encoded,
        width=width,
        prefix_chars=prefix_chars,
        gap_chars=gap_chars,
        max_rows=max_rows,
        default_rows=default_rows,
        payload_bytes=payload_bytes,
        replaced_bytes=len(replacement_bytes),
    )


def build_preamble_pem(real_pub_pem: str, lines: list[str]) -> str:
    return "\n".join(lines) + "\n\n" + real_pub_pem.rstrip("\n") + "\n"


def verify_public_pem(openssl: str, pem: str, label: str) -> None:
    result = subprocess.run(
        [openssl, "pkey", "-pubin", "-noout"],
        input=pem.encode("ascii"),
        capture_output=True,
        timeout=30,
    )
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise KeygenError(f"OpenSSL could not load the generated {label} public key: {stderr}")


def write_private(path: Path, source: Path) -> None:
    path.write_bytes(source.read_bytes())
    try:
        path.chmod(0o600)
    except OSError:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="silly-keygen",
        description=(
            "Generate a real OpenSSL key pair and put ASCII art in the top of its "
            "public key. Inline art fills the Base64 body for supported key types; "
            "preamble art sits above a completely untouched public key. PQC key types "
            "require OpenSSL 3.5 or newer."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  python silly_keygen.py art.txt --type rsa --bits 8192
  python silly_keygen.py tree.txt --type ml-dsa-65 --width 64 --style inline
  python silly_keygen.py tree.txt --type ml-kem-768 --style preamble
  python silly_keygen.py tree.txt --type ed25519 --width 16 --style inline
  python silly_keygen.py card.txt --type ec --curve P-521 --style preamble
  python silly_keygen.py art.txt --type rsa --bits 4096 --width 32 --allow-more
""",
    )
    parser.add_argument("input", type=Path, help="UTF-8/ASCII art file (max 64 columns; inline row limit depends on the key)")
    parser.add_argument(
        "-o", "--output-dir", type=Path, default=Path("."), help="Directory for output files (default: current directory)"
    )
    parser.add_argument("--name", help="Base output filename (default: input filename without extension)")
    parser.add_argument(
        "--type",
        dest="key_type",
        default="rsa",
        metavar="TYPE",
        help=(
            "Key type (default: rsa). Classic: rsa, rsa-pss, ec, ed25519, ed448, "
            "x25519, x448. PQC (OpenSSL 3.5+): ml-dsa-44/65/87, "
            "ml-kem-512/768/1024, slh-dsa-sha2-*, slh-dsa-shake-*"
        ),
    )
    parser.add_argument("--bits", type=int, help="RSA modulus size in bits (default: 8192 for rsa/rsa-pss)")
    parser.add_argument("--curve", default="prime256v1", help="EC curve name for --type ec (default: prime256v1)")
    parser.add_argument(
        "--style",
        choices=("auto", "inline", "preamble"),
        default="auto",
        help="auto: inline when it fits, otherwise preamble; inline: art inside Base64 body; preamble: art above untouched key",
    )
    parser.add_argument("--width", type=int, help="Canvas width, multiple of 4 from 4 to 64 (default: next multiple of 4 above longest line)")
    parser.add_argument("--fill", default="i", help="Single Base64 character used for blank/padded canvas cells (default: i)")
    parser.add_argument("--strict", action="store_true", help="Reject non-Base64 symbols instead of using the built-in lookalike map")
    parser.add_argument("--allow-more", action="store_true", help="Inline mode: allow art to replace up to all usable key bytes instead of at most half")
    parser.add_argument("--openssl", help="Path to the openssl executable (or set OPENSSL_BIN)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        args.key_type = normalize_key_type(args.key_type)
        if len(args.fill) != 1 or args.fill not in BASE64_CHARS:
            raise KeygenError("--fill must be one character from A-Z, a-z, 0-9, +, /")
        if args.key_type in ("rsa", "rsa-pss"):
            bits = args.bits if args.bits is not None else 8192
            if bits < 512:
                raise KeygenError("--bits must be at least 512")
        else:
            if args.bits is not None:
                raise KeygenError("--bits only applies to --type rsa and --type rsa-pss")
            bits = 0

        if args.name and Path(args.name).name != args.name:
            raise KeygenError("--name must be a filename base, without directory separators")

        input_path = args.input
        lines = read_art_file(input_path)
        width = resolve_width(lines, args.width)
        rows: list[str] = []
        mapped_count = 0
        if args.style == "inline":
            unsupported = inline_unsupported_reason(args.key_type)
            if unsupported:
                raise KeygenError(
                    f"{unsupported} Use --style auto or --style preamble."
                )
            rows, mapped_count = make_inline_rows(lines, width, args.fill, args.strict)

        openssl = find_openssl(args.openssl)
        version, version_tuple = openssl_version(openssl)
        if args.key_type in PQC_ALGORITHMS and (
            version_tuple is None or version_tuple < PQC_MIN_VERSION
        ):
            raise KeygenError(
                f"--type {args.key_type} requires OpenSSL 3.5 or newer, but {openssl} "
                f"reports {version or 'an unknown version'}. Pass --openssl PATH or set "
                "OPENSSL_BIN to a PQC-capable OpenSSL 3.5+ installation."
            )
        print(
            f"Generating {args.key_type}"
            + (f" {bits}-bit" if bits else f" ({args.curve})" if args.key_type == "ec" else "")
            + f" key with {version or 'OpenSSL'}...",
            file=sys.stderr,
        )

        with tempfile.TemporaryDirectory(prefix="silly-keygen-") as temp_name:
            workdir = Path(temp_name)
            private_temp, der, real_pub_pem = generate_real_key(
                openssl, args.key_type, bits, args.curve, workdir
            )

            inline_plan: InlinePlan | None = None
            style = args.style
            fallback_reason = ""

            if style in ("auto", "inline"):
                unsupported = inline_unsupported_reason(args.key_type)
                if unsupported:
                    style = "preamble"
                    fallback_reason = unsupported
                else:
                    candidate_rows = rows
                    candidate_mapped = mapped_count
                    try:
                        if args.style == "auto":
                            candidate_rows, candidate_mapped = make_inline_rows(
                                lines, width, args.fill, args.strict
                            )
                    except KeygenError as exc:
                        style = "preamble"
                        fallback_reason = str(exc)
                    else:
                        try:
                            inline_plan = plan_inline(
                                der,
                                args.key_type,
                                candidate_rows,
                                width,
                                args.fill,
                                args.allow_more,
                            )
                            rows = candidate_rows
                            mapped_count = candidate_mapped
                            style = "inline"
                        except InlineCapacityError as exc:
                            if args.style == "inline":
                                raise KeygenError(str(exc)) from exc
                            style = "preamble"
                            fallback_reason = str(exc)

            if style == "inline":
                assert inline_plan is not None
                public_pem = inline_plan.pem
            else:
                public_pem = build_preamble_pem(real_pub_pem, lines)
                style = "preamble"

            verify_public_pem(openssl, public_pem, style)

            output_dir: Path = args.output_dir
            output_dir.mkdir(parents=True, exist_ok=True)
            name = args.name or input_path.stem
            private_out = output_dir / f"{name}.private.pem"
            public_out = output_dir / f"{name}.pub.pem"
            real_out = output_dir / f"{name}.real.pub.pem"

            write_private(private_out, private_temp)
            public_out.write_text(public_pem, encoding="ascii", newline="\n")
            real_out.write_text(real_pub_pem, encoding="ascii", newline="\n")

        print(f"Placement: {style}")
        if style == "inline" and inline_plan is not None:
            percent = 100 * inline_plan.replaced_bytes / max(1, inline_plan.payload_bytes)
            print(
                f"Art: {len(rows)} row(s) x {width} columns; "
                f"{inline_plan.replaced_bytes} of {inline_plan.payload_bytes} usable "
                f"public-key payload bytes replaced ({percent:.1f}%)."
            )
            print(
                f"Capacity at width {width}: {inline_plan.default_rows} row(s) by default "
                f"(half-key budget), {inline_plan.max_rows} row(s) maximum."
            )
            if mapped_count:
                print(
                    f"Note: {mapped_count} non-Base64 character(s) were transliterated; "
                    "use --strict to reject them instead."
                )
        else:
            if fallback_reason and args.style == "auto":
                print(f"Note: auto selected preamble: {fallback_reason}")
            print(f"Art: {len(lines)} line(s), preserved verbatim above the untouched public key.")

        print(f"Private key:       {private_out}")
        print(f"Public key:        {public_out}")
        print(f"Clean public key:  {real_out}")
        if style == "inline":
            print(
                "Important: inline art modifies the public key material. "
                f"{private_out.name} matches {real_out.name}, not {public_out.name}."
            )
        else:
            print(
                "The preamble public key is unchanged inside the PEM block, so it still "
                f"matches {private_out.name}."
            )
        return 0
    except KeygenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
