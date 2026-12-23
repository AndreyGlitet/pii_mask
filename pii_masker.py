

import re
import sys
from pathlib import Path


EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

PHONE = re.compile(
    r"(?<!\d)"
    r"(?:\+?7|8)?"
    r"[\s\-()]*\d{3}"
    r"[\s\-()]*\d{3}"
    r"[\s\-]*\d{2}"
    r"[\s\-]*\d{2}"
    r"(?!\d)"
)

CARD = re.compile(
    r"(?<!\d)"
    r"\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}"
    r"(?!\d)"
)

URL = re.compile(r"(?:https?://|ftp://|www\.)[^\s<>\"']+")

DATE = re.compile(
    r"\b"
    r"(?:"
    r"\d{1,2}[./-]\d{1,2}[./-]\d{2,4}"
    r"|"
    r"\d{4}[./-]\d{1,2}[./-]\d{1,2}"
    r")"
    r"\b"
)


stats = {
    "url": 0,
    "email": 0,
    "card": 0,
    "phone": 0,
    "date": 0,
}


def mask_email(m):
    local, _sep, domain = m.group(0).partition("@")
    return "*" * len(local) + "@" + domain


def _mask_keep_last(m, keep):
    s = m.group(0)

    digit_positions = [i for i, c in enumerate(s) if c.isdigit()]

    if len(digit_positions) > keep:
        start = digit_positions[-keep]
    else:
        start = 0

    result_chars = []
    for i, c in enumerate(s):
        if i >= start and c.isdigit():
            result_chars.append(c)
        else:
            result_chars.append("*")
    return "".join(result_chars)


def mask_card(m):
    return _mask_keep_last(m, 4)


def mask_phone(m):
    return _mask_keep_last(m, 2)


def mask_text(text):
    rules = [
        ("url",   URL,   lambda m: "[URL]"),
        ("email", EMAIL, mask_email),
        ("card",  CARD,  mask_card),
        ("phone", PHONE, mask_phone),
        ("date",  DATE,  lambda m: "[DATE]"),
    ]

    for name, rx, replace_fn in rules:
        text, count = rx.subn(replace_fn, text)
        stats[name] += count

    return text


def read_text_auto(path):
    raw = path.read_bytes()

    binary_magic = {
        b"\xD0\xCF\x11\xE0": "DOC/XLS/PPT (старый формат Office)",
        b"PK\x03\x04":       "DOCX/XLSX/PPTX (новый формат Office)",
        b"%PDF":             "PDF",
    }

    for magic, label in binary_magic.items():
        if raw.startswith(magic):
            raise SystemExit(
                f"Файл {path.name} — это {label}, а не текст.\n"
                f"Открой его в Word/соответствующей программе и сохрани как "
                f"'Обычный текст (*.txt)' в кодировке UTF-8."
            )

    encodings = (
        "utf-8-sig",
        "utf-16",
        "utf-8",
        "cp1251",
        "cp866",
        "koi8-r",
        "utf-16-le",
        "utf-16-be",
    )

    for enc in encodings:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue

    raise SystemExit(
        f"Не удалось определить кодировку {path.name}.\n"
        f"Первые байты: {raw[:16]!r}\n"
        f"Открой файл и пересохрани как текст в UTF-8."
    )


def main():
    if len(sys.argv) < 2:
        print("Использование: python pii_masker.py <файл>")
        return 1

    src = Path(sys.argv[1])
    if not src.is_file():
        print(f"Файл не найден: {src}")
        return 1

    text, enc = read_text_auto(src)
    print(f"Кодировка файла: {enc}")

    masked = mask_text(text)

    out = src.with_name(f"{src.stem}.masked{src.suffix}")
    out.write_text(masked, encoding="utf-8")

    print("\nНайдено:")
    for name, count in stats.items():
        print(f"  {name:<5}: {count}")
    print(f"  total: {sum(stats.values())}")
    print(f"\nРезультат: {out}")

    return 0


if __name__ == "__main__":
    sys.exit(main())