import argparse
import hashlib
import hmac
import itertools
import sys
import time

ALPHABETS = {
    'a': "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    'd': "0123456789",
    'l': "abcdefghijklmnopqrstuvwxyz",
    'u': "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
}

_HASH = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}


def parse_mask(mask: str):
    if not mask:
        raise ValueError("Пустая маска")
    out = []
    for ch in mask:
        if ch not in ALPHABETS:
            raise ValueError(f"Неизвестный символ маски: {ch!r}")
        out.append(ALPHABETS[ch])
    return out


def detect_algorithm(hash_hex: str) -> str:
    size = len(hash_hex) // 2
    mapping = {16: "md5", 20: "sha1", 32: "sha256"}
    if size not in mapping:
        raise ValueError(f"Неизвестный размер HASH: {size} байт")
    return mapping[size]


def load_vector(path: str):
    with open(path, "r", encoding="utf-8") as f:
        parts = f.read().strip().split("*")
    if len(parts) != 9:
        raise ValueError(f"Ожидалось 9 полей, получено {len(parts)}")
    ni, nr, gx, gy, ci, cr, sa, idi, h = (bytes.fromhex(p) for p in parts)
    return {
        "ni": ni, "nr": nr, "gx": gx, "gy": gy,
        "ci": ci, "cr": cr, "sa": sa, "idi": idi,
        "hash": h, "algo": detect_algorithm(parts[8]),
    }


def prf(key: bytes, data: bytes, algo: str) -> bytes:
    return hmac.new(key, data, _HASH[algo]).digest()


def make_checker(v: dict):
    """Замыкание: psk -> True/False. Предвычисляет неизменяемые части."""
    algo = v["algo"]
    nonces = v["ni"] + v["nr"]
    body = v["gx"] + v["gy"] + v["ci"] + v["cr"] + v["sa"] + v["idi"]
    target = v["hash"]

    def check(psk: bytes) -> bool:
        skeyid = hmac.new(psk, nonces, _HASH[algo]).digest()
        return hmac.new(skeyid, body, _HASH[algo]).digest() == target

    return check


def generate_passwords(alphabets):
    for tup in itertools.product(*alphabets):
        yield "".join(tup)


def main():
    ap = argparse.ArgumentParser(
        description="Восстановление PSK IKEv1 Aggressive Mode по маске алфавитов"
    )
    ap.add_argument("-m", "--mask", required=True,
                    help="Маска алфавитов a/d/l/u, например aaadd")
    ap.add_argument("vector_file")
    args = ap.parse_args()

    alphabets = parse_mask(args.mask)
    v = load_vector(args.vector_file)
    check = make_checker(v)

    total = 1
    for a in alphabets:
        total *= len(a)

    print("=" * 68)
    print(f"[*] Файл:            {args.vector_file}")
    print(f"[*] Алгоритм PRF:    {v['algo'].upper()} "
          f"(по размеру HASH = {len(v['hash'])} байт)")
    print(f"[*] Маска:           {args.mask}  (длины: {[len(a) for a in alphabets]})")
    print(f"[*] Всего вариантов: {total:,}")
    print(f"[*] Целевой HASH:    {v['hash'].hex()}")
    print("=" * 68)

    start = time.time()
    last = start
    count = 0
    found = None

    for pwd in generate_passwords(alphabets):
        count += 1
        if check(pwd.encode("utf-8")):
            found = pwd
            break
        now = time.time()
        if now - last >= 1.0:
            elapsed = now - start
            speed = count / elapsed if elapsed else 0
            pct = 100.0 * count / total
            eta = (total - count) / speed if speed else 0
            print(f"[*] {count:>12,} / {total:,} ({pct:6.2f}%) | "
                  f"{speed:>10,.0f} поп/с | ETA {eta:>7.1f} с | текущий: {pwd}",
                  file=sys.stderr)
            last = now

    elapsed = time.time() - start
    print("=" * 68)
    if found is not None:
        print(f"[+] ПАРОЛЬ НАЙДЕН:   {found}")
        print(f"[+] Проверено:       {count:,} / {total:,}")
        print(f"[+] Время / скорость: {elapsed:.2f} с / {count/elapsed:,.0f} поп/с")
        print("=" * 68)
        return 0
    print(f"[-] ПАРОЛЬ НЕ НАЙДЕН")
    print(f"[-] Проверено:       {count:,} / {total:,}")
    print(f"[-] Время / скорость: {elapsed:.2f} с / {count/elapsed:,.0f} поп/с")
    print("=" * 68)
    return 1


if __name__ == "__main__":
    sys.exit(main())