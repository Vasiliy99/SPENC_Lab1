import argparse
import hashlib
import hmac
import os
import sys

NI = bytes.fromhex("0102030405060708")
NR = bytes.fromhex("1112131415161718")
G_XI = bytes.fromhex("A1B2C3D4E5F60718293A4B5C6D7E8F90")  
G_XR = bytes.fromhex("F0E1D2C3B4A5968778695A4B3C2D1E0F")  
CI = bytes.fromhex("CAFEBABE")                   
CR = bytes.fromhex("DEADBEEF")                   
SAI = bytes.fromhex("00000001000000010000000100000001")  
IDI = bytes.fromhex("026964")                   

def prf_md5(key: bytes, data: bytes) -> bytes:
    """PRF для MD5 = HMAC-MD5."""
    return hmac.new(key, data, hashlib.md5).digest()

def prf_sha1(key: bytes, data: bytes) -> bytes:
    """PRF для SHA1 = HMAC-SHA1."""
    return hmac.new(key, data, hashlib.sha1).digest()

def compute_skeyid(psk: bytes, ni: bytes, nr: bytes, algo: str) -> bytes:
    """SKEYID = prf(PSK, Ni | Nr) для PSK-аутентификации."""
    data = ni + nr
    if algo == "md5":
        return prf_md5(psk, data)
    elif algo == "sha1":
        return prf_sha1(psk, data)
    else:
        raise ValueError("algo must be 'md5' or 'sha1'")

def compute_hash_i(skeyid: bytes, g_xi: bytes, g_xr: bytes,
                   ci: bytes, cr: bytes, sai: bytes, idi: bytes,
                   algo: str) -> bytes:
    """HASH_I = prf(SKEYID, g_xi | g_xr | CKY-I | CKY-R | SAi_b | IDii_b)."""
    data = g_xi + g_xr + ci + cr + sai + idi
    if algo == "md5":
        return prf_md5(skeyid, data)
    elif algo == "sha1":
        return prf_sha1(skeyid, data)
    else:
        raise ValueError("algo must be 'md5' or 'sha1'")

def build_vector(psk: bytes, algo: str) -> str:
    """Собирает строку Ni*Nr*g_x*g_y*Ci*Cr*SAi*IDi*HASH в hex."""
    skeyid = compute_skeyid(psk, NI, NR, algo)
    hash_i = compute_hash_i(skeyid, G_XI, G_XR, CI, CR, SAI, IDI, algo)

    parts = [NI.hex(), NR.hex(), G_XI.hex(), G_XR.hex(),
             CI.hex(), CR.hex(), SAI.hex(), IDI.hex(), hash_i.hex()]
    return "*".join(parts)

def main():
    parser = argparse.ArgumentParser(
        description="Генератор тестовых заданий IKEv1 Aggressive Mode PSK"
    )
    parser.add_argument("-m", "--mode", required=True,
                        choices=["md5", "sha1"],
                        help="алгоритм хеширования (PRF)")
    parser.add_argument("-p", "--password", required=True,
                        help="пароль (pre-shared key)")
    args = parser.parse_args()

    psk = args.password.encode("utf-8")
    vector = build_vector(psk, args.mode)
    print(vector)

if __name__ == "__main__":
    main()