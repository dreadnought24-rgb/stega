
import hashlib
import hmac
import math
import struct
from pathlib import Path

import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import (
    ChaCha20Poly1305
)

MAGIC = b"IDM1"
VERSION = 1

SALT_SIZE = 16
NONCE_SIZE = 12

# 4 + 1 + 16 + 12 + 4 + 4 = 41 bytes
HEADER_FORMAT = ">4sB16s12sII"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
HEADER_BITS = HEADER_SIZE * 8


# --------------------------------------------------
# 1. Key derivation
# --------------------------------------------------

def derive_keys(password, salt):
    password = password.encode("utf-8")

    master = hashlib.scrypt(
        password,
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32
    )

    def subkey(label):
        return hmac.new(
            master,
            label,
            hashlib.sha256
        ).digest()

    return (
        subkey(b"ENCRYPT"),
        subkey(b"MAPPING"),
        subkey(b"PIXEL")
    )


# --------------------------------------------------
# 2. Deterministic PRF stream
# --------------------------------------------------

class HMACStream:
    def __init__(self, key, context):
        self.key = key
        self.context = context
        self.counter = 0
        self.buffer = b""

    def read(self, size):
        while len(self.buffer) < size:
            block = hmac.new(
                self.key,
                self.context
                + self.counter.to_bytes(8, "big"),
                hashlib.sha256
            ).digest()

            self.buffer += block
            self.counter += 1

        result = self.buffer[:size]
        self.buffer = self.buffer[size:]
        return result

    def randbelow(self, upper):
        # Rejection sampling: menghindari modulo bias.
        limit = 1 << 64
        threshold = limit % upper

        while True:
            value = int.from_bytes(
                self.read(8), "big"
            )

            if value >= threshold:
                return value % upper


# --------------------------------------------------
# 3. Dynamic mapping: one permutation per message
# --------------------------------------------------

def generate_mapping(mapping_key, salt, nonce):
    stream = HMACStream(
        mapping_key,
        b"IDM1-MAPPING" + salt + nonce
    )

    permutation = list(range(64))

    # Fisher-Yates shuffle
    for i in range(63, 0, -1):
        j = stream.randbelow(i + 1)
        permutation[i], permutation[j] = (
            permutation[j],
            permutation[i]
        )

    inverse = [0] * 64

    for original, mapped in enumerate(permutation):
        inverse[mapped] = original

    return permutation, inverse


# --------------------------------------------------
# 4. Byte stream <-> 6-bit symbols
# --------------------------------------------------

def bytes_to_symbols(data):
    bits = "".join(
        format(byte, "08b")
        for byte in data
    )

    padding = (-len(bits)) % 6
    bits += "0" * padding

    symbols = [
        int(bits[i:i + 6], 2)
        for i in range(0, len(bits), 6)
    ]

    return symbols


def symbols_to_bytes(symbols, byte_length):
    bits = "".join(
        format(value, "06b")
        for value in symbols
    )

    required_bits = byte_length * 8
    bits = bits[:required_bits]

    return bytes(
        int(bits[i:i + 8], 2)
        for i in range(0, required_bits, 8)
    )


# --------------------------------------------------
# 5. Pseudorandom pixel/channel ordering
# --------------------------------------------------

def pixel_order(pixel_key, nonce, start, total):
    indices = range(start, total)

    # PRF ranking: deterministic keyed ordering.
    # Suitable as a prototype; expensive for large images.
    return sorted(
        indices,
        key=lambda i: hmac.new(
            pixel_key,
            b"IDM1-PIXEL"
            + nonce
            + i.to_bytes(8, "big"),
            hashlib.sha256
        ).digest()
    )


# --------------------------------------------------
# 6. Bit conversion and LSB operations
# --------------------------------------------------

def to_bits(data):
    return [
        (byte >> shift) & 1
        for byte in data
        for shift in range(7, -1, -1)
    ]


def bits_to_bytes(bits):
    result = bytearray()

    for i in range(0, len(bits), 8):
        value = 0

        for bit in bits[i:i + 8]:
            value = (value << 1) | bit

        result.append(value)

    return bytes(result)


def write_lsb(array, positions, bits):
    for position, bit in zip(positions, bits):
        array[position] = (
            (int(array[position]) & 0xFE) | bit
        )


def read_lsb(array, positions):
    return [
        int(array[position]) & 1
        for position in positions
    ]


# --------------------------------------------------
# 7. Header
# --------------------------------------------------

def build_header(salt, nonce, ciphertext_length,
                 symbol_count):

    return struct.pack(
        HEADER_FORMAT,
        MAGIC,
        VERSION,
        salt,
        nonce,
        ciphertext_length,
        symbol_count
    )


def parse_header(data):
    (
        magic,
        version,
        salt,
        nonce,
        ciphertext_length,
        symbol_count
    ) = struct.unpack(HEADER_FORMAT, data)

    if magic != MAGIC:
        raise ValueError("Format IDM tidak ditemukan")

    if version != VERSION:
        raise ValueError("Versi tidak didukung")

    expected = math.ceil(
        ciphertext_length * 8 / 6
    )

    if symbol_count != expected:
        raise ValueError("Metadata payload tidak valid")

    return salt, nonce, ciphertext_length, symbol_count


# --------------------------------------------------
# 8. Encoding
# --------------------------------------------------

def encode(input_image, output_image,
           plaintext, password):

    image = Image.open(input_image).convert("RGB")
    array = np.array(image, dtype=np.uint8).copy()
    flat = array.reshape(-1)

    salt = hashlib.sha256(
        b"salt" + hashlib.sha256(
            plaintext.encode("utf-8")
        ).digest()
    ).digest()[:SALT_SIZE]

    # Demo di atas hanya untuk memperlihatkan format.
    # Implementasi sebenarnya wajib memakai salt acak:
    import secrets
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    enc_key, mapping_key, pixel_key = derive_keys(
        password, salt
    )

    plaintext_bytes = plaintext.encode("utf-8")

    ciphertext_length = len(plaintext_bytes) + 16

    symbol_count = math.ceil(
        ciphertext_length * 8 / 6
    )

    header = build_header(
        salt,
        nonce,
        ciphertext_length,
        symbol_count
    )

    # Header menjadi associated data AEAD.
    cipher = ChaCha20Poly1305(enc_key)

    ciphertext = cipher.encrypt(
        nonce,
        plaintext_bytes,
        header
    )

    # Enkripsi menghasilkan panjang yang sesuai prediksi.
    assert len(ciphertext) == ciphertext_length

    # Dynamic mapping satu kali untuk satu pesan.
    permutation, _ = generate_mapping(
        mapping_key, salt, nonce
    )

    original_symbols = bytes_to_symbols(ciphertext)

    mapped_symbols = [
        permutation[value]
        for value in original_symbols
    ]

    payload_bits = "".join(
        format(value, "06b")
        for value in mapped_symbols
    )

    payload_bits = [
        int(bit) for bit in payload_bits
    ]

    header_bits = to_bits(header)

    total_channels = len(flat)

    if total_channels <= HEADER_BITS:
        raise ValueError("Gambar terlalu kecil")

    positions = pixel_order(
        pixel_key,
        nonce,
        HEADER_BITS,
        total_channels
    )

    if len(payload_bits) > len(positions):
        raise ValueError("Kapasitas gambar tidak cukup")

    # Header: posisi kanal RGB pertama.
    write_lsb(
        flat,
        range(HEADER_BITS),
        header_bits
    )

    # Payload: posisi kanal pseudorandom.
    write_lsb(
        flat,
        positions[:len(payload_bits)],
        payload_bits
    )

    Image.fromarray(
        flat.reshape(array.shape),
        mode="RGB"
    ).save(output_image, format="PNG")

    print("Encoding berhasil:", output_image)


# --------------------------------------------------
# 9. Decoding
# --------------------------------------------------

def decode(input_image, password):
    image = Image.open(input_image).convert("RGB")
    array = np.array(image, dtype=np.uint8)
    flat = array.reshape(-1)

    if len(flat) < HEADER_BITS:
        raise ValueError("Gambar terlalu kecil")

    header_bits = read_lsb(
        flat,
        range(HEADER_BITS)
    )

    header = bits_to_bytes(header_bits)

    salt, nonce, ciphertext_length, symbol_count = (
        parse_header(header)
    )

    enc_key, mapping_key, pixel_key = derive_keys(
        password, salt
    )

    required_payload_bits = symbol_count * 6

    total_channels = len(flat)

    positions = pixel_order(
        pixel_key,
        nonce,
        HEADER_BITS,
        total_channels
    )

    if required_payload_bits > len(positions):
        raise ValueError("Payload melebihi kapasitas gambar")

    payload_bits = read_lsb(
        flat,
        positions[:required_payload_bits]
    )

    mapped_symbols = [
        int("".join(map(str, payload_bits[i:i + 6])), 2)
        for i in range(0, required_payload_bits, 6)
    ]

    _, inverse = generate_mapping(
        mapping_key, salt, nonce
    )

    original_symbols = [
        inverse[value]
        for value in mapped_symbols
    ]

    ciphertext = symbols_to_bytes(
        original_symbols,
        ciphertext_length
    )

    cipher = ChaCha20Poly1305(enc_key)

    # Gagal jika password salah atau data dimodifikasi.
    plaintext_bytes = cipher.decrypt(
        nonce,
        ciphertext,
        header
    )

    return plaintext_bytes.decode("utf-8")


# --------------------------------------------------
# 10. Example
# --------------------------------------------------

import argparse

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Image-based Dynamic Mapping Steganography"
    )

    subparsers = parser.add_subparsers(
        dest="mode",
        required=True
    )

    # Mode encoding
    enc_parser = subparsers.add_parser("encode")
    enc_parser.add_argument("--input", required=True)
    enc_parser.add_argument("--output", required=True)
    enc_parser.add_argument("--message", required=True)
    enc_parser.add_argument("--password", required=True)

    # Mode decoding
    dec_parser = subparsers.add_parser("decode")
    dec_parser.add_argument("--input", required=True)
    dec_parser.add_argument("--password", required=True)

    args = parser.parse_args()

    if args.mode == "encode":
        encode(
            args.input,
            args.output,
            args.message,
            args.password
        )

    elif args.mode == "decode":
        result = decode(
            args.input,
            args.password
        )

        print("\n===== HASIL DECODING =====")
        print("Pesan:", result)
