import streamlit as st
from PIL import Image
import base64, io, zipfile, os
import hashlib
import numpy as np

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding
import secrets

# =====================================================
# RSA FUNCTIONS
# =====================================================

def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key.public_key(), private_key

def rsa_encrypt(data, public_key):
    return public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_decrypt(cipher, private_key):
    return private_key.decrypt(
        cipher,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def serialize_private_key(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

def load_private_key(data):
    return serialization.load_pem_private_key(data, password=None)

# =====================================================
# AES FUNCTIONS
# =====================================================

def aes_encrypt(message):
    key = secrets.token_bytes(32)  # AES-256
    iv = secrets.token_bytes(16)

    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(message.encode()) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return key, iv, ciphertext

def aes_decrypt(key, iv, ciphertext):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode()

# =====================================================
# STEGANOGRAPHY FUNCTIONS
# =====================================================

def to_binary(data):
    return ''.join(format(b, '08b') for b in data)

def embed_data(image, data):
    img = image.convert("RGB")
    pixels = img.load()

    length = len(data)
    header = format(length, '032b')
    binary_data = header + to_binary(data)

    capacity = img.width * img.height * 3
    if len(binary_data) > capacity:
        raise ValueError("❌ Image capacity insufficient")

    idx = 0
    for y in range(img.height):
        for x in range(img.width):
            r, g, b = pixels[x, y]
            if idx < len(binary_data):
                r = (r & ~1) | int(binary_data[idx]); idx += 1
            if idx < len(binary_data):
                g = (g & ~1) | int(binary_data[idx]); idx += 1
            if idx < len(binary_data):
                b = (b & ~1) | int(binary_data[idx]); idx += 1
            pixels[x, y] = (r, g, b)
            if idx >= len(binary_data):
                return img
    return img

def extract_data(image):
    img = image.convert("RGB")
    pixels = img.load()

    bits = ""
    for y in range(img.height):
        for x in range(img.width):
            r, g, b = pixels[x, y]
            bits += f"{r&1}{g&1}{b&1}"

    length = int(bits[:32], 2)
    data_bits = bits[32:32 + length * 8]

    extracted = bytearray()
    for i in range(0, len(data_bits), 8):
        extracted.append(int(data_bits[i:i+8], 2))

    return bytes(extracted)

# =====================================================
# STREAMLIT UI
# =====================================================

st.set_page_config("SecureStego", layout="centered")
st.title("🔐 SecureStego – Hybrid RSA–AES Image Steganography")

tab1, tab2 = st.tabs(["🔒 Encrypt & Embed", "🔓 Extract & Decrypt"])

# =====================================================
# ENCRYPT
# =====================================================

with tab1:
    img_file = st.file_uploader("Upload Cover Image", type=["png", "jpg"])
    message = st.text_area("Secret Message")

    if st.button("Encrypt & Embed"):
        if img_file and message:
            image = Image.open(img_file)

            # HASH
            msg_hash = hashlib.sha256(message.encode()).digest()

            # AES
            aes_key, iv, cipher_text = aes_encrypt(message)

            # RSA
            pub, priv = generate_rsa_keys()
            enc_key = rsa_encrypt(aes_key + iv, pub)

            payload = base64.b64encode(enc_key + msg_hash + cipher_text)

            stego = embed_data(image, payload)
            st.image(stego, caption="Stego Image")

            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w") as zipf:
                img_bytes = io.BytesIO()
                stego.save(img_bytes, format="PNG")
                zipf.writestr("stego.png", img_bytes.getvalue())
                zipf.writestr("private_key.pem", serialize_private_key(priv))

            zip_buf.seek(0)
            st.download_button("⬇️ Download ZIP", zip_buf, "SecureStego_Output.zip")
            st.success("✅ Secure embedding complete")

# =====================================================
# DECRYPT
# =====================================================

with tab2:
    stego_img = st.file_uploader("Upload Stego Image", type=["png"])
    key_file = st.file_uploader("Upload Private Key", type=["pem"])

    if st.button("Extract & Decrypt"):
        if stego_img and key_file:
            image = Image.open(stego_img)
            data = base64.b64decode(extract_data(image))

            private_key = load_private_key(key_file.read())

            enc_key = data[:256]
            msg_hash = data[256:288]
            cipher = data[288:]

            key_iv = rsa_decrypt(enc_key, private_key)
            aes_key, iv = key_iv[:32], key_iv[32:]

            message = aes_decrypt(aes_key, iv, cipher)

            if hashlib.sha256(message.encode()).digest() == msg_hash:
                st.success("✅ Integrity Verified")
                st.text_area("Decrypted Message", message)
            else:
                st.error("❌ Message Tampered")
