import streamlit as st
import base64
import numpy as np


# ==========================================
# BAGIAN 1: LOGIKA ALGORITMA KRIPTOGRAFI
# ==========================================

# 1. VIGENERE CIPHER
def vigenere_cipher(text, key, mode="encrypt"):
    result = ""
    key = key.upper()
    k_len = len(key)
    if k_len == 0: return text

    idx = 0
    for char in text:
        if char.isalpha():
            p = ord(char.upper()) - 65
            k = ord(key[idx % k_len]) - 65
            if mode == "encrypt":
                res = (p + k) % 26
            else:
                res = (p - k) % 26
            result += chr(res + 65)
            idx += 1
        else:
            result += char
    return result


# 2. AFFINE CIPHER
def modInverse(a, m):
    for x in range(1, m):
        if (a * x) % m == 1: return x
    return None


def affine_cipher(text, a, b, mode="encrypt"):
    result = ""
    a_inv = modInverse(a, 26) if mode == "decrypt" else None
    if mode == "decrypt" and a_inv is None:
        return "ERROR: 'a' tidak memiliki invers (pilih angka lain seperti 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25)"

    for char in text:
        if char.isalpha():
            p = ord(char.upper()) - 65
            if mode == "encrypt":
                res = (a * p + b) % 26
            else:
                res = (a_inv * (p - b)) % 26
            result += chr(res + 65)
        else:
            result += char
    return result


# 3. PLAYFAIR CIPHER (Standard 26 huruf, I/J digabung)
def prepare_playfair_key(key):
    key = key.upper().replace("J", "I")
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    matrix_str = ""
    for char in key + alphabet:
        if char not in matrix_str and char in alphabet:
            matrix_str += char
    return [list(matrix_str[i:i + 5]) for i in range(0, 25, 5)]


def playfair_cipher(text, key, mode="encrypt"):
    matrix = prepare_playfair_key(key)

    def find_pos(char):
        for r, row in enumerate(matrix):
            for c, val in enumerate(row):
                if val == char: return r, c
        return None

    text = text.upper().replace("J", "I")
    processed_text = ""
    i = 0
    while i < len(text):
        if not text[i].isalpha():
            i += 1;
            continue
        processed_text += text[i]
        if i + 1 < len(text) and text[i] == text[i + 1]:
            processed_text += "X"
        elif i + 1 < len(text) and text[i + 1].isalpha():
            processed_text += text[i + 1]
            i += 1
        else:
            processed_text += "X"
        i += 1

    result = ""
    shift = 1 if mode == "encrypt" else -1
    for i in range(0, len(processed_text), 2):
        r1, c1 = find_pos(processed_text[i])
        r2, c2 = find_pos(processed_text[i + 1])
        if r1 == r2:
            result += matrix[r1][(c1 + shift) % 5] + matrix[r2][(c2 + shift) % 5]
        elif c1 == c2:
            result += matrix[(r1 + shift) % 5][c1] + matrix[(r2 + shift) % 5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result


# 4. HILL CIPHER (Matriks 2x2)
def hill_cipher(text, key_matrix, mode="encrypt"):
    text = "".join([c.upper() for c in text if c.isalpha()])
    if len(text) % 2 != 0: text += "X"

    matrix = np.array(key_matrix)
    if mode == "decrypt":
        det = int(np.round(np.linalg.det(matrix))) % 26
        inv_det = modInverse(det, 26)
        if inv_det is None: return "ERROR: Matriks tidak bisa diinvers!"
        adj = np.array([[matrix[1, 1], -matrix[0, 1]], [-matrix[1, 0], matrix[0, 0]]])
        matrix = (inv_det * adj) % 26

    result = ""
    for i in range(0, len(text), 2):
        pair = np.array([ord(text[i]) - 65, ord(text[i + 1]) - 65])
        res = np.dot(matrix, pair) % 26
        result += chr(int(res[0]) + 65) + chr(int(res[1]) + 65)
    return result


# 5. ENIGMA CIPHER (Sederhana: 3 Rotor + Reflector)
def enigma_cipher(text, key):
    # key berupa 3 huruf posisi awal rotor, misal "ABC"
    if len(key) < 3: key = "AAA"
    r1_pos = ord(key[0].upper()) - 65
    r2_pos = ord(key[1].upper()) - 65
    r3_pos = ord(key[2].upper()) - 65

    # Rotor wiring sederhana
    rotors = ["EKMFLGDQVZNTOWYHXUSPAIBRCJ", "AJDKSIRUXBLHWTMCQGZNPYFVOE", "BDFHJLCPDSXUSPAIBRCJEYQVZ"]
    reflector = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

    result = ""
    for char in text.upper():
        if char.isalpha():
            c = ord(char) - 65
            # Ke depan melalui rotor
            c = (ord(rotors[0][(c + r1_pos) % 26]) - 65 - r1_pos) % 26
            c = (ord(rotors[1][(c + r2_pos) % 26]) - 65 - r2_pos) % 26
            c = (ord(rotors[2][(c + r3_pos) % 26]) - 65 - r3_pos) % 26
            # Reflector
            c = ord(reflector[c]) - 65
            # Balik melalui rotor
            c = (rotors[2].find(chr((c + r3_pos) % 26 + 65)) - r3_pos) % 26
            c = (rotors[1].find(chr((c + r2_pos) % 26 + 65)) - r2_pos) % 26
            c = (rotors[0].find(chr((c + r1_pos) % 26 + 65)) - r1_pos) % 26
            result += chr(c + 65)
            # Step rotor
            r1_pos = (r1_pos + 1) % 26
        else:
            result += char
    return result


# ==========================================
# BAGIAN 2: ANTARMUKA (GUI)
# ==========================================

st.set_page_config(page_title="Kriptografi Klasik", layout="centered")
st.title("Kalkulator Kriptografi")
st.write("Implementasi 5 Algoritma Klasik (Teks & File)")

menu = ["Vigenere Cipher", "Affine Cipher", "Playfair Cipher", "Hill Cipher", "Enigma Cipher"]
pilihan = st.sidebar.selectbox("Pilih Algoritma", menu)

tab1, tab2 = st.tabs(["Teks", "File (Multimedia)"])

with tab1:
    pesan = st.text_area("Plaintext / Ciphertext:")

    # Input Kunci Spesifik tiap algoritma
    if pilihan == "Affine Cipher":
        col_a, col_b = st.columns(2)
        kunci_a = col_a.number_input("Kunci a (Ganjil)", value=5, step=2)
        kunci_b = col_b.number_input("Kunci b (Pergeseran)", value=8)
    elif pilihan == "Hill Cipher":
        st.info("Kunci Matriks 2x2: [a, b, c, d]")
        k_a = st.number_input("a", value=3);
        k_b = st.number_input("b", value=3)
        k_c = st.number_input("c", value=2);
        k_d = st.number_input("d", value=5)
    else:
        kunci = st.text_input("Kunci (Key):", value="KUNCI")

    col1, col2 = st.columns(2)
    with col1:
        btn_enk = st.button("Enkripsi Teks")
    with col2:
        btn_dek = st.button("Dekripsi Teks")

    hasil = ""
    if btn_enk or btn_dek:
        mode = "encrypt" if btn_enk else "decrypt"
        if pilihan == "Vigenere Cipher":
            hasil = vigenere_cipher(pesan, kunci, mode)
        elif pilihan == "Affine Cipher":
            hasil = affine_cipher(pesan, kunci_a, kunci_b, mode)
        elif pilihan == "Playfair Cipher":
            hasil = playfair_cipher(pesan, kunci, mode)
        elif pilihan == "Hill Cipher":
            hasil = hill_cipher(pesan, [[k_a, k_b], [k_c, k_d]], mode)
        elif pilihan == "Enigma Cipher":
            hasil = enigma_cipher(pesan, kunci)  # Enigma enk/dek sama
        st.success("Hasil:")
        st.code(hasil)

with tab2:
    st.warning("File multimedia akan diproses via Base64. Untuk file besar, proses mungkin memakan waktu.")
    uploaded_file = st.file_uploader("Upload File (Gambar/Audio/Video/DB)")

    if uploaded_file:
        file_bytes = uploaded_file.read()
        b64_data = base64.b64encode(file_bytes).decode()

        if st.button("Proses Enkripsi File"):
            # Kita gunakan Vigenere sebagai contoh proses file karena paling stabil untuk Base64
            # Menggunakan kunci dari input tab1
            cipher_b64 = vigenere_cipher(b64_data, kunci if 'kunci' in locals() else "KUNCI", "encrypt")
            st.download_button("Download Encrypted File (.txt)", cipher_b64, file_name="encrypted_file.txt")
            st.info("File dienkripsi menjadi teks. Untuk mengembalikan, masukkan teks tersebut ke menu dekripsi.")