#!pip install pycryptodome

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

#PKCS 7
def pad(message):
    padding_length = 16 - (len(message) % 16)
    padding = bytes([padding_length] * padding_length)
    return message + padding

def unpad(padded_message):
    padding_length = padded_message[-1]  # message always ends with byte of # pad
    return padded_message[:-padding_length]

def encrypt_aes_ecb(key: bytes, plaintext: bytes):
    cipher = AES.new(key, AES.MODE_ECB)
    padded_text = pad(plaintext)
    print("debug padded_text len", len(padded_text))
    cipher_text = b""
    for i in range(0, len(padded_text), 16):
        cur_block = padded_text[i:i+16]
        print("debug cur_block", cur_block)
        cipher_text += cipher.encrypt(cur_block)
    return cipher_text

def decrypt_aes_ecb(key: bytes, ciphertext: bytes):
    cipher = AES.new(key, AES.MODE_ECB)
    plaintext_pad = b""
    for i in range(0, len(ciphertext), 16):
        cur_block = ciphertext[i:i+16]
        plaintext_pad += cipher.decrypt(cur_block)
    return unpad(plaintext_pad)

# Generate key and IV
key = get_random_bytes(16)
iv = get_random_bytes(16)

message = b"12345678 abcdefgh ijklmnop"
print("Input text (ASCII, HEX) ( msg length: ", len(message), ")")
print(message, " : " , message.hex())
print()

# Encrypt
cipher = AES.new(key, AES.MODE_ECB)
padded_message = pad(message)

print("Input text + pad (HEX)")
print(padded_message.hex())
ciphertext = cipher.encrypt(padded_message)

print("ECB Cipher Text (HEX)")
print(ciphertext.hex())

# Decrypt modified ciphertext
cipher = AES.new(key, AES.MODE_ECB)
decrypted = cipher.decrypt(bytes(ciphertext))
print("ECB Decrypted with padding (HEX)")
print(decrypted.hex())

print()
print("ECB Decrypted with no padding (ASCII, HEX)")
print(unpad(decrypted), " : ", unpad(decrypted).hex())

