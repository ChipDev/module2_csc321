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

def xor_bytes(a: bytes, b: bytes):
    if len(a) != len(b):
        print("FAIL: xor inputs must have equal lengths")
        return 0
    return bytes(x ^ y for x, y in zip(a, b))

#def encrypt_aes_ecb(key: bytes, plaintext: bytes):
#    cipher = AES.new(key, AES.MODE_ECB)
#    padded_text = pad(plaintext)
#    print("debug padded_text len", len(padded_text))
#    cipher_text = b""
#    for i in range(0, len(padded_text), 16):
#        cur_block = padded_text[i:i+16]
#        print("debug cur_block", cur_block)
#        cipher_text += cipher.encrypt(cur_block)
#    return cipher_text

#def decrypt_aes_ecb(key: bytes, ciphertext: bytes):
#    cipher = AES.new(key, AES.MODE_ECB)
#    plaintext_pad = b""
#    for i in range(0, len(ciphertext), 16):
#        cur_block = ciphertext[i:i+16]
#        plaintext_pad += cipher.decrypt(cur_block)
#    return unpad(plaintext_pad)

def encrypt_aes_cbc(key: bytes, plaintext: bytes, iv: bytes):
    if(len(iv) != 16):
        print("FAIL: iv != 16 bytes")
        return 0

    cipher = AES.new(key, AES.MODE_ECB) #maintain ECB for manual implementation
    padded_text = pad(plaintext)
#    print("debug padded_text len", len(padded_text))
    cipher_text = b""
    last_cipherblock = iv
    for i in range(0, len(padded_text), 16):
        cur_block = padded_text[i:i+16]
        cur_block = xor_bytes(cur_block, last_cipherblock)
        last_cipherblock = cipher.encrypt(cur_block)
        cipher_text += last_cipherblock
    return cipher_text

def decrypt_aes_cbc(key: bytes, ciphertext: bytes, iv: bytes):
    cipher = AES.new(key, AES.MODE_ECB)  # manual CBC using ECB primitive
    plain_text = b""
    last_cipherblock = iv
    for i in range(0, len(ciphertext), 16):
        cur_block = ciphertext[i:i+16]
        decrypted_block = cipher.decrypt(cur_block)
        decrypted_block = xor_bytes(decrypted_block, last_cipherblock)
        plain_text += decrypted_block
        last_cipherblock = cur_block
    return unpad(plain_text)


# Generate key and IV
key = get_random_bytes(16)
iv = get_random_bytes(16)

# Take in file / message
message = b"12345678 abcdefgh ijklmnop"
print("Input text (ASCII, HEX) ( msg length: ", len(message), ")")
print(message, " : " , message.hex())

encrypted = encrypt_aes_cbc(key, message, iv)
print("Encrypted (ASCII, HEX) ( msg length ", len(encrypted), ")")
print(encrypted, " : ", encrypted.hex())

decrypted = decrypt_aes_cbc(key, encrypted, iv)
print("Decrypted (ASCII, HEX) ( msg length ", len(decrypted), ")")
print(decrypted, " : ", decrypted.hex())


print()
if message == decrypted:
    print("CBC Success!")
else:
    print("CBC FAIL")
