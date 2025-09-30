from cbc import encrypt_aes_cbc, decrypt_aes_cbc
from ecb import encrypt_aes_ecb, decrypt_aes_ecb
from Crypto.Random import get_random_bytes

def print_blocks(data):
    print("block for:",data)
    block_size =16
    for i in range(0, len(data), block_size):
        block = data[i:i+block_size]
        hex_block = " ".join(f"{b:02x}" for b in block)
        print(f"Block {i//block_size}: {hex_block}")


# Generate key and IV
key = get_random_bytes(16)
iv = get_random_bytes(16)

print("key:", key)
print("iv:", iv)

def submit(user_string):
    sanitized_user = user_string.replace(b";", b"%3B").replace(b"=", b"%3D")
    url_text = b"userid=456;userdata=" + sanitized_user + b";session-id=31337"
    print_blocks(url_text)
    return encrypt_aes_cbc(key, url_text, iv)

def verify(ciphertext):
    plaintext = decrypt_aes_cbc(key, ciphertext, iv)
    if b";admin=true;" in plaintext:
        print("ACCESS GRANTED")
        return True
    else:
        print("ACCESS DENIED")
        return False

val = submit(b"/admin^true/")
print_blocks(val)

#xor bit flip with hacky conv
#userid=456;userdata=/admin^true/
#01234567890123456789012345678901
#    ^               20 - 16            = 4
#          ^               26 - 16      = 10
#                         ^     31 - 16 = 15
val = bytearray(val)  # make it mutable
val[4] ^= (ord('/') ^ ord(';'))
val[10] ^= (ord('^') ^ ord('='))
val[15] ^= (ord('/') ^ ord(';'))
val = bytes(val)

print_blocks(val)
print(decrypt_aes_cbc(key, val, iv))

verify(val)
