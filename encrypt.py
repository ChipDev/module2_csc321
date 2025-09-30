from cbc import encrypt_aes_cbc, decrypt_aes_cbc
from ecb import encrypt_aes_ecb, decrypt_aes_ecb
from Crypto.Random import get_random_bytes

# Generate key and IV
key = get_random_bytes(16)
iv = get_random_bytes(16)

print("key:", key)
print("iv:", iv)


BMP_HEADER_SIZE = 54  #bytes

with open("input.bmp", "rb") as f:
    bmp_bytes = f.read()

header = bmp_bytes[:BMP_HEADER_SIZE]
pixels = bmp_bytes[BMP_HEADER_SIZE:]

encr_pixels_ecb = encrypt_aes_ecb(key, pixels)
decr_pixels_ecb = decrypt_aes_ecb(key, encr_pixels_ecb)

with open("output_ecb.bmp", "wb") as f:
    f.write(header + encr_pixels_ecb)
print()
if pixels == decr_pixels_ecb:
    print("ECB Success!")
else:
    print("ECB FAIL")


encr_pixels_cbc = encrypt_aes_cbc(key, pixels, iv)
decr_pixels_cbc = decrypt_aes_cbc(key, encr_pixels_cbc, iv)

with open("output_cbc.bmp", "wb") as f:
    f.write(header + encr_pixels_cbc)

print()
if pixels == decr_pixels_cbc:
    print("CBC Success!")
else:
    print("CBC FAIL")

# Take in file / message
#message = b"12345678 abcdefgh ijklmnop"
#print("Input text (ASCII, HEX) ( msg length: ", len(message), ")")
#print(message, " : " , message.hex())

#encrypted = encrypt_aes_cbc(key, message, iv)
#print("Encrypted (ASCII, HEX) ( msg length ", len(encrypted), ")")
#print(encrypted, " : ", encrypted.hex())

#decrypted = decrypt_aes_cbc(key, encrypted, iv)
#print("Decrypted (ASCII, HEX) ( msg length ", len(decrypted), ")")
#print(decrypted, " : ", decrypted.hex())




