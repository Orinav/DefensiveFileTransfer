from Crypto.Cipher import AES, oaep
from Crypto.Hash import SHA1
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import unpad

AES_KEY_SIZE = 32  # bytes (an AES key of 256 bits)
RSA_KEY_BITS = 1024
ZERO_IV = b"\x00" * AES.block_size  # an IV of zeros, like in the client.


def generate_aes_key():
    """Generates a new random AES key for a client."""
    return get_random_bytes(AES_KEY_SIZE)


def encrypt_with_public_key(public_key_bytes, data):
    """Encrypts the AES key with the client's RSA public key.
    Raises ValueError if the key is broken or isn't 1024 bits.
    """
    try:
        public_key = RSA.import_key(public_key_bytes)
    except (ValueError, IndexError, TypeError):
        raise ValueError("The public key is not a valid RSA key")
    if public_key.size_in_bits() != RSA_KEY_BITS:
        raise ValueError(f"The public key must be {RSA_KEY_BITS} bits")

    # SHA-1 is what the client expects.
    # I tried to use SHA-256 which is the safer choice today
    # but the client failed to decrypt the key so I decided to use SHA-1.
    cipher = oaep.new(public_key, hashmod=SHA1)
    ciphertext = cipher.encrypt(data)
    return ciphertext


def decrypt_file(aes_key, encrypted):
    """Decrypts a file with AES-CBC (IV of zeros) and removes the padding.
    Raises ValueError if the data isn't a valid encrypted file.
    """
    if len(encrypted) == 0 or len(encrypted) % AES.block_size != 0:
        raise ValueError(f"The size must be a multiple of {AES.block_size}")
    cipher = AES.new(aes_key, AES.MODE_CBC, iv=ZERO_IV)
    padded = cipher.decrypt(encrypted)
    unpadded = unpad(padded, AES.block_size)
    return unpadded
