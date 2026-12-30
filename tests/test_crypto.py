from Crypto.Cipher import AES, oaep
from Crypto.Hash import SHA1, SHA256
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad

from crypto import decrypt_file, encrypt_with_public_key, generate_aes_key

# files encrypted by the C++ AESWrapper of the course: the key is the bytes
# 0, 1, 2 ... 31, and the IV is zeros.
CPP_KEY = bytes(range(32))
CPP_PLAIN_1 = b"A file sent by the C++ client."
CPP_ENCRYPTED_1 = (
    "60e55381c0e69a2db38dfafca459a79e734856ce3fbde10c3bd3de05"
    "1992c080"
)
CPP_PLAIN_2 = b"0123456789abcdef0123456789abcdef"
CPP_ENCRYPTED_2 = (
    "d8c95758e3353e530fa52bd10e73b9866860b2ed711f57faa56e41d7"
    "e0e84aa2b4460e655cdf5a73e7afac2b81ea96b0"
)
CPP_VECTORS = [(CPP_PLAIN_1, CPP_ENCRYPTED_1), (CPP_PLAIN_2, CPP_ENCRYPTED_2)]

# a 160-byte "key" that made PyCryptodome raise IndexError (not ValueError)
BROKEN_KEY_HEX = (
    "30819dc180259ba69815f17e91f37c06508050f79e198e7373cd49d73989db94"
    "6a8a08ac04fa80a80939693b877d4faaf4cb1845f730141705c2a0072f02df70"
    "dace54fbc9441f59d21b99224f3289cbe1b5bbb3dcc63b3385f8c488aa43ddce"
    "a13f7c0421c260204bfd8ed7a955fef75297158bca481de6509c0a4a9b4fcb4c"
    "9c54c2efe99348a02dbee610e19a51c8891466ee4a7d5d0453f91d68a8d32dfa"
)


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def raises_only_value_error(public_key_bytes):
    # True if encrypting with this bad key raises ValueError, and nothing else
    try:
        encrypt_with_public_key(public_key_bytes, b"K" * 32)
    except ValueError:
        return True
    except Exception as err:
        print(f"   it raised {type(err).__name__} instead of ValueError")
        return False
    return False


def make_client_keys():
    # like the C++ client: RSA 1024 bits, exponent 17 -> a 160-byte public key
    private_key = RSA.generate(1024, e=17)
    public_bytes = private_key.public_key().export_key(format="DER")
    return private_key, public_bytes


def encrypt_like_the_client(aes_key, data):
    # what the C++ client does: AES-CBC, an IV of zeros, PKCS#7 padding
    cipher = AES.new(aes_key, AES.MODE_CBC, iv=bytes(16))
    return cipher.encrypt(pad(data, 16))


def test_aes_key_size():
    key = generate_aes_key()
    check("test_aes_key_size", isinstance(key, bytes) and len(key) == 32)


def test_aes_keys_are_different():
    check("test_aes_keys_are_different",
          generate_aes_key() != generate_aes_key())


def test_encrypt_and_decrypt():
    # the client decrypts with its private key and gets the AES key back
    private_key, public_bytes = make_client_keys()
    aes_key = generate_aes_key()
    encrypted = encrypt_with_public_key(public_bytes, aes_key)
    decrypted = oaep.new(private_key, hashmod=SHA1).decrypt(encrypted)
    check("test_encrypt_and_decrypt",
          len(public_bytes) == 160 and len(encrypted) == 128
          and decrypted == aes_key)


def test_encryption_is_randomized():
    # the same data gives a different result each time (OAEP)
    _private_key, public_bytes = make_client_keys()
    first = encrypt_with_public_key(public_bytes, b"K" * 32)
    second = encrypt_with_public_key(public_bytes, b"K" * 32)
    check("test_encryption_is_randomized", first != second)


def test_the_hash_is_sha1():
    # the C++ wrapper of the course uses OAEP with SHA-1, so SHA-256 must fail
    private_key, public_bytes = make_client_keys()
    encrypted = encrypt_with_public_key(public_bytes, b"K" * 32)
    try:
        oaep.new(private_key, hashmod=SHA256).decrypt(encrypted)
        check("test_the_hash_is_sha1", False)
    except ValueError:
        check("test_the_hash_is_sha1", True)


def test_data_that_is_too_long():
    # too much data for the key: ValueError, and not some other error
    _private_key, public_bytes = make_client_keys()
    try:
        encrypt_with_public_key(public_bytes, b"K" * 200)
        check("test_data_that_is_too_long", False)
    except ValueError:
        check("test_data_that_is_too_long", True)


def test_empty_key():
    check("test_empty_key", raises_only_value_error(b""))


def test_junk_bytes_as_key():
    # 50 different 160-byte "keys" made of one repeated byte
    all_refused = True
    for number in range(50):
        if not raises_only_value_error(bytes([number * 5]) * 160):
            all_refused = False
    check("test_junk_bytes_as_key", all_refused)


def test_broken_key_that_raises_index_error():
    check("test_broken_key",
          raises_only_value_error(bytes.fromhex(BROKEN_KEY_HEX)))


def test_key_of_the_wrong_size():
    # a valid RSA public key, but 2048 bits instead of 1024
    big_key = RSA.generate(2048).public_key().export_key(format="DER")
    check("test_2048_bit_key", raises_only_value_error(big_key))


def test_decrypt_file():
    # a file of about 100 KB, as in the video of the assignment
    aes_key = generate_aes_key()
    data = bytes(range(256)) * 400
    encrypted = encrypt_like_the_client(aes_key, data)
    check("test_decrypt_file", decrypt_file(aes_key, encrypted) == data)


def test_decrypt_exact_block():
    # 16 bytes of data: the padding is a whole extra block
    aes_key = generate_aes_key()
    encrypted = encrypt_like_the_client(aes_key, b"A" * 16)
    decrypted = decrypt_file(aes_key, encrypted)
    check("test_decrypt_exact_block",
          len(encrypted) == 32 and decrypted == b"A" * 16)


def test_decrypt_empty_file():
    # an empty file is encrypted to one block of padding
    aes_key = generate_aes_key()
    encrypted = encrypt_like_the_client(aes_key, b"")
    check("test_decrypt_empty_file",
          len(encrypted) == 16 and decrypt_file(aes_key, encrypted) == b"")


def test_decrypt_what_the_cpp_wrapper_made():
    all_correct = True
    for plain, encrypted_hex in CPP_VECTORS:
        if decrypt_file(CPP_KEY, bytes.fromhex(encrypted_hex)) != plain:
            all_correct = False
    check("test_decrypt_what_the_cpp_wrapper_made", all_correct)


def test_decrypt_with_the_wrong_key():
    # the original file must never come out of a wrong key
    data = b"secret data" * 10
    encrypted = encrypt_like_the_client(generate_aes_key(), data)
    try:
        result = decrypt_file(generate_aes_key(), encrypted)
        check("test_decrypt_with_the_wrong_key", result != data)
    except ValueError:
        check("test_decrypt_with_the_wrong_key", True)


def test_decrypt_bad_sizes():
    # not a multiple of 16, and empty: ValueError, and nothing else
    all_refused = True
    for bad_data in [b"x" * 20, b"x" * 15, b""]:
        try:
            decrypt_file(generate_aes_key(), bad_data)
            all_refused = False
        except ValueError:
            pass
        except Exception as err:
            print(f"   it raised {type(err).__name__} instead of ValueError")
            all_refused = False
    check("test_decrypt_bad_sizes", all_refused)


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_aes_key_size)
    run(test_aes_keys_are_different)
    run(test_encrypt_and_decrypt)
    run(test_encryption_is_randomized)
    run(test_the_hash_is_sha1)
    run(test_data_that_is_too_long)
    run(test_empty_key)
    run(test_junk_bytes_as_key)
    run(test_broken_key_that_raises_index_error)
    run(test_key_of_the_wrong_size)
    run(test_decrypt_file)
    run(test_decrypt_exact_block)
    run(test_decrypt_empty_file)
    run(test_decrypt_what_the_cpp_wrapper_made)
    run(test_decrypt_with_the_wrong_key)
    run(test_decrypt_bad_sizes)
