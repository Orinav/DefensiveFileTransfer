#pragma once

#include <string>

// The course's AESWrapper.h.
// We changed the key length to be 32 bytes (AES length is 256 bits).
// GenerateKey() and the constructor that used it were removed (the client gets its key from the server).

class AESWrapper
{
public:
	static const unsigned int DEFAULT_KEYLENGTH = 32;
private:
	unsigned char _key[DEFAULT_KEYLENGTH];
	AESWrapper(const AESWrapper& aes);
public:
	AESWrapper(const unsigned char* key, unsigned int size);
	~AESWrapper();

	const unsigned char* getKey() const;

	std::string encrypt(const char* plain, unsigned int length);
	std::string decrypt(const char* cipher, unsigned int length);
};
