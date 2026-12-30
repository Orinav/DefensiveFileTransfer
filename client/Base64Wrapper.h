#pragma once

#include <string>
#include <cryptopp/base64.h>

// The course's Base64Wrapper.h.
// We changed the include path (cryptopp/ for vcpkg)

class Base64Wrapper
{
public:
	static std::string encode(const std::string& str);
	static std::string decode(const std::string& str);
};