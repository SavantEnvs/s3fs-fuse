// IBM IAM token endpoint response (s3fs_cred_ibm.cpp): the access_token/expiration lookup and the
// expiry-date conversion applied to IAM credential responses.
#include <cstdint>
#include <ctime>
#include <string>

#include "fuzz_common.h"
#include "metaheader.h"
#include "s3fs_cred_ibm.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The response body is handed to the parser as a NUL-terminated C string.
    std::string body(reinterpret_cast<const char*>(data), size);
    std::string token;
    time_t expire = 0;
    IbmIamCred::ParseCredentialResponse(body.c_str(), token, expire);
    cvtIAMExpireStringToTime(body.c_str());
    return 0;
}
