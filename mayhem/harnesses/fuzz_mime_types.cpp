// mime.types file (S3fsCurl::InitMimeType) and the extension lookup used to pick Content-Type.
// Line 1 is the object name to look up; the rest is the mime.types file.
#include <cstdint>
#include <string>
#include <unistd.h>

#include "curl.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string in(reinterpret_cast<const char*>(data), size);
    size_t nl = in.find('\n');
    if(nl == std::string::npos){
        return 0;
    }
    std::string name = in.substr(0, nl);
    std::string types = in.substr(nl + 1);
    std::string file = s3fs_fuzz_write_tmp(reinterpret_cast<const uint8_t*>(types.data()), types.size());
    if(file.empty()){
        return 0;
    }
    // InitMimeType clears the previous table before loading, so no state carries over.
    if(S3fsCurl::InitMimeType(file)){
        S3fsCurl::LookupMimeType(name);
    }
    unlink(file.c_str());
    return 0;
}
