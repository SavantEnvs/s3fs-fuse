// ahbe_conf (addhead.cpp): the additional-header rules file, with suffix and regex keys, then
// matched against an object path. Line 1 of the input is the path; the rest is the file.
#include <cstdint>
#include <string>
#include <unistd.h>

#include <curl/curl.h>

#include "addhead.h"
#include "fuzz_common.h"
#include "metaheader.h"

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
    std::string path = in.substr(0, nl);
    path = path.c_str();
    std::string conf = in.substr(nl + 1);
    std::string file = s3fs_fuzz_write_tmp(reinterpret_cast<const uint8_t*>(conf.data()), conf.size());
    if(file.empty()){
        return 0;
    }
    AdditionalHeader* ah = AdditionalHeader::get();
    if(ah->Load(file.c_str())){
        headers_t meta;
        ah->AddHeader(meta, path.c_str());
        struct curl_slist* list = ah->AddHeader(static_cast<struct curl_slist*>(nullptr), path.c_str());
        curl_slist_free_all(list);
    }
    ah->Unload();   // the singleton is reset for the next input
    unlink(file.c_str());
    return 0;
}
