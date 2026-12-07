// curl_util.cpp: SigV4 canonical-header building over response/request header lines, ETag
// comparison and region detection from an endpoint URL. Line 1 is a URL; each following
// "key: value" line is inserted into a sorted curl_slist.
#include <cstdint>
#include <sstream>
#include <string>

#include <curl/curl.h>

#include "curl_util.h"
#include "fuzz_common.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
    std::string url;
    if(!std::getline(in, url)){
        return 0;
    }
    url = url.c_str();
    get_region_from_aws_url(url, "https://", "bucket.");
    get_region_from_aws_url(url, "http://", "");
    // url_to_host() aborts unless the URL starts with http:// or https:// (curl_util.cpp); s3fs
    // only passes it the endpoint already checked when the url option is parsed.
    if(url.compare(0, 7, "http://") == 0 || url.compare(0, 8, "https://") == 0){
        url_to_host(url);
    }

    struct curl_slist* list = nullptr;
    std::string line;
    std::string firstkey;
    int n = 0;
    while(std::getline(in, line) && n++ < 64){
        line = line.c_str();
        size_t pos = line.find(':');
        std::string key = line.substr(0, pos);
        std::string value = pos == std::string::npos ? "" : line.substr(pos + 1);
        if(firstkey.empty()){
            firstkey = key;
        }
        list = curl_slist_sort_insert(list, key.c_str(), value.c_str());
        etag_equals(key, value);
    }
    get_sorted_header_keys(list);
    get_canonical_headers(list, false);
    get_canonical_headers(list, true);
    get_header_value(list, firstkey);
    list = curl_slist_remove(list, firstkey.c_str());
    curl_slist_free_all(list);
    return 0;
}
