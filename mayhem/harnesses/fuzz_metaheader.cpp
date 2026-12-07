// HTTP response headers from a HEAD object request -> stat (metaheader.cpp). Each input line is
// split into "key: value" the way S3fsCurl::HeaderCallback does; the first line is the object path.
#include <sys/stat.h>

#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_common.h"
#include "metaheader.h"
#include "string_util.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::istringstream in(std::string(reinterpret_cast<const char*>(data), size));
    std::string path;
    if(!std::getline(in, path)){
        return 0;
    }
    headers_t meta;
    std::string line;
    while(std::getline(in, line)){
        // S3fsCurl::HeaderCallback: key is up to ':', value is the rest, both trimmed.
        size_t pos = line.find(':');
        if(pos == std::string::npos){
            continue;
        }
        std::string key   = trim(line.substr(0, pos));
        std::string value = trim(line.substr(pos + 1));
        if(!key.empty()){
            meta[key] = value;
        }
    }
    struct stat st = {};
    (void)convert_header_to_stat(path, meta, st, false);
    (void)convert_header_to_stat(path, meta, st, true);
    get_mtime(meta);
    get_ctime(meta);
    get_atime(meta);
    get_size(meta);
    get_mode(meta, path, true, false);
    get_uid(meta);
    get_gid(meta);
    get_lastmodified(meta);
    is_need_check_obj_detail(meta);
    derive_object_type(path, meta);
    headers_t base;
    base["Content-Type"] = "application/octet-stream";
    merge_headers(base, meta, true);
    return 0;
}
