// ListBucket (ListObjects / ListObjectsV2) response body, as s3fs.cpp list_bucket() handles it:
// CR-encode, xmlReadMemory, append_objects_from_xml, is_truncated, next token/marker, then the
// S3ObjList views readdir builds from it.
#include <cstdint>
#include <string>

#include "fuzz_common.h"
#include "s3fs_xml.h"
#include "s3objlist.h"
#include "string_util.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // First line: the directory path being listed (s3fs passes "/dir/"); rest: the response body.
    std::string in(reinterpret_cast<const char*>(data), size);
    std::string path = "/";
    size_t nl = in.find('\n');
    if(nl != std::string::npos && nl < 256){
        path = in.substr(0, nl);
        in   = in.substr(nl + 1);
    }
    std::string body = get_encoded_cr_code(in.c_str());
    if(body.empty()){
        return 0;
    }
    s3fsXmlBufferParserError parserError;
    parserError.SetXmlParseError();
    unique_ptr_xmlDoc doc(xmlReadMemory(body.c_str(), static_cast<int>(body.size()), "", nullptr, S3FS_XML_PARSE_FLAGS), xmlFreeDoc);
    if(!doc){
        return 0;
    }
    S3ObjList head;
    if(0 != append_objects_from_xml(path.c_str(), doc.get(), head)){
        return 0;
    }
    if(is_truncated(doc.get())){
        auto tok = get_next_continuation_token(doc.get());
        if(!tok){
            tok = get_next_marker(doc.get());
        }
        auto last = head.GetLastName();
        (void)last;
    }
    s3obj_list_t list;
    head.GetNameList(list, true, false);
    S3ObjList::MakeHierarchizedList(list, false);
    s3obj_type_map_t typemap;
    head.GetNameMap(typemap, true, false);
    for(const auto& name : list){
        head.GetOrgName(name.c_str());
        head.GetNormalizedName(name.c_str());
        head.GetETag(name.c_str());
        head.GetSize(name.c_str());
        head.GetLastModified(name.c_str());
        head.IsDir(name.c_str());
    }
    return 0;
}
