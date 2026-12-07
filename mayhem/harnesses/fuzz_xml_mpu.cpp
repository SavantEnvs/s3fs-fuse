// ListMultipartUploads response (mpu_util.cpp) and the single-key lookups s3fs does on every
// other S3 XML body (error Code/Message, InitiateMultipartUpload UploadId, CompleteMultipart ETag).
#include <cstdint>
#include <string>

#include "fuzz_common.h"
#include "mpu_util.h"
#include "s3fs_xml.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const char* p = reinterpret_cast<const char*>(data);
    static const char* const keys[] = {"Code", "Message", "UploadId", "ETag", "Key"};
    for(const char* key : keys){
        auto v = simple_parse_xml(p, size, key);
        (void)v;
    }
    if(size == 0){
        return 0;
    }
    std::string body(p, size);
    s3fsXmlBufferParserError parserError;
    parserError.SetXmlParseError();
    unique_ptr_xmlDoc doc(xmlReadMemory(body.c_str(), static_cast<int>(body.size()), "", nullptr, S3FS_XML_PARSE_FLAGS), xmlFreeDoc);
    if(!doc){
        return 0;
    }
    incomp_mpu_list_t list;
    get_incomp_mpu_list(doc.get(), list);
    return 0;
}
