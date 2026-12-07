// Known-answer oracle for mayhem/test.sh: runs the parsers the fuzz targets cover on fixed inputs
// and prints their results; test.sh diffs the output against mayhem/oracle/s3fs_kat.expected.
#include <sys/stat.h>

#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>

#include "cache_node.h"
#include "metaheader.h"
#include "s3fs_cred_ibm.h"
#include "s3fs_logger.h"
#include "s3fs_xml.h"
#include "s3objlist.h"
#include "string_util.h"
#include "types.h"

int main()
{
    S3fsLog singletonLog;

    std::cout << "base64 " << s3fs_base64(reinterpret_cast<const unsigned char*>("hello s3fs"), 10) << "\n";
    std::cout << "decode64 " << s3fs_decode64("aGVsbG8gczNmcw==", 16) << "\n";
    std::cout << "urlenc " << urlEncodeGeneral("a b/c?d=e&f") << "\n";
    std::cout << "urldec " << urlDecode("x%20y%2Fz") << "\n";
    std::cout << "crenc " << get_encoded_cr_code("a\rb%c") << "\n";
    std::cout << "iso8601 " << get_unixtime_from_iso8601("2020-09-13T12:26:40Z").value_or(-1) << "\n";

    xattrs_t xattrs;
    std::cout << "xattrs " << parse_xattrs("{\"user.a\":\"dmFs\",\"user.b\":\"\"}", xattrs);
    for(const auto& kv : xattrs){
        std::cout << " " << kv.first << "=" << kv.second;
    }
    std::cout << "\n";

    std::string token;
    time_t expire = 0;
    bool ok = IbmIamCred::ParseCredentialResponse("{\"access_token\":\"tok123\",\"expiration\":1600003600}", token, expire);
    std::cout << "ibm " << ok << " " << token << " " << expire << "\n";

    headers_t meta;
    meta["Content-Length"]   = "1234";
    meta["Content-Type"]     = "text/plain";
    meta["x-amz-meta-mode"]  = "33188";
    meta["x-amz-meta-uid"]   = "1001";
    meta["x-amz-meta-gid"]   = "1002";
    meta["x-amz-meta-mtime"] = "1600000000";
    struct stat st = {};
    ok = convert_header_to_stat("/dir/file.txt", meta, st, false);
    std::cout << "stat " << ok << " size=" << st.st_size << " mode=" << std::oct << st.st_mode << std::dec
              << " uid=" << st.st_uid << " gid=" << st.st_gid << " mtime=" << st.st_mtime << "\n";

    const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
        "<Name>bucket</Name><Prefix>dir/</Prefix><IsTruncated>true</IsTruncated><NextMarker>dir/b.txt</NextMarker>"
        "<Contents><Key>dir/a.txt</Key><ETag>&quot;e1&quot;</ETag><Size>5</Size><LastModified>2020-09-13T12:26:40.000Z</LastModified></Contents>"
        "<Contents><Key>dir/b.txt</Key><ETag>&quot;e2&quot;</ETag><Size>7</Size></Contents>"
        "<CommonPrefixes><Prefix>dir/sub/</Prefix></CommonPrefixes>"
        "</ListBucketResult>";
    std::string body = get_encoded_cr_code(xml);
    unique_ptr_xmlDoc doc(xmlReadMemory(body.c_str(), static_cast<int>(body.size()), "", nullptr, S3FS_XML_PARSE_FLAGS), xmlFreeDoc);
    S3ObjList head;
    std::cout << "list " << append_objects_from_xml("/dir/", doc.get(), head) << " truncated=" << is_truncated(doc.get());
    auto marker = get_next_marker(doc.get());
    std::cout << " next=" << (marker ? reinterpret_cast<const char*>(marker.get()) : "(null)") << "\n";
    s3obj_list_t names;
    head.GetNameList(names, true, false);
    for(const auto& n : names){
        std::cout << "  obj " << n << " dir=" << head.IsDir(n.c_str()) << " size=" << head.GetSize(n.c_str())
                  << " etag=" << head.GetETag(n.c_str()) << "\n";
    }
    const char* upload = "<R><UploadId>up-42</UploadId></R>";
    std::cout << "uploadid " << simple_parse_xml(upload, strlen(upload), "UploadId").value_or("(none)") << "\n";

    auto rootp = std::make_shared<DirStatCache>("/");
    DirStatCache& root = *rootp;
    struct stat fst = {};
    fst.st_mode = S_IFREG | 0644;
    root.Add("/dir/a.txt", &fst, &meta, objtype_t::FILE, false);
    root.AddS3ObjList("/dir/", head);
    auto node = root.Find("/dir/a.txt");
    std::cout << "cache found=" << (node != nullptr) << " type=" << (node ? static_cast<int>(node->GetType()) : -9);
    root.RemoveChild("/dir/a.txt");
    std::cout << " after_remove=" << (root.Find("/dir/a.txt") != nullptr) << "\n";
    return 0;
}
