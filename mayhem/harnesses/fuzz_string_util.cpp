// string_util.cpp decoders for server-supplied strings: the x-amz-meta-xattr value, base64,
// URL encoding, WTF-8 object keys, CR-encoded XML bodies, ISO 8601 / IAM dates and keyword lookup.
// The first byte selects the function, the rest is the string. The base64 and CR-code round trips
// are exact by construction, so a mismatch there aborts.
#include <cstdint>
#include <cstdlib>
#include <string>

#include "fuzz_common.h"
#include "metaheader.h"
#include "string_util.h"
#include "types.h"

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if(size < 1){
        return 0;
    }
    uint8_t sel = data[0];
    std::string s(reinterpret_cast<const char*>(data + 1), size - 1);
    switch(sel % 8){
        case 0: {
            xattrs_t xattrs;
            parse_xattrs(s, xattrs);
            std::string built = raw_build_xattrs(xattrs);
            xattrs_t again;
            parse_xattrs(built, again);
            break;
        }
        case 1: {
            std::string dec = s3fs_decode64(s.c_str(), s.size());
            std::string enc = s3fs_base64(reinterpret_cast<const unsigned char*>(s.data()), s.size());
            if(s3fs_decode64(enc.c_str(), enc.size()) != s){
                abort();
            }
            (void)dec;
            break;
        }
        case 2: {
            urlDecode(s);
            std::string e = urlEncodeGeneral(s);
            urlEncodePath(s);
            urlEncodeQuery(s);
            urlDecode(e);
            break;
        }
        case 3: {
            std::string c = s.c_str();   // these take NUL-terminated C strings
            std::string enc = s3fs_wtf8_encode(c);
            s3fs_wtf8_decode(c);
            // Not asserted as a round trip: input that already holds the private-use code points
            // WTF-8 escapes map to decodes differently by design.
            s3fs_wtf8_decode(enc);
            break;
        }
        case 4: {
            std::string c = s.c_str();
            std::string enc = get_encoded_cr_code(c.c_str());
            if(get_decoded_cr_code(enc.c_str()) != c){
                abort();
            }
            get_decoded_cr_code(c.c_str());
            break;
        }
        case 5: {
            std::string c = s.c_str();
            get_unixtime_from_iso8601(c.c_str());
            cvtIAMExpireStringToTime(c.c_str());
            get_lastmodified(c.c_str());
            break;
        }
        case 6: {
            size_t nl = s.find('\n');
            std::string kw = s.substr(0, nl == std::string::npos ? 0 : nl);
            std::string target = nl == std::string::npos ? s : s.substr(nl + 1);
            kw = kw.c_str();
            get_keyword_value(target, kw.c_str());
            std::string t = target;
            takeout_str_dquart(t);
            break;
        }
        default: {
            std::string c = s.c_str();
            cvt_strtoofft(c.c_str(), 10);
            cvt_strtoofft(c.c_str(), 8);
            peeloff(s);
            has_dot_component(s);
            is_valid_region_name(s);
            is_valid_xattr_name(s);
            mask_sensitive_header(s.data(), s.size());
            break;
        }
    }
    return 0;
}
