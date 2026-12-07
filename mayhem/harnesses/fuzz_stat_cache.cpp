// Directory stat cache (cache_node.cpp): object keys and listings returned by S3 are added to a
// DirStatCache tree rooted at "/" (as StatCache does), then looked up, removed and truncated.
// The input is a sequence of operations; paths come from the input unnormalized, like the keys
// a server returns. A cache that never finishes truncating shows up as a timeout (upstream
// fix 4b6de0caa2: infinite loop in DirStatCache::TruncateCacheHasLock).
#include <sys/stat.h>

#include <cstdint>
#include <memory>
#include <string>

#include "cache_node.h"
#include "fuzz_common.h"
#include "metaheader.h"
#include "s3objlist.h"
#include "types.h"

namespace {
struct Reader {
    const uint8_t* p;
    size_t n;
    bool empty() const { return n == 0; }
    uint8_t byte() { if(!n) return 0; --n; return *p++; }
    std::string str()
    {
        size_t len = byte() % 48;
        if(len > n) len = n;
        std::string s(reinterpret_cast<const char*>(p), len);
        p += len; n -= len;
        // s3fs paths are C strings (FUSE paths, S3 keys from libxml2): cut at the first NUL.
        return std::string(s.c_str());
    }
};
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Reader r{data, size};

    // Process-global cache settings are chosen by the input and restored to s3fs's defaults
    // (15 min expiry, negative cache on) before returning, so no input leaks state to the next.
    uint8_t cfg = r.byte();
    switch(cfg % 4){
        case 0: StatCacheNode::UnsetExpireTime(); break;
        case 1: StatCacheNode::SetExpireTime(0, false); break;
        case 2: StatCacheNode::SetExpireTime(0, true); break;
        default: StatCacheNode::SetExpireTime(15 * 60, false); break;
    }
    if(cfg & 0x10){
        StatCacheNode::DisableNegativeCache();
    }else{
        StatCacheNode::EnableNegativeCache();
    }

    {
        // Nodes use shared_from_this(), so the root must be owned by a shared_ptr (as in cache.cpp).
        auto rootp = std::make_shared<DirStatCache>("/");
        DirStatCache& root = *rootp;
        int ops = 0;
        while(!r.empty() && ops++ < 64){
            uint8_t op = r.byte();
            std::string path = r.str();
            switch(op % 8){
                case 0: {
                    struct stat st = {};
                    uint8_t t = r.byte();
                    auto type = static_cast<objtype_t>(static_cast<int>(t % 8) - 1);
                    st.st_mode  = (type == objtype_t::FILE ? S_IFREG : type == objtype_t::SYMLINK ? S_IFLNK : S_IFDIR) | 0755;
                    st.st_nlink = 1;
                    st.st_size  = r.byte();
                    headers_t meta;
                    if(t & 0x10){
                        meta["Content-Type"] = r.str();
                        meta["x-amz-meta-mode"] = r.str();
                        meta["ETag"] = r.str();
                    }
                    root.Add(path, (t & 0x20) ? nullptr : &st, (t & 0x10) ? &meta : nullptr, type, (t & 0x40) != 0);
                    break;
                }
                case 1: {
                    S3ObjList list;
                    int cnt = r.byte() % 6;
                    for(int i = 0; i < cnt; ++i){
                        uint8_t f = r.byte();
                        std::string name = r.str();
                        list.insert(name.c_str(), (f & 1) ? "\"etag\"" : nullptr, (f & 2) != 0, (f & 4) ? 1 : -1, nullptr);
                    }
                    root.AddS3ObjList(path, list);
                    break;
                }
                case 2: {
                    auto node = root.Find(path, (op & 0x80) ? "\"etag\"" : nullptr);
                    if(node){
                        struct stat st = {};
                        headers_t meta;
                        node->Get(&meta, &st);
                        s3obj_type_map_t children;
                        node->GetChildMap(children);
                        S3ObjList list;
                        node->GetS3ObjList(list);
                        node->GetExtra();
                        node->IsExpired();
                    }
                    break;
                }
                case 3:
                    root.RemoveChild(path);
                    break;
                case 4:
                case 5:
                    root.TruncateCache();
                    break;
                case 6: {
                    auto node = root.Find(path);
                    if(node){
                        if(op & 0x80){
                            node->Update(r.str());
                        }else{
                            node->Update((op & 0x40) != 0);
                        }
                    }
                    break;
                }
                default:
                    root.ClearNoTruncate();
                    break;
            }
        }
        root.TruncateCache();
    }

    StatCacheNode::SetExpireTime(15 * 60, false);
    StatCacheNode::UnsetExpireTime();
    StatCacheNode::EnableNegativeCache();
    return 0;
}
