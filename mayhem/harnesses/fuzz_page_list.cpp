// Cache-stat file (fdcache_page.cpp PageList::Deserialize): the "<inode>:<size>" header and the
// "<offset>:<size>:<loaded>:<modified>" page lines s3fs reloads from
// <cache_dir>/.<bucket>.stat/<path> when it reopens a cached object, then the page queries and
// the compaction done before the next flush.
#include <cstdint>
#include <cstdlib>
#include <string>
#include <unistd.h>

#include "fdcache.h"
#include "fdcache_page.h"
#include "fdcache_stat.h"
#include "fuzz_common.h"
#include "s3fs_cred.h"

static constexpr ino_t FUZZ_INODE = 4242;
static std::string stat_file;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    s3fs_fuzz_init();
    // One private cache dir per process, as the use_cache=<dir> option sets it; the bucket names
    // the ".<bucket>.stat" subdirectory. Neither changes afterwards.
    const char* tmp = getenv("TMPDIR");
    std::string dir = std::string((tmp && *tmp) ? tmp : "/tmp") + "/s3fs-fuzz-cache-XXXXXX";
    if(!mkdtemp(&dir[0])){
        abort();
    }
    FdManager::SetCacheDir(dir.c_str());
    S3fsCred::SetBucket("fuzzbucket");
    stat_file = CacheFileStat::GetCacheFileStatTopDir() + "/fuzz.obj";
    CacheFileStat create("/fuzz.obj");   // creates the stat dir and file
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The stat file is rewritten with this input before every run, so no state carries over.
    {
        FILE* fp = fopen(stat_file.c_str(), "w");
        if(!fp){
            abort();
        }
        fwrite(data, 1, size, fp);
        fclose(fp);
    }
    CacheFileStat file("/fuzz.obj");
    PageList pages;
    if(!pages.Deserialize(file, FUZZ_INODE)){
        return 0;
    }
    pages.Size();
    pages.IsPageLoaded();
    pages.IsModified();
    pages.BytesModified();
    off_t start = 0, len = 0;
    pages.FindUnloadedPage(0, start, len);
    pages.GetTotalUnloadedPageSize();
    fdpage_list_t unloaded;
    pages.GetUnloadedPages(unloaded);
    pages.Compress();
    return 0;
}
