// Shared helpers for the s3fs-fuse fuzz harnesses.
#ifndef S3FS_MAYHEM_FUZZ_COMMON_H_
#define S3FS_MAYHEM_FUZZ_COMMON_H_

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <libxml/parser.h>

#include "s3fs_logger.h"

static inline void s3fs_fuzz_xml_silent(void*, const char*, ...) {}

// s3fs creates one S3fsLog in main() (s3fs.cpp); the harness does the same once per process.
// Its level is never changed by any input.
static inline void s3fs_fuzz_init()
{
    static S3fsLog* log = new S3fsLog();
    (void)log;
    // libxml2 parse errors would otherwise flood stderr; production code installs its own
    // error buffer (s3fsXmlBufferParserError) around each parse, which still runs.
    xmlSetGenericErrorFunc(nullptr, s3fs_fuzz_xml_silent);
}

// Write the input to a fresh file under $TMPDIR and return its path ("" on failure).
static inline std::string s3fs_fuzz_write_tmp(const uint8_t* data, size_t size)
{
    const char* dir = getenv("TMPDIR");
    std::string path = std::string((dir && *dir) ? dir : "/tmp") + "/s3fs-fuzz-XXXXXX";
    int fd = mkstemp(&path[0]);
    if(fd < 0){
        return "";
    }
    size_t off = 0;
    while(off < size){
        ssize_t w = write(fd, data + off, size - off);
        if(w <= 0){
            close(fd);
            unlink(path.c_str());
            return "";
        }
        off += static_cast<size_t>(w);
    }
    close(fd);
    return path;
}

#endif
