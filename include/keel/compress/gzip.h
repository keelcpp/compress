#pragma once

#include "keel/array.h"
#include "keel/compress/deflate.h"
#include "keel/core.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::compress {

struct GzipOptions {
    i32 level = 6;
    u32 mtime = 0u;
    u8 os = 0xFFu;
    StringRef filename{};
    StringRef comment{};
    ByteRef extra{};
    bool write_header_crc = false;
};

struct GzipHeader {
    u32 mtime = 0u;
    u8 xfl = 0u;
    u8 os = 0xFFu;
    bool is_text = false;
    String filename;
    String comment;
    Array<u8> extra;
    usize header_bytes = 0u;

    GzipHeader() noexcept = default;
    explicit GzipHeader(Allocator* alloc) noexcept
        : filename(alloc), comment(alloc), extra(alloc) {}
};

// Parses the RFC 1952 GZIP header of the first member (validating magic, CM, reserved flags, and optional FHCRC).
[[nodiscard]] Result<GzipHeader> gzip_peek_header(ByteRef src, Allocator* alloc = nullptr);

// RFC 1952 GZIP compression.
[[nodiscard]] Array<u8> gzip_compress(ByteRef src, const GzipOptions& opts = {},
                                      Allocator* alloc = nullptr);
[[nodiscard]] inline Array<u8> gzip_compress(ByteRef src, i32 level, Allocator* alloc = nullptr) {
    GzipOptions opts{};
    opts.level = level;
    return gzip_compress(src, opts, alloc);
}
[[nodiscard]] Result<usize> gzip_compress_into(ByteRef src, const GzipOptions& opts,
                                               MutByteRef dst, Allocator* alloc = nullptr);
[[nodiscard]] inline Result<usize> gzip_compress_into(ByteRef src, MutByteRef dst,
                                                      Allocator* alloc = nullptr) {
    return gzip_compress_into(src, GzipOptions{}, dst, alloc);
}

// RFC 1952 GZIP decompression.
[[nodiscard]] Result<Array<u8>> gzip_decompress(ByteRef src, const InflateOptions& opts = {},
                                                Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> gzip_decompress_into(ByteRef src, MutByteRef dst, Allocator* alloc = nullptr);

} // namespace keel::compress
