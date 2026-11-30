#pragma once

#include "keel/array.h"
#include "keel/compress/deflate.h"
#include "keel/core.h"
#include "keel/ref.h"
#include "keel/result.h"

namespace keel::compress {

// ---------------------------------------------------------------------------
// LZ4 Raw Block Format (high-speed LZ77)
// ---------------------------------------------------------------------------
[[nodiscard]] constexpr usize lz4_compress_bound(usize input_size) noexcept {
    return input_size + (input_size / 255u) + 16u;
}

// Compresses a raw LZ4 block (allocating `Array<u8>` or writing directly into `dst` with zero heap allocations).
[[nodiscard]] Array<u8> lz4_compress_block(ByteRef src, Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> lz4_compress_block_into(ByteRef src, MutByteRef dst) noexcept;

// Decompresses a raw LZ4 block with an exact or maximum output size bound.
[[nodiscard]] Result<Array<u8>> lz4_decompress_block(ByteRef src,
                                                     usize max_output_bytes = kDefaultMaxDecompressBytes,
                                                     Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> lz4_decompress_block_into(ByteRef src, MutByteRef dst) noexcept;

// ---------------------------------------------------------------------------
// LZ4 Frame Format (Official LZ4 Frame Format Specification v1.6.4)
// ---------------------------------------------------------------------------
enum class Lz4BlockSize : u8 {
    Max64KB = 4u,
    Max256KB = 5u,
    Max1MB = 6u,
    Max4MB = 7u,
};

struct Lz4FrameOptions {
    Lz4BlockSize block_size = Lz4BlockSize::Max4MB;
    bool content_checksum = true;
    bool block_checksum = false;
    bool write_content_size = true;
};

[[nodiscard]] Array<u8> lz4_frame_compress(ByteRef src, const Lz4FrameOptions& opts = {},
                                           Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> lz4_frame_compress_into(ByteRef src, const Lz4FrameOptions& opts,
                                                    MutByteRef dst, Allocator* scratch_alloc = nullptr);
[[nodiscard]] inline Result<usize> lz4_frame_compress_into(ByteRef src, MutByteRef dst,
                                                           Allocator* scratch_alloc = nullptr) {
    return lz4_frame_compress_into(src, Lz4FrameOptions{}, dst, scratch_alloc);
}

[[nodiscard]] Result<Array<u8>> lz4_frame_decompress(ByteRef src, const InflateOptions& opts = {},
                                                     Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> lz4_frame_decompress_into(ByteRef src, MutByteRef dst, Allocator* scratch_alloc = nullptr);

} // namespace keel::compress
