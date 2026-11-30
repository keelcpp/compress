#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/static_array.h"

namespace keel::compress {

inline constexpr usize kDefaultMaxDecompressBytes = 512ULL * 1024 * 1024;

struct InflateOptions {
    usize expected_size_hint = 0u;
    usize max_output_bytes = kDefaultMaxDecompressBytes;
};

struct InflateResult {
    Array<u8> data;
    usize consumed = 0u;

    InflateResult() noexcept = default;
    explicit InflateResult(Allocator* alloc) noexcept : data(alloc) {}
    InflateResult(Array<u8> data_in, usize consumed_in) noexcept
        : data(keel::move(data_in)), consumed(consumed_in) {}
};

// Worst-case compressed byte size for RFC 1951 raw Deflate (stored-block fallback).
[[nodiscard]] constexpr usize deflate_compress_bound(usize input_size) noexcept {
    return input_size + ((input_size / 65535u) + 1u) * 5u;
}

// Worst-case compressed byte size for RFC 1950 ZLIB stream.
[[nodiscard]] constexpr usize zlib_compress_bound(usize input_size) noexcept {
    return deflate_compress_bound(input_size) + 6u;
}

// RFC 1951 raw Deflate decompression.
// Possible error codes:
//   - ErrorCode::EndOfFile   : unexpected end of compressed bitstream
//   - ErrorCode::OutOfRange  : uncompressed output exceeds opts.max_output_bytes (when > 0)
//   - ErrorCode::InvalidData : malformed block header, Huffman table, or LZ77 back-reference
[[nodiscard]] Result<Array<u8>> inflate_raw(ByteRef src, const InflateOptions& opts = {},
                                            Allocator* alloc = nullptr);

// Same as inflate_raw, also reporting the exact number of compressed input bytes consumed.
[[nodiscard]] Result<InflateResult> inflate_raw_ex(ByteRef src, const InflateOptions& opts = {},
                                                   Allocator* alloc = nullptr);

// Decompresses raw Deflate stream directly into caller-provided `dst` (returns bytes written, or OutOfRange if `dst` is too small).
[[nodiscard]] Result<usize> inflate_raw_into(ByteRef src, MutByteRef dst, Allocator* alloc = nullptr);

// RFC 1951 raw Deflate compression.
[[nodiscard]] Array<u8> deflate_raw(ByteRef src, i32 level = 6, Allocator* alloc = nullptr);

// Compresses raw Deflate directly into caller-provided `dst` (returns bytes written, or OutOfRange if `dst` is too small).
[[nodiscard]] Result<usize> deflate_raw_into(ByteRef src, i32 level, MutByteRef dst, Allocator* alloc = nullptr);
[[nodiscard]] inline Result<usize> deflate_raw_into(ByteRef src, MutByteRef dst, Allocator* alloc = nullptr) {
    return deflate_raw_into(src, 6, dst, alloc);
}

// RFC 1950 ZLIB stream decompression (2-byte header + Deflate payload + 4-byte Adler-32).
[[nodiscard]] Result<Array<u8>> zlib_decompress(ByteRef src, const InflateOptions& opts = {},
                                                Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> zlib_decompress_into(ByteRef src, MutByteRef dst, Allocator* alloc = nullptr);

// RFC 1950 ZLIB stream compression (2-byte header + Deflate payload + 4-byte big-endian Adler-32).
[[nodiscard]] Array<u8> zlib_compress(ByteRef src, i32 level = 6, Allocator* alloc = nullptr);
[[nodiscard]] Result<usize> zlib_compress_into(ByteRef src, i32 level, MutByteRef dst, Allocator* alloc = nullptr);
[[nodiscard]] inline Result<usize> zlib_compress_into(ByteRef src, MutByteRef dst, Allocator* alloc = nullptr) {
    return zlib_compress_into(src, 6, dst, alloc);
}

// ---------------------------------------------------------------------------
// Streaming Deflate / ZLIB / GZIP compressor
// ---------------------------------------------------------------------------
enum class StreamFormat : u8 {
    Raw = 0u,
    Zlib = 1u,
    Gzip = 2u,
};

class DeflateStream {
public:
    explicit DeflateStream(StreamFormat fmt = StreamFormat::Zlib, i32 level = 6,
                           Allocator* alloc = nullptr);
    ~DeflateStream() noexcept = default;
    DeflateStream(const DeflateStream&) = delete;
    DeflateStream& operator=(const DeflateStream&) = delete;
    DeflateStream(DeflateStream&&) noexcept = default;
    DeflateStream& operator=(DeflateStream&&) noexcept = default;

    // Feeds an arbitrary chunk of uncompressed bytes. Emits compressed blocks as needed.
    void update(ByteRef data);

    // Drains all compressed bytes produced so far (may be called between update() calls).
    [[nodiscard]] Array<u8> take_output();

    // Finalizes the stream (BFINAL=1 + wrapper trailer) and returns all remaining output bytes.
    [[nodiscard]] Array<u8> finish();

    [[nodiscard]] bool is_finished() const noexcept { return m_finished; }

private:
    void flush_block(bool is_final);

    StreamFormat m_format = StreamFormat::Zlib;
    i32 m_level = 6;
    Allocator* m_alloc = nullptr;
    Array<u8> m_window;
    usize m_hist_len = 0u;
    Array<u8> m_out;
    u32 m_bit_buf = 0u;
    i32 m_bit_count = 0;
    u32 m_adler = 1u;
    u32 m_crc = 0u;
    u64 m_total_in = 0u;
    bool m_header_written = false;
    bool m_finished = false;
};

// ---------------------------------------------------------------------------
// Streaming Deflate / ZLIB / GZIP decompressor (bounded 32 KiB sliding window)
// ---------------------------------------------------------------------------
class InflateStream {
public:
    explicit InflateStream(StreamFormat fmt = StreamFormat::Zlib,
                           const InflateOptions& opts = {},
                           Allocator* alloc = nullptr);
    ~InflateStream() noexcept = default;
    InflateStream(const InflateStream&) = delete;
    InflateStream& operator=(const InflateStream&) = delete;
    InflateStream(InflateStream&&) noexcept = default;
    InflateStream& operator=(InflateStream&&) noexcept = default;

    // Feeds an arbitrary chunk of compressed bytes into the decompressor.
    [[nodiscard]] Error update(ByteRef chunk);

    // Drains all decompressed bytes produced so far (may be called between update() calls).
    [[nodiscard]] Array<u8> take_output();

    // Validates clean stream termination (final block + wrapper trailer) and returns all remaining output bytes.
    [[nodiscard]] Result<Array<u8>> finish();

    [[nodiscard]] bool is_finished() const noexcept { return m_finished && m_error == ErrorCode::Ok; }
    [[nodiscard]] usize total_out() const noexcept { return m_total_out; }

private:
    struct StreamHuff {
        static constexpr i32 kPrimaryBits = 9;
        static constexpr usize kPrimarySize = usize{1u} << 9u;
        static constexpr u32 kInvalid = 0xFFu;

        StaticArray<u32, kPrimarySize> primary{};
        Array<u32> sub;
        bool empty = true;

        explicit StreamHuff(Allocator* alloc) : sub(alloc) {}
        [[nodiscard]] ErrorCode build(ByteRef lens, bool allow_empty = false);
    };

    enum class State : u8 {
        ZlibHdr,
        GzipHdrFixed,
        GzipExtraLen,
        GzipExtraSkip,
        GzipNameSkip,
        GzipCommentSkip,
        GzipHcrc,
        BlockHdr,
        StoredHdr,
        StoredBody,
        DynHdr,
        DynClLens,
        DynCodeLens,
        DecodeLitLen,
        DecodeLenExtra,
        DecodeDist,
        DecodeDistExtra,
        ZlibTrailer,
        GzipTrailer,
        GzipNextMember,
        Done,
        Failed,
    };

    [[nodiscard]] ErrorCode emit_byte(u8 b);
    [[nodiscard]] ErrorCode emit_match(usize length, usize dist);
    void reset_for_next_gzip_member() noexcept;

    StreamFormat m_format = StreamFormat::Zlib;
    usize m_max_out = kDefaultMaxDecompressBytes;
    Allocator* m_alloc = nullptr;
    State m_state = State::BlockHdr;
    ErrorCode m_error = ErrorCode::Ok;

    // Bit buffer
    u64 m_bit_buf = 0u;
    i32 m_bit_count = 0;

    // 32 KiB sliding window + accumulated output
    Array<u8> m_window;
    usize m_win_pos = 0u;
    usize m_win_fill = 0u;
    Array<u8> m_out;

    // Block / Huffman state
    bool m_bfinal = false;
    bool m_finished = false;
    StreamHuff m_lit_tree;
    StreamHuff m_dist_tree;
    StreamHuff m_cl_tree;
    StaticArray<u8, 16> m_tmp{};
    usize m_tmp_pos = 0u;
    usize m_tmp_need = 0u;
    u8 m_gz_flg = 0u;
    u32 m_gz_hcrc = 0u;
    usize m_stored_rem = 0u;
    i32 m_hlit = 0;
    i32 m_hdist = 0;
    i32 m_hclen = 0;
    i32 m_cl_idx = 0;
    StaticArray<u8, 19> m_cl_lens{};
    StaticArray<u8, 320> m_all_lens{};
    i32 m_lens_idx = 0;
    i32 m_pending_cl_sym = -1;
    i32 m_pending_len_idx = 0;
    usize m_pending_length = 0u;
    i32 m_pending_dist_sym = 0;

    // Checksums & totals
    u32 m_adler = 1u;
    u32 m_crc = 0u;
    usize m_member_out = 0u;
    usize m_total_out = 0u;
};

} // namespace keel::compress
