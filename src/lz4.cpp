#include "keel/compress/lz4.h"

#include "compress_simd.h"
#include "keel/arena.h"
#include "keel/bits.h"
#include "keel/compress/checksum.h"
#include "keel/memory.h"

namespace keel::compress {

namespace {

constexpr u32 kLz4FrameMagic = 0x184D2204u;
constexpr u32 kLz4SkipMagicMask = 0xFFFFFFF0u;
constexpr u32 kLz4SkipMagicBase = 0x184D2A50u;

constexpr usize kMinMatch = 4u;
constexpr usize kLastLiterals = 5u;
constexpr usize kMfLimit = 12u;
constexpr usize kMaxDist = 65535u;
constexpr u32 kHashLog = 14u;
constexpr usize kHashTableSize = usize{1u} << kHashLog;
constexpr u32 kSkipTrigger = 6u;

inline void push_le32(Array<u8>& out, u32 v) {
    u8 tmp[4];
    write_le32(tmp, v);
    out.append(ByteRef(tmp, 4u));
}

inline void push_le64(Array<u8>& out, u64 v) {
    u8 tmp[8];
    write_le64(tmp, v);
    out.append(ByteRef(tmp, 8u));
}

// 5-byte multiplicative hash (matches liblz4 64-bit hash quality on structured/text inputs)
[[nodiscard]] inline usize lz4_hash5(u64 seq) noexcept {
    constexpr u64 kPrime5Bytes = 889523592379ULL;
    return as<usize>(((seq << 24u) * kPrime5Bytes) >> (64u - kHashLog));
}

[[nodiscard]] inline usize lz4_hash4(u32 v) noexcept {
    return as<usize>((v * 2654435761u) >> (32u - kHashLog));
}

usize block_max_bytes(Lz4BlockSize bs) noexcept {
    switch (bs) {
    case Lz4BlockSize::Max64KB:  return 64u * 1024u;
    case Lz4BlockSize::Max256KB: return 256u * 1024u;
    case Lz4BlockSize::Max1MB:   return 1024u * 1024u;
    case Lz4BlockSize::Max4MB:   return 4u * 1024u * 1024u;
    }
    return 4u * 1024u * 1024u;
}

// Fast LZ4 compressor parameterized on PosT (u16 for <=64KB L1d-resident table, u32 otherwise)
// and CheckedOut (false when dst.size() >= lz4_compress_bound(src.size()), eliminating all output bounds branches).
template <typename PosT, bool CheckedOut>
Result<usize> lz4_compress_core(const u8* ip, usize len, u8* op_base, usize cap, PosT* table) noexcept {
    u8* op = op_base;
    u8* const op_end = op_base + cap;

    const usize mf_limit = len - kMfLimit;
    const usize match_limit = len - kLastLiterals;

    usize anchor = 0u;
    usize pos = 0u;
    if constexpr (sizeof(PosT) == 2u) {
        table[lz4_hash4(read_le32(ip))] = as<PosT>(0u);
    } else {
        table[lz4_hash5(read_le64(ip))] = as<PosT>(0u);
    }
    ++pos;

    u32 search_match_nb = 1u << kSkipTrigger;

    while (pos <= mf_limit) {
        usize ref = 0u;
        u32 cur_val = 0u;

        // Fast match-finding inner loop with step acceleration on incompressible spans
        while (true) {
            const usize step = as<usize>(search_match_nb >> kSkipTrigger);
            ++search_match_nb;

            cur_val = read_le32(ip + pos);
            usize h = 0u;
            if constexpr (sizeof(PosT) == 2u) {
                h = lz4_hash4(cur_val);
            } else {
                h = lz4_hash5(read_le64(ip + pos));
            }
            ref = as<usize>(table[h]);
            table[h] = as<PosT>(pos);

            const usize dist = pos - ref;
            if (dist > 0u && dist <= kMaxDist && read_le32(ip + ref) == cur_val) {
                break;
            }
            pos += step;
            if (pos > mf_limit) goto emit_last_literals;
        }

        // Extend backwards into skipped bytes if matching
        while (pos > anchor && ref > 0u && ip[pos - 1u] == ip[ref - 1u]) [[unlikely]] {
            --pos;
            --ref;
        }

        search_match_nb = 1u << kSkipTrigger;

        const usize dist = pos - ref;
        const usize max_ml = match_limit - pos;
        const usize match_len = detail::extend_match_fast(ip + pos, ip + ref, kMinMatch, max_ml);

        const usize lit_len = pos - anchor;
        const usize ml_code = match_len - kMinMatch;
        u8* const token_ptr = op;

        if constexpr (CheckedOut) {
            const usize lit_ext = (lit_len >= 15u) ? ((lit_len - 15u) / 255u + 1u) : 0u;
            const usize ml_ext = (ml_code >= 15u) ? ((ml_code - 15u) / 255u + 1u) : 0u;
            const usize seq_bytes = 1u + lit_ext + lit_len + 2u + ml_ext;
            if (seq_bytes > as<usize>(op_end - op)) [[unlikely]] {
                return ErrorCode::OutOfRange;
            }
        }

        ++op;
        if (lit_len >= 15u) {
            *token_ptr = 0xF0u;
            usize rem = lit_len - 15u;
            while (rem >= 255u) {
                *op++ = 255u;
                rem -= 255u;
            }
            *op++ = as<u8>(rem);
        } else {
            *token_ptr = as<u8>(lit_len << 4u);
        }

        // Copy literals (wildcard 16B store when unchecked & room available)
        if constexpr (!CheckedOut) {
            if (lit_len <= 16u && as<usize>(op_end - op) >= 16u) {
                mem_copy(op, ip + anchor, 16u);
            } else if (lit_len > 0u) {
                mem_copy(op, ip + anchor, lit_len);
            }
        } else {
            if (lit_len > 0u) {
                mem_copy(op, ip + anchor, lit_len);
            }
        }
        op += lit_len;

        // Write little-endian 16-bit offset
        write_le16(op, as<u16>(dist));
        op += 2u;

        // Encode match length
        if (ml_code >= 15u) {
            *token_ptr = as<u8>(*token_ptr | 0x0Fu);
            usize rem = ml_code - 15u;
            while (rem >= 255u) {
                *op++ = 255u;
                rem -= 255u;
            }
            *op++ = as<u8>(rem);
        } else {
            *token_ptr = as<u8>(*token_ptr | as<u8>(ml_code));
        }

        pos += match_len;
        anchor = pos;
        if (pos > mf_limit) break;

        // Seed hash table at pos - 2 for chained back-references
        if constexpr (sizeof(PosT) == 2u) {
            table[lz4_hash4(read_le32(ip + pos - 2u))] = as<PosT>(pos - 2u);
        } else {
            table[lz4_hash5(read_le64(ip + pos - 2u))] = as<PosT>(pos - 2u);
        }
    }

emit_last_literals:
    const usize last_lits = len - anchor;
    if constexpr (CheckedOut) {
        const usize lit_ext = (last_lits >= 15u) ? ((last_lits - 15u) / 255u + 1u) : 0u;
        if (1u + lit_ext + last_lits > as<usize>(op_end - op)) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
    }
    if (last_lits >= 15u) {
        *op++ = 0xF0u;
        usize rem = last_lits - 15u;
        while (rem >= 255u) {
            *op++ = 255u;
            rem -= 255u;
        }
        *op++ = as<u8>(rem);
    } else {
        *op++ = as<u8>(last_lits << 4u);
    }
    if (last_lits > 0u) {
        mem_copy(op, ip + anchor, last_lits);
        op += last_lits;
    }
    return as<usize>(op - op_base);
}

// Raw-pointer LZ4 block decompressor supporting an optional prior dictionary prefix `[dict_base .. dst_start)`.
Result<usize> lz4_decompress_raw_ptr(const u8* src, usize src_len,
                                     u8* dict_base, u8* dst_start, usize dst_cap) noexcept {
    const u8* ip = src;
    const u8* const ip_end = src + src_len;
    u8* op = dst_start;
    u8* const op_end = dst_start + dst_cap;

    // Fast loop: requires >= 18 bytes remaining in input and >= 36 bytes remaining in output.
    if (src_len >= 18u && dst_cap >= 36u) {
        const u8* const ip_fast_limit = ip_end - 18u;
        u8* const op_fast_limit = op_end - 36u;

        while (ip <= ip_fast_limit && op <= op_fast_limit) {
            const u8 token = *ip++;
            usize lit_len = as<usize>(token >> 4u);
            const usize ml_code = as<usize>(token & 0x0Fu);

            if (lit_len < 15u) [[likely]] {
                // Unconditional 16-byte literal copy (ip_end - ip >= 17, op_end - op >= 36)
                mem_copy(op, ip, 16u);
                op += lit_len;
                ip += lit_len;
            } else {
                u8 b = 255u;
                while (b == 255u) {
                    if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                    b = *ip++;
                    if (lit_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                    lit_len += as<usize>(b);
                }
                if (lit_len > as<usize>(ip_end - ip)) [[unlikely]] return ErrorCode::EndOfFile;
                if (lit_len > as<usize>(op_end - op)) [[unlikely]] return ErrorCode::OutOfRange;
                mem_copy(op, ip, lit_len);
                op += lit_len;
                ip += lit_len;
                if (ip == ip_end) return as<usize>(op - dst_start);
                if (as<usize>(ip_end - ip) < 2u) [[unlikely]] return ErrorCode::EndOfFile;
            }

            // Read 16-bit offset (ip_end - ip >= 2 guaranteed here)
            const usize offset = as<usize>(read_le16(ip));
            ip += 2u;
            if (offset == 0u || offset > as<usize>(op - dict_base)) [[unlikely]] {
                return ErrorCode::InvalidData;
            }

            if (ml_code < 15u && offset >= 20u && as<usize>(op_end - op) >= 20u) [[likely]] {
                // Fast non-overlapping short match (4..18 bytes): 16B + 4B unconditional copy!
                const u8* const match_src = op - offset;
                mem_copy(op, match_src, 16u);
                write_le32(op + 16u, read_le32(match_src + 16u));
                op += ml_code + kMinMatch;
            } else {
                usize match_len = ml_code + kMinMatch;
                if (ml_code == 15u) {
                    u8 b = 255u;
                    while (b == 255u) {
                        if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                        b = *ip++;
                        if (match_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                        match_len += as<usize>(b);
                    }
                }
                if (match_len > as<usize>(op_end - op)) [[unlikely]] {
                    return ErrorCode::OutOfRange;
                }
                if (as<usize>(op_end - op) >= match_len + 16u) [[likely]] {
                    detail::copy_lz_match_wild16(op, offset, match_len);
                } else {
                    detail::copy_lz_match_exact(op, offset, match_len);
                }
                op += match_len;
            }
        }
    }

    // Safe boundary-exact tail loop
    while (ip < ip_end) {
        const u8 token = *ip++;
        usize lit_len = as<usize>(token >> 4u);
        if (lit_len == 15u) {
            u8 b = 255u;
            while (b == 255u) {
                if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                b = *ip++;
                if (lit_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                lit_len += as<usize>(b);
            }
        }

        if (lit_len > as<usize>(ip_end - ip)) [[unlikely]] return ErrorCode::EndOfFile;
        if (lit_len > as<usize>(op_end - op)) [[unlikely]] return ErrorCode::OutOfRange;
        if (lit_len > 0u) {
            mem_copy(op, ip, lit_len);
            op += lit_len;
            ip += lit_len;
        }

        // Last sequence in an LZ4 block ends right after literals
        if (ip == ip_end) break;

        if (as<usize>(ip_end - ip) < 2u) [[unlikely]] return ErrorCode::EndOfFile;
        const usize offset = as<usize>(read_le16(ip));
        ip += 2u;
        if (offset == 0u || offset > as<usize>(op - dict_base)) [[unlikely]] {
            return ErrorCode::InvalidData;
        }

        usize match_len = as<usize>(token & 0x0Fu) + kMinMatch;
        if ((token & 0x0Fu) == 15u) {
            u8 b = 255u;
            while (b == 255u) {
                if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                b = *ip++;
                if (match_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                match_len += as<usize>(b);
            }
        }

        if (match_len > as<usize>(op_end - op)) [[unlikely]] return ErrorCode::OutOfRange;
        detail::copy_lz_match_exact(op, offset, match_len);
        op += match_len;
    }

    return as<usize>(op - dst_start);
}

// Growing decompression into `Array<u8>` when output size is not fixed in advance.
ErrorCode lz4_decompress_block_grow(ByteRef src, Array<u8>& out,
                                    usize max_output_bytes, usize dict_base_size) {
    const usize start_out = out.size();
    const usize rem_max = (max_output_bytes > 0u)
        ? ((start_out <= max_output_bytes) ? (max_output_bytes - start_out) : 0u)
        : Limits<usize>::kMax;

    // Fast path when max_output_bytes is reasonably bounded (e.g. frame block <= 4 MiB or caller hint <= 16 MiB):
    // decode in a single pass via scratch/direct buffer without per-token reallocations!
    if (max_output_bytes > 0u && rem_max <= 16ULL * 1024u * 1024u && dict_base_size == start_out) {
        ArenaTemp scratch = get_scratch(out.allocator());
        u8* tmp = scratch.arena().try_alloc_array<u8>(rem_max);
        if (tmp != nullptr) {
            auto res = lz4_decompress_raw_ptr(src.data(), src.size(), tmp, tmp, rem_max);
            if (res.is_err()) return res.error().code;
            if (res.value() > 0u) {
                out.append(ByteRef(tmp, res.value()));
            }
            return ErrorCode::Ok;
        }
    }

    // General streaming/dependent-block fallback
    const u8* ip = src.data();
    const usize src_len = src.size();
    usize pos = 0u;

    auto exceeds_cap = [&](usize add_bytes) noexcept -> bool {
        if (max_output_bytes == 0u) return false;
        return add_bytes > max_output_bytes || out.size() > (max_output_bytes - add_bytes);
    };

    while (pos < src_len) {
        const u8 token = ip[pos++];
        usize lit_len = as<usize>(token >> 4u);
        if (lit_len == 15u) {
            u8 b = 255u;
            while (b == 255u) {
                if (pos >= src_len) [[unlikely]] return ErrorCode::EndOfFile;
                b = ip[pos++];
                if (lit_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                lit_len += as<usize>(b);
            }
        }

        if (lit_len > src_len - pos) [[unlikely]] return ErrorCode::EndOfFile;
        if (exceeds_cap(lit_len)) [[unlikely]] return ErrorCode::OutOfRange;
        if (lit_len > 0u) {
            out.append(ByteRef(ip + pos, lit_len));
            pos += lit_len;
        }

        if (pos == src_len) break;

        if (src_len - pos < 2u) [[unlikely]] return ErrorCode::EndOfFile;
        const usize offset = as<usize>(read_le16(ip + pos));
        pos += 2u;
        if (offset == 0u || offset > (out.size() - dict_base_size)) [[unlikely]] {
            return ErrorCode::InvalidData;
        }

        usize match_len = as<usize>(token & 0x0Fu) + kMinMatch;
        if ((token & 0x0Fu) == 15u) {
            u8 b = 255u;
            while (b == 255u) {
                if (pos >= src_len) [[unlikely]] return ErrorCode::EndOfFile;
                b = ip[pos++];
                if (match_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                match_len += as<usize>(b);
            }
        }

        if (exceeds_cap(match_len)) [[unlikely]] return ErrorCode::OutOfRange;
        const usize old_size = out.size();
        if (offset >= match_len) {
            out.reserve(old_size + match_len);
            out.append(ByteRef(out.data() + old_size - offset, match_len));
        } else {
            out.resize(old_size + match_len);
            detail::copy_lz_match_exact(out.data() + old_size, offset, match_len);
        }
    }
    return ErrorCode::Ok;
}

} // namespace

// ---------------------------------------------------------------------------
// LZ4 Raw Block
// ---------------------------------------------------------------------------
Result<usize> lz4_compress_block_into(ByteRef src, MutByteRef dst) noexcept {
    const usize len = src.size();
    if (len == 0u) return usize{0u};

    u8* op = dst.data();
    const usize cap = dst.size();
    const u8* ip = src.data();

    if (len < kMfLimit) {
        const usize ext = (len >= 15u) ? ((len - 15u) / 255u + 1u) : 0u;
        if (1u + ext + len > cap) [[unlikely]] return ErrorCode::OutOfRange;
        usize wp = 0u;
        op[wp++] = as<u8>((len < 15u ? len : 15u) << 4u);
        if (len >= 15u) {
            usize rem = len - 15u;
            while (rem >= 255u) {
                op[wp++] = 255u;
                rem -= 255u;
            }
            op[wp++] = as<u8>(rem);
        }
        mem_copy(op + wp, ip, len);
        return wp + len;
    }

    const bool unchecked = (cap >= lz4_compress_bound(len));

    if (len <= 65535u) {
        // 32 KiB stack/L1d-friendly u16 hash table!
        u16 table[kHashTableSize]{};
        return unchecked
            ? lz4_compress_core<u16, false>(ip, len, op, cap, table)
            : lz4_compress_core<u16, true>(ip, len, op, cap, table);
    }

    ArenaTemp scratch = get_scratch();
    if (len <= 0xFFFFFFFFULL) {
        u32* table = scratch.arena().try_alloc_array<u32>(kHashTableSize);
        if (!table) [[unlikely]] return ErrorCode::OutOfRange;
        mem_zero(table, kHashTableSize * sizeof(u32));
        return unchecked
            ? lz4_compress_core<u32, false>(ip, len, op, cap, table)
            : lz4_compress_core<u32, true>(ip, len, op, cap, table);
    }

    usize* table = scratch.arena().try_alloc_array<usize>(kHashTableSize);
    if (!table) [[unlikely]] return ErrorCode::OutOfRange;
    mem_zero(table, kHashTableSize * sizeof(usize));
    return unchecked
        ? lz4_compress_core<usize, false>(ip, len, op, cap, table)
        : lz4_compress_core<usize, true>(ip, len, op, cap, table);
}

Result<usize> lz4_decompress_block_into(ByteRef src, MutByteRef dst) noexcept {
    return lz4_decompress_raw_ptr(src.data(), src.size(), dst.data(), dst.data(), dst.size());
}

Array<u8> lz4_compress_block(ByteRef src, Allocator* alloc) {
    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);
    if (src.empty()) return out;

    const usize bound = lz4_compress_bound(src.size());
    ArenaTemp scratch = get_scratch(dst_alloc);
    u8* tmp = scratch.arena().alloc_array<u8>(bound);
    auto res = lz4_compress_block_into(src, MutByteRef(tmp, bound));
    KEEL_ASSERT(res.is_ok());
    out.append(ByteRef(tmp, res.value()));
    return out;
}

Result<Array<u8>> lz4_decompress_block(ByteRef src, usize max_output_bytes, Allocator* alloc) {
    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);
    if (src.empty()) return out;

    const ErrorCode ec = lz4_decompress_block_grow(src, out, max_output_bytes, 0u);
    if (ec != ErrorCode::Ok) [[unlikely]] return ec;
    return out;
}

// ---------------------------------------------------------------------------
// LZ4 Frame Format (Official Spec v1.6.4)
// ---------------------------------------------------------------------------
Array<u8> lz4_frame_compress(ByteRef src, const Lz4FrameOptions& opts, Allocator* alloc) {
    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);

    const usize max_blk = block_max_bytes(opts.block_size);
    const usize num_blks = (src.size() / max_blk) + 1u;
    out.reserve(19u + src.size() + num_blks * 8u);

    // 1. Magic number
    push_le32(out, kLz4FrameMagic);

    // 2. Frame descriptor: FLG, BD, optional ContentSize (8B), HC (1B)
    u8 flg = 0x60u; // Version = 01 (bits 7..6), B.Indep = 1 (bit 5)
    if (opts.block_checksum) flg = as<u8>(flg | 0x10u);
    if (opts.write_content_size) flg = as<u8>(flg | 0x08u);
    if (opts.content_checksum) flg = as<u8>(flg | 0x04u);

    const u8 bd = as<u8>((as<u8>(opts.block_size) & 0x07u) << 4u);
    const usize desc_start = out.size();
    out.push_back(flg);
    out.push_back(bd);
    if (opts.write_content_size) {
        push_le64(out, as<u64>(src.size()));
    }
    const u8 hc = as<u8>((xxhash32(out.as_ref().slice(desc_start), 0u) >> 8u) & 0xFFu);
    out.push_back(hc);

    // 3. Data blocks (reuse a single scratch compression buffer across all blocks!)
    if (!src.empty()) {
        const usize first_blk_cap = keel::min<usize>(src.size(), max_blk);
        const usize comp_bound = lz4_compress_bound(first_blk_cap);
        ArenaTemp blk_scratch = get_scratch(dst_alloc);
        u8* comp_buf = blk_scratch.arena().alloc_array<u8>(comp_bound);

        usize pos = 0u;
        while (pos < src.size()) {
            const usize chunk_len = keel::min<usize>(src.size() - pos, max_blk);
            const ByteRef chunk = src.slice(pos, chunk_len);
            auto comp_res = lz4_compress_block_into(chunk, MutByteRef(comp_buf, comp_bound));
            KEEL_ASSERT(comp_res.is_ok());
            const usize comp_len = comp_res.value();

            if (comp_len < chunk_len) {
                push_le32(out, as<u32>(comp_len));
                out.append(ByteRef(comp_buf, comp_len));
                if (opts.block_checksum) {
                    push_le32(out, xxhash32(ByteRef(comp_buf, comp_len), 0u));
                }
            } else {
                push_le32(out, as<u32>(chunk_len) | 0x80000000u);
                out.append(chunk);
                if (opts.block_checksum) {
                    push_le32(out, xxhash32(chunk, 0u));
                }
            }
            pos += chunk_len;
        }
    }

    // 4. EndMark (4 zero bytes) + optional Content Checksum (XXH32)
    push_le32(out, 0u);
    if (opts.content_checksum) {
        push_le32(out, xxhash32(src, 0u));
    }
    return out;
}

Result<usize> lz4_frame_compress_into(ByteRef src, const Lz4FrameOptions& opts,
                                      MutByteRef dst, Allocator* scratch_alloc) {
    ArenaTemp scratch = get_scratch(scratch_alloc);
    Array<u8> comp = lz4_frame_compress(src, opts, scratch.allocator());
    if (comp.size() > dst.size()) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    if (!comp.empty()) {
        mem_copy(dst.data(), comp.data(), comp.size());
    }
    return comp.size();
}

Result<Array<u8>> lz4_frame_decompress(ByteRef src, const InflateOptions& opts, Allocator* alloc) {
    if (src.size() < 4u) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);
    usize pos = 0u;

    while (pos < src.size()) {
        if (src.size() - pos < 4u) [[unlikely]] {
            return ErrorCode::EndOfFile;
        }
        const u32 magic = read_le32(src.data() + pos);
        pos += 4u;

        // Skippable frame (0x184D2A50 .. 0x184D2A5F)
        if ((magic & kLz4SkipMagicMask) == kLz4SkipMagicBase) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const usize skip_len = as<usize>(read_le32(src.data() + pos));
            pos += 4u;
            if (src.size() - pos < skip_len) [[unlikely]] return ErrorCode::EndOfFile;
            pos += skip_len;
            continue;
        }

        if (magic != kLz4FrameMagic) [[unlikely]] {
            return ErrorCode::InvalidData;
        }

        if (src.size() - pos < 3u) [[unlikely]] {
            return ErrorCode::EndOfFile;
        }
        const usize desc_start = pos;
        const u8 flg = src[pos++];
        const u8 bd = src[pos++];

        if ((flg & 0xC0u) != 0x40u || (flg & 0x02u) != 0u) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if ((bd & 0x8Fu) != 0u) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        const u8 block_id = as<u8>((bd >> 4u) & 0x07u);
        if (block_id < 4u || block_id > 7u) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        const usize max_blk = block_max_bytes(static_cast<Lz4BlockSize>(block_id));

        const bool block_indep = (flg & 0x20u) != 0u;
        const bool block_checksum = (flg & 0x10u) != 0u;
        const bool has_content_size = (flg & 0x08u) != 0u;
        const bool content_checksum = (flg & 0x04u) != 0u;
        const bool has_dict_id = (flg & 0x01u) != 0u;

        u64 expected_content_size = 0u;
        if (has_content_size) {
            if (src.size() - pos < 8u) [[unlikely]] return ErrorCode::EndOfFile;
            expected_content_size = read_le64(src.data() + pos);
            pos += 8u;
            if (opts.max_output_bytes > 0u &&
                (out.size() > opts.max_output_bytes ||
                 expected_content_size > as<u64>(opts.max_output_bytes - out.size()))) [[unlikely]] {
                return ErrorCode::OutOfRange;
            }
        }
        if (has_dict_id) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            return ErrorCode::NotSupported;
        }
        if (src.size() - pos < 1u) [[unlikely]] return ErrorCode::EndOfFile;
        const u8 expected_hc = src[pos];
        const u8 actual_hc = as<u8>((xxhash32(src.slice(desc_start, pos - desc_start), 0u) >> 8u) & 0xFFu);
        ++pos;
        if (expected_hc != actual_hc) [[unlikely]] {
            return ErrorCode::InvalidData;
        }

        const usize frame_out_start = out.size();
        if (has_content_size && expected_content_size <= 16ULL * 1024u * 1024u) {
            out.reserve(frame_out_start + as<usize>(expected_content_size));
        }

        while (true) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const u32 blk_hdr = read_le32(src.data() + pos);
            pos += 4u;
            if (blk_hdr == 0u) break; // EndMark

            const bool is_uncompressed = (blk_hdr & 0x80000000u) != 0u;
            const usize blk_size = as<usize>(blk_hdr & 0x7FFFFFFFu);
            if (blk_size > max_blk) [[unlikely]] return ErrorCode::InvalidData;
            if (src.size() - pos < blk_size) [[unlikely]] return ErrorCode::EndOfFile;

            const ByteRef blk_data = src.slice(pos, blk_size);
            pos += blk_size;

            if (block_checksum) {
                if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
                const u32 exp_bcrc = read_le32(src.data() + pos);
                pos += 4u;
                if (xxhash32(blk_data, 0u) != exp_bcrc) [[unlikely]] {
                    return ErrorCode::InvalidData;
                }
            }

            if (is_uncompressed) {
                if (opts.max_output_bytes > 0u &&
                    (blk_size > opts.max_output_bytes || out.size() > opts.max_output_bytes - blk_size)) [[unlikely]] {
                    return ErrorCode::OutOfRange;
                }
                out.append(blk_data);
            } else {
                const usize blk_out_before = out.size();
                const usize block_cap = (opts.max_output_bytes > 0u)
                    ? keel::min<usize>(opts.max_output_bytes, blk_out_before + max_blk)
                    : (blk_out_before + max_blk);
                const usize dict_base = block_indep ? blk_out_before : frame_out_start;
                const ErrorCode ec = lz4_decompress_block_grow(blk_data, out, block_cap, dict_base);
                if (ec != ErrorCode::Ok) [[unlikely]] return ec;
            }
        }

        const usize frame_bytes = out.size() - frame_out_start;
        if (has_content_size && as<u64>(frame_bytes) != expected_content_size) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (content_checksum) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const u32 exp_ccrc = read_le32(src.data() + pos);
            pos += 4u;
            if (xxhash32(out.as_ref().slice(frame_out_start), 0u) != exp_ccrc) [[unlikely]] {
                return ErrorCode::InvalidData;
            }
        }
    }

    return out;
}

Result<usize> lz4_frame_decompress_into(ByteRef src, MutByteRef dst, Allocator* scratch_alloc) {
    if (src.size() < 4u) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    u8* const out_base = dst.data();
    const usize cap = dst.size();
    usize wp = 0u;
    usize pos = 0u;

    while (pos < src.size()) {
        if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
        const u32 magic = read_le32(src.data() + pos);
        pos += 4u;

        if ((magic & kLz4SkipMagicMask) == kLz4SkipMagicBase) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const usize skip_len = as<usize>(read_le32(src.data() + pos));
            pos += 4u;
            if (src.size() - pos < skip_len) [[unlikely]] return ErrorCode::EndOfFile;
            pos += skip_len;
            continue;
        }
        if (magic != kLz4FrameMagic) [[unlikely]] return ErrorCode::InvalidData;
        if (src.size() - pos < 3u) [[unlikely]] return ErrorCode::EndOfFile;

        const usize desc_start = pos;
        const u8 flg = src[pos++];
        const u8 bd = src[pos++];
        if ((flg & 0xC0u) != 0x40u || (flg & 0x02u) != 0u) [[unlikely]] return ErrorCode::InvalidData;
        if ((bd & 0x8Fu) != 0u) [[unlikely]] return ErrorCode::InvalidData;
        const u8 block_id = as<u8>((bd >> 4u) & 0x07u);
        if (block_id < 4u || block_id > 7u) [[unlikely]] return ErrorCode::InvalidData;
        const usize max_blk = block_max_bytes(static_cast<Lz4BlockSize>(block_id));

        const bool block_indep = (flg & 0x20u) != 0u;
        const bool block_checksum = (flg & 0x10u) != 0u;
        const bool has_content_size = (flg & 0x08u) != 0u;
        const bool content_checksum = (flg & 0x04u) != 0u;
        const bool has_dict_id = (flg & 0x01u) != 0u;

        u64 expected_content_size = 0u;
        if (has_content_size) {
            if (src.size() - pos < 8u) [[unlikely]] return ErrorCode::EndOfFile;
            expected_content_size = read_le64(src.data() + pos);
            pos += 8u;
            if (expected_content_size > as<u64>(cap - wp)) [[unlikely]] return ErrorCode::OutOfRange;
        }
        if (has_dict_id) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            return ErrorCode::NotSupported;
        }
        if (src.size() - pos < 1u) [[unlikely]] return ErrorCode::EndOfFile;
        const u8 expected_hc = src[pos];
        const u8 actual_hc = as<u8>((xxhash32(src.slice(desc_start, pos - desc_start), 0u) >> 8u) & 0xFFu);
        ++pos;
        if (expected_hc != actual_hc) [[unlikely]] return ErrorCode::InvalidData;

        const usize frame_wp_start = wp;
        while (true) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const u32 blk_hdr = read_le32(src.data() + pos);
            pos += 4u;
            if (blk_hdr == 0u) break;

            const bool is_uncompressed = (blk_hdr & 0x80000000u) != 0u;
            const usize blk_size = as<usize>(blk_hdr & 0x7FFFFFFFu);
            if (blk_size > max_blk) [[unlikely]] return ErrorCode::InvalidData;
            if (src.size() - pos < blk_size) [[unlikely]] return ErrorCode::EndOfFile;

            const ByteRef blk_data = src.slice(pos, blk_size);
            pos += blk_size;

            if (block_checksum) {
                if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
                const u32 exp_bcrc = read_le32(src.data() + pos);
                pos += 4u;
                if (xxhash32(blk_data, 0u) != exp_bcrc) [[unlikely]] return ErrorCode::InvalidData;
            }

            if (is_uncompressed) {
                if (blk_size > cap - wp) [[unlikely]] return ErrorCode::OutOfRange;
                if (blk_size > 0u) mem_copy(out_base + wp, blk_data.data(), blk_size);
                wp += blk_size;
            } else {
                const usize rem_cap = keel::min<usize>(cap - wp, max_blk);
                u8* dict_ptr = out_base + (block_indep ? wp : frame_wp_start);
                auto dec_res = lz4_decompress_raw_ptr(blk_data.data(), blk_data.size(),
                                                      dict_ptr, out_base + wp, rem_cap);
                if (dec_res.is_err()) {
                    // Distinguish small caller `dst` from malformed oversized block
                    if (dec_res.error().code == ErrorCode::OutOfRange && (cap - wp) < max_blk) {
                        (void)scratch_alloc;
                    }
                    return dec_res.error();
                }
                wp += dec_res.value();
            }
        }

        if (has_content_size && as<u64>(wp - frame_wp_start) != expected_content_size) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (content_checksum) {
            if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
            const u32 exp_ccrc = read_le32(src.data() + pos);
            pos += 4u;
            if (xxhash32(ByteRef(out_base + frame_wp_start, wp - frame_wp_start), 0u) != exp_ccrc) [[unlikely]] {
                return ErrorCode::InvalidData;
            }
        }
    }

    return wp;
}

} // namespace keel::compress
