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
// 8192 entries: 16 KiB for u16 (<=64KB) and 32 KiB for u32 (>64KB) — fits inside 32 KiB L1d cache!
constexpr u32 kHashLogU16 = 13u;
constexpr usize kHashSizeU16 = usize{1u} << kHashLogU16;
constexpr u32 kHashLogU32 = 13u;
constexpr usize kHashSizeU32 = usize{1u} << kHashLogU32;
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

[[nodiscard]] KEEL_COMPRESS_FORCE_INLINE usize lz4_hash5(u64 seq, u32 hash_log) noexcept {
    constexpr u64 kPrime5Bytes = 889523592379ULL;
    return as<usize>(((seq << 24u) * kPrime5Bytes) >> (64u - hash_log));
}

[[nodiscard]] KEEL_COMPRESS_FORCE_INLINE usize lz4_hash4(u32 v, u32 hash_log) noexcept {
    return as<usize>((v * 2654435761u) >> (32u - hash_log));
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

template <typename PosT, u32 HashLog, bool CheckedOut>
Result<usize> lz4_compress_core(const u8* ip, usize len, u8* op_base, usize cap, PosT* table) noexcept {
    u8* op = op_base;
    u8* const op_end = op_base + cap;

    const usize mf_limit = len - kMfLimit;
    const usize match_limit = len - kLastLiterals;

    auto hash_seq = [&](const u8* p) noexcept -> usize {
        if constexpr (sizeof(PosT) == 2u) {
            return lz4_hash4(read_le32(p), HashLog);
        } else {
            return lz4_hash5(read_le64(p), HashLog);
        }
    };

    usize anchor = 0u;
    usize pos = 0u;
    table[hash_seq(ip)] = as<PosT>(0u);
    ++pos;

    u32 search_match_nb = 1u << kSkipTrigger;
    usize next_h = hash_seq(ip + pos);

    while (pos <= mf_limit) {
        usize ref = 0u;
        u32 cur_val = 0u;

        // Pipelined match-finding loop: prefetches next hash index before branch check to hide L1d latency
        while (true) {
            const usize step = as<usize>(search_match_nb >> kSkipTrigger);
            ++search_match_nb;
            const usize next_pos = pos + step;

            cur_val = read_le32(ip + pos);
            const usize h = next_h;
            ref = as<usize>(table[h]);
            table[h] = as<PosT>(pos);

            if (next_pos <= mf_limit) [[likely]] {
                next_h = hash_seq(ip + next_pos);
            }

            const usize dist = pos - ref;
            if (dist > 0u && dist <= kMaxDist && read_le32(ip + ref) == cur_val) {
                break;
            }
            if (next_pos > mf_limit) goto emit_last_literals;
            pos = next_pos;
        }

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

        if constexpr (!CheckedOut) {
            // Unchecked mode guarantees op_end - op >= lit_len + 16 near sequence interior
            if (lit_len <= 16u && as<usize>(op_end - op) >= 16u) [[likely]] {
                mem_copy(op, ip + anchor, 16u);
            } else if (lit_len <= 32u && as<usize>(op_end - op) >= 32u) {
                mem_copy(op, ip + anchor, 16u);
                mem_copy(op + 16u, ip + anchor + 16u, 16u);
            } else if (lit_len > 0u) {
                mem_copy(op, ip + anchor, lit_len);
            }
        } else {
            if (lit_len > 0u) {
                mem_copy(op, ip + anchor, lit_len);
            }
        }
        op += lit_len;

        write_le16(op, as<u16>(dist));
        op += 2u;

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

        table[hash_seq(ip + pos - 2u)] = as<PosT>(pos - 2u);
        next_h = hash_seq(ip + pos);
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

// Fast LZ4 block decompressor using branchless offset<8 expansion + inline 16B/32B/64B wildcard copies.
KEEL_COMPRESS_FORCE_INLINE Result<usize> lz4_decompress_raw_ptr_impl(const u8* src, usize src_len,
                                                                     u8* dict_base, u8* dst_start,
                                                                     usize dst_cap) noexcept {
    static constexpr u32 kInc32[8] = {0u, 1u, 2u, 1u, 4u, 4u, 4u, 4u};
    static constexpr isize kDec64[8] = {0, 0, 0, -1, 0, 1, 2, 3};

    const u8* ip = src;
    const u8* const ip_end = src + src_len;
    u8* op = dst_start;
    u8* const op_end = dst_start + dst_cap;

    // Fast loop: >= 24 bytes input slack and >= 64 bytes output slack
    if (src_len >= 24u && dst_cap >= 64u) {
        const u8* const ip_fast_limit = ip_end - 24u;
        u8* const op_fast_limit = op_end - 64u;

        while (ip <= ip_fast_limit && op <= op_fast_limit) {
            const u8 token = *ip++;
            usize lit_len = as<usize>(token >> 4u);
            const usize ml_code = as<usize>(token & 0x0Fu);
            usize offset = 0u;

            if (lit_len < 15u) [[likely]] {
                // Unconditional 16-byte literal copy (`op_end - op >= 64`)
                mem_copy(op, ip, 16u);
                op += lit_len;
                ip += lit_len;
                offset = as<usize>(read_le16(ip));
                ip += 2u;

                // Combined hottest shortcut: lit_len < 15 && ml_code < 15 && offset >= 18 (`op_end - op >= 50` guaranteed!)
                if ((ml_code < 15u) && (offset >= 18u) && (offset <= as<usize>(op - dict_base))) [[likely]] {
                    const u8* const msrc = op - offset;
                    mem_copy(op, msrc, 16u);
                    write_le16(op + 16u, read_le16(msrc + 16u));
                    op += ml_code + kMinMatch;
                    continue;
                }
                if (offset == 0u || offset > as<usize>(op - dict_base)) [[unlikely]] {
                    return ErrorCode::InvalidData;
                }
            } else {
                // First extra byte is guaranteed in bounds (`ip_end - ip >= 23`)
                u8 b = *ip++;
                lit_len += as<usize>(b);
                if (b == 255u) [[unlikely]] {
                    while (b == 255u) {
                        if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                        b = *ip++;
                        if (lit_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                        lit_len += as<usize>(b);
                    }
                }
                if (lit_len > as<usize>(ip_end - ip)) [[unlikely]] return ErrorCode::EndOfFile;
                if (lit_len > as<usize>(op_end - op)) [[unlikely]] return ErrorCode::OutOfRange;
                if (lit_len <= 32u && as<usize>(op_end - op) >= 32u && as<usize>(ip_end - ip) >= 32u) [[likely]] {
                    mem_copy(op, ip, 32u);
                } else {
                    mem_copy(op, ip, lit_len);
                }
                op += lit_len;
                ip += lit_len;
                if (ip == ip_end) return as<usize>(op - dst_start);
                if (as<usize>(ip_end - ip) < 2u) [[unlikely]] return ErrorCode::EndOfFile;

                offset = as<usize>(read_le16(ip));
                ip += 2u;
                if (offset == 0u || offset > as<usize>(op - dict_base)) [[unlikely]] {
                    return ErrorCode::InvalidData;
                }
            }

            const u8* match_src = op - offset;
            usize match_len = ml_code + kMinMatch;
            if (ml_code == 15u) {
                if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                u8 b = *ip++;
                match_len += as<usize>(b);
                if (b == 255u) [[unlikely]] {
                    while (b == 255u) {
                        if (ip >= ip_end) [[unlikely]] return ErrorCode::EndOfFile;
                        b = *ip++;
                        if (match_len > Limits<usize>::kMax - as<usize>(b)) [[unlikely]] return ErrorCode::OutOfRange;
                        match_len += as<usize>(b);
                    }
                }
            }

            if (match_len > as<usize>(op_end - op)) [[unlikely]] {
                return ErrorCode::OutOfRange;
            }

            // Non-overlapping medium/long match (`offset >= match_len`; require `offset >= wildcard_width` so memcpy never overlaps!)
            if (offset >= match_len) [[likely]] {
                if (offset >= 32u && match_len <= 32u && as<usize>(op_end - op) >= 32u) [[likely]] {
                    mem_copy(op, match_src, 32u);
                } else if (offset >= 64u && match_len <= 64u && as<usize>(op_end - op) >= 64u) [[likely]] {
                    mem_copy(op, match_src, 32u);
                    mem_copy(op + 32u, match_src + 32u, 32u);
                } else {
                    mem_copy(op, match_src, match_len);
                }
                op += match_len;
                continue;
            }

            // Overlapping short-offset match (`offset < match_len`)
            if (offset < 8u && as<usize>(op_end - op) >= 18u && match_len <= 18u) {
                op[0] = match_src[0];
                op[1] = match_src[1];
                op[2] = match_src[2];
                op[3] = match_src[3];
                match_src += kInc32[offset];
                write_le32(op + 4u, read_le32(match_src));
                match_src -= kDec64[offset];
                write_le64(op + 8u, read_le64(match_src));
                write_le16(op + 16u, read_le16(match_src + 8u));
                op += match_len;
                continue;
            }

            detail::copy_lz_match_exact(op, offset, match_len);
            op += match_len;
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

#if KEEL_COMPRESS_HAS_X86_AVX2_BMI2_DISPATCH
KEEL_COMPRESS_TARGET_AVX2_BMI2 Result<usize> lz4_decompress_raw_ptr_avx2(const u8* src, usize src_len,
                                                                         u8* dict_base, u8* dst_start,
                                                                         usize dst_cap) noexcept {
    return lz4_decompress_raw_ptr_impl(src, src_len, dict_base, dst_start, dst_cap);
}
#endif

Result<usize> lz4_decompress_raw_ptr(const u8* src, usize src_len,
                                     u8* dict_base, u8* dst_start, usize dst_cap) noexcept {
#if KEEL_COMPRESS_HAS_X86_AVX2_BMI2_DISPATCH
    if (detail::cpu_has_x86_avx2_bmi2()) [[likely]] {
        return lz4_decompress_raw_ptr_avx2(src, src_len, dict_base, dst_start, dst_cap);
    }
#endif
    return lz4_decompress_raw_ptr_impl(src, src_len, dict_base, dst_start, dst_cap);
}

ErrorCode lz4_decompress_block_grow(ByteRef src, Array<u8>& out,
                                    usize max_output_bytes, usize dict_base_size) {
    const usize start_out = out.size();
    const usize rem_max = (max_output_bytes > 0u)
        ? ((start_out <= max_output_bytes) ? (max_output_bytes - start_out) : 0u)
        : Limits<usize>::kMax;

    // Direct decode into `out` when `rem_max <= 16 MiB` (eliminates intermediate scratch buffer + mem_copy!)
    if (max_output_bytes > 0u && rem_max > 0u && rem_max <= 16ULL * 1024u * 1024u) {
        out.resize(start_out + rem_max);
        u8* const base = out.data();
        auto res = lz4_decompress_raw_ptr(src.data(), src.size(),
                                          base + dict_base_size,
                                          base + start_out,
                                          rem_max);
        if (res.is_err()) {
            out.resize(start_out);
            return res.error().code;
        }
        out.resize(start_out + res.value());
        return ErrorCode::Ok;
    }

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
        // 16 KiB stack/L1d-resident u16 hash table!
        u16 table[kHashSizeU16]{};
        return unchecked
            ? lz4_compress_core<u16, kHashLogU16, false>(ip, len, op, cap, table)
            : lz4_compress_core<u16, kHashLogU16, true>(ip, len, op, cap, table);
    }

    if (len <= 0xFFFFFFFFULL) {
        // 32 KiB stack/L1d-resident u32 hash table (zero scratch/arena overhead!)
        u32 table[kHashSizeU32]{};
        return unchecked
            ? lz4_compress_core<u32, kHashLogU32, false>(ip, len, op, cap, table)
            : lz4_compress_core<u32, kHashLogU32, true>(ip, len, op, cap, table);
    }

    ArenaTemp scratch = get_scratch();
    usize* table = scratch.arena().try_alloc_array<usize>(kHashSizeU32);
    if (!table) [[unlikely]] return ErrorCode::OutOfRange;
    mem_zero(table, kHashSizeU32 * sizeof(usize));
    return unchecked
        ? lz4_compress_core<usize, kHashLogU32, false>(ip, len, op, cap, table)
        : lz4_compress_core<usize, kHashLogU32, true>(ip, len, op, cap, table);
}

Result<usize> lz4_decompress_block_into(ByteRef src, MutByteRef dst) noexcept {
    return lz4_decompress_raw_ptr(src.data(), src.size(), dst.data(), dst.data(), dst.size());
}

Array<u8> lz4_compress_block(ByteRef src, Allocator* alloc) {
    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);
    if (src.empty()) return out;

    const usize bound = lz4_compress_bound(src.size());
    out.resize(bound);
    auto res = lz4_compress_block_into(src, out);
    KEEL_ASSERT(res.is_ok());
    out.resize(res.value());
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
    const usize max_blk = block_max_bytes(opts.block_size);

    // Fast single-pass scratch encode for inputs up to 4 MiB:
    // avoids heap mmap/munmap + Array::resize() zero-fill of worst-case 1+ MiB bound when frame compresses well!
    if (src.size() <= 4ULL * 1024u * 1024u) {
        const usize num_blks = (src.size() / max_blk) + 1u;
        const usize bound = 23u + num_blks * (lz4_compress_bound(keel::min<usize>(src.size(), max_blk)) + 8u);
        ArenaTemp scratch = get_scratch(dst_alloc);
        u8* const tmp = scratch.arena().alloc_array<u8>(bound);
        auto res = lz4_frame_compress_into(src, opts, MutByteRef(tmp, bound), dst_alloc);
        KEEL_ASSERT(res.is_ok());
        Array<u8> out(dst_alloc);
        out.append(ByteRef(tmp, res.value()));
        return out;
    }

    Array<u8> out(dst_alloc);
    out.reserve(keel::min<usize>(src.size() / 2u + 64u, 4ULL * 1024u * 1024u));

    push_le32(out, kLz4FrameMagic);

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

    ArenaTemp scratch = get_scratch(dst_alloc);
    const usize scratch_cap = lz4_compress_bound(max_blk);
    u8* const blk_scratch = scratch.arena().alloc_array<u8>(scratch_cap);

    usize pos = 0u;
    while (pos < src.size()) {
        const usize chunk_len = keel::min<usize>(src.size() - pos, max_blk);
        const ByteRef chunk = src.slice(pos, chunk_len);
        const usize comp_bound = lz4_compress_bound(chunk_len);

        auto comp_res = lz4_compress_block_into(chunk, MutByteRef(blk_scratch, comp_bound));
        KEEL_ASSERT(comp_res.is_ok());
        const usize comp_len = comp_res.value();

        if (comp_len < chunk_len) {
            push_le32(out, as<u32>(comp_len));
            out.append(ByteRef(blk_scratch, comp_len));
            if (opts.block_checksum) {
                push_le32(out, xxhash32(ByteRef(blk_scratch, comp_len), 0u));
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

    push_le32(out, 0u);
    if (opts.content_checksum) {
        push_le32(out, xxhash32(src, 0u));
    }
    return out;
}

Result<usize> lz4_frame_compress_into(ByteRef src, const Lz4FrameOptions& opts,
                                      MutByteRef dst, Allocator* scratch_alloc) {
    u8* const out = dst.data();
    const usize cap = dst.size();
    const usize hdr_len = 4u + 2u + (opts.write_content_size ? 8u : 0u) + 1u;
    const usize trl_len = 4u + (opts.content_checksum ? 4u : 0u);
    if (cap < hdr_len + trl_len) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }

    usize wp = 0u;
    write_le32(out + wp, kLz4FrameMagic);
    wp += 4u;

    u8 flg = 0x60u;
    if (opts.block_checksum) flg = as<u8>(flg | 0x10u);
    if (opts.write_content_size) flg = as<u8>(flg | 0x08u);
    if (opts.content_checksum) flg = as<u8>(flg | 0x04u);

    const u8 bd = as<u8>((as<u8>(opts.block_size) & 0x07u) << 4u);
    const usize desc_start = wp;
    out[wp++] = flg;
    out[wp++] = bd;
    if (opts.write_content_size) {
        write_le64(out + wp, as<u64>(src.size()));
        wp += 8u;
    }
    out[wp] = as<u8>((xxhash32(ByteRef(out + desc_start, wp - desc_start), 0u) >> 8u) & 0xFFu);
    ++wp;

    const usize max_blk = block_max_bytes(opts.block_size);
    const usize bcrc_len = opts.block_checksum ? 4u : 0u;
    usize pos = 0u;

    while (pos < src.size()) {
        const usize chunk_len = keel::min<usize>(src.size() - pos, max_blk);
        const ByteRef chunk = src.slice(pos, chunk_len);
        const usize comp_bound = lz4_compress_bound(chunk_len);
        const usize rem = cap - wp;

        if (rem >= 4u + comp_bound + bcrc_len + trl_len) [[likely]] {
            // Zero-copy, zero-allocation direct block compression inside `dst`!
            u8* const blk_dst = out + wp + 4u;
            auto comp_res = lz4_compress_block_into(chunk, MutByteRef(blk_dst, comp_bound));
            KEEL_ASSERT(comp_res.is_ok());
            const usize comp_len = comp_res.value();

            if (comp_len < chunk_len) {
                write_le32(out + wp, as<u32>(comp_len));
                wp += 4u + comp_len;
                if (opts.block_checksum) {
                    write_le32(out + wp, xxhash32(ByteRef(blk_dst, comp_len), 0u));
                    wp += 4u;
                }
            } else {
                write_le32(out + wp, as<u32>(chunk_len) | 0x80000000u);
                mem_copy(blk_dst, chunk.data(), chunk_len);
                wp += 4u + chunk_len;
                if (opts.block_checksum) {
                    write_le32(out + wp, xxhash32(chunk, 0u));
                    wp += 4u;
                }
            }
        } else {
            // Tight destination buffer (< compress_bound): compress into TLS scratch and copy if it fits
            ArenaTemp scratch = get_scratch(scratch_alloc);
            u8* const tmp = scratch.arena().alloc_array<u8>(comp_bound);
            auto comp_res = lz4_compress_block_into(chunk, MutByteRef(tmp, comp_bound));
            KEEL_ASSERT(comp_res.is_ok());
            const usize comp_len = comp_res.value();
            const usize payload_len = (comp_len < chunk_len) ? comp_len : chunk_len;
            if (rem < 4u + payload_len + bcrc_len + trl_len) [[unlikely]] {
                return ErrorCode::OutOfRange;
            }
            if (comp_len < chunk_len) {
                write_le32(out + wp, as<u32>(comp_len));
                mem_copy(out + wp + 4u, tmp, comp_len);
                wp += 4u + comp_len;
                if (opts.block_checksum) {
                    write_le32(out + wp, xxhash32(ByteRef(tmp, comp_len), 0u));
                    wp += 4u;
                }
            } else {
                write_le32(out + wp, as<u32>(chunk_len) | 0x80000000u);
                mem_copy(out + wp + 4u, chunk.data(), chunk_len);
                wp += 4u + chunk_len;
                if (opts.block_checksum) {
                    write_le32(out + wp, xxhash32(chunk, 0u));
                    wp += 4u;
                }
            }
        }
        pos += chunk_len;
    }

    if (cap - wp < trl_len) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    write_le32(out + wp, 0u);
    wp += 4u;
    if (opts.content_checksum) {
        write_le32(out + wp, xxhash32(src, 0u));
        wp += 4u;
    }
    return wp;
}

Result<Array<u8>> lz4_frame_decompress(ByteRef src, const InflateOptions& opts, Allocator* alloc) {
    if (src.size() < 4u) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);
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
        if (expected_hc != actual_hc) [[unlikely]] return ErrorCode::InvalidData;

        const usize frame_out_start = out.size();

        // Fast single-resize path when `expected_content_size` is known and bounded (<= 16 MiB):
        // avoids repeated per-block 4 MiB resizes!
        if (has_content_size && expected_content_size <= 16ULL * 1024u * 1024u) {
            const usize exact_total = as<usize>(expected_content_size);
            out.resize(frame_out_start + exact_total);
            u8* const base = out.data();
            usize wp = frame_out_start;
            const usize frame_end_wp = frame_out_start + exact_total;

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
                    if (blk_size > frame_end_wp - wp) [[unlikely]] return ErrorCode::InvalidData;
                    if (blk_size > 0u) mem_copy(base + wp, blk_data.data(), blk_size);
                    wp += blk_size;
                } else {
                    const usize blk_cap = keel::min<usize>(frame_end_wp - wp, max_blk);
                    u8* const dict_ptr = base + (block_indep ? wp : frame_out_start);
                    auto dec_res = lz4_decompress_raw_ptr(blk_data.data(), blk_data.size(),
                                                          dict_ptr, base + wp, blk_cap);
                    if (dec_res.is_err()) {
                        return (dec_res.error().code == ErrorCode::OutOfRange)
                            ? Error{ErrorCode::InvalidData, 0}
                            : dec_res.error();
                    }
                    wp += dec_res.value();
                }
            }

            if (wp != frame_end_wp) [[unlikely]] return ErrorCode::InvalidData;
            if (content_checksum) {
                if (src.size() - pos < 4u) [[unlikely]] return ErrorCode::EndOfFile;
                const u32 exp_ccrc = read_le32(src.data() + pos);
                pos += 4u;
                if (xxhash32(ByteRef(base + frame_out_start, exact_total), 0u) != exp_ccrc) [[unlikely]] {
                    return ErrorCode::InvalidData;
                }
            }
            continue;
        }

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
    keel::unused(scratch_alloc);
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
                u8* const dict_ptr = out_base + (block_indep ? wp : frame_wp_start);
                auto dec_res = lz4_decompress_raw_ptr(blk_data.data(), blk_data.size(),
                                                      dict_ptr, out_base + wp, rem_cap);
                if (dec_res.is_err()) return dec_res.error();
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
