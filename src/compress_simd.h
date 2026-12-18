#pragma once

#include "keel/bits.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/sysinfo.h"

#if (defined(__GNUC__) || defined(__clang__)) && (defined(__x86_64__) || defined(_M_X64))
#define KEEL_COMPRESS_HAS_X86_AVX2_BMI2_DISPATCH 1
#define KEEL_COMPRESS_TARGET_AVX2_BMI2 __attribute__((target("avx2,bmi,bmi2,lzcnt")))
#define KEEL_COMPRESS_FORCE_INLINE __attribute__((always_inline)) inline
#else
#define KEEL_COMPRESS_HAS_X86_AVX2_BMI2_DISPATCH 0
#define KEEL_COMPRESS_FORCE_INLINE inline
#endif

namespace keel::compress::detail {

[[nodiscard]] inline bool cpu_has_x86_avx2_bmi2() noexcept {
#if KEEL_COMPRESS_HAS_X86_AVX2_BMI2_DISPATCH && defined(KEEL_COMPRESS_WITH_HIGHWAY)
    const CpuFeatures& f = sys_cpu_features();
    return f.x86.avx2 && f.x86.bmi1 && f.x86.bmi2 && f.x86.lzcnt;
#else
    return false;
#endif
}

// Direct raw-pointer Deflate decompressor (zero output heap allocations, zero extra mem_copy).
[[nodiscard]] ErrorCode inflate_raw_into_fast(ByteRef src, u8* dst, usize dst_cap,
                                              usize* out_written, usize* out_consumed,
                                              Allocator* scratch_alloc) noexcept;

// Scalar reference checksum & hash-slide implementations (always available).
[[nodiscard]] u32 crc32_scalar_update(u32 crc, ByteRef data) noexcept;
[[nodiscard]] u32 crc32c_scalar_update(u32 crc, ByteRef data) noexcept;
[[nodiscard]] u32 adler32_scalar_update(u32 adler, ByteRef data) noexcept;
void slide_hash_u16_scalar(u16* table, usize count, u16 sub_val) noexcept;

#if defined(KEEL_COMPRESS_WITH_HIGHWAY)
[[nodiscard]] u32 crc32_simd_update(u32 crc, ByteRef data) noexcept;
[[nodiscard]] u32 crc32c_simd_update(u32 crc, ByteRef data) noexcept;
[[nodiscard]] u32 adler32_simd_update(u32 adler, ByteRef data) noexcept;
void slide_hash_u16_simd(u16* table, usize count, u16 sub_val) noexcept;
#else
[[nodiscard]] inline u32 crc32_simd_update(u32 crc, ByteRef data) noexcept {
    return crc32_scalar_update(crc, data);
}
[[nodiscard]] inline u32 crc32c_simd_update(u32 crc, ByteRef data) noexcept {
    return crc32c_scalar_update(crc, data);
}
[[nodiscard]] inline u32 adler32_simd_update(u32 adler, ByteRef data) noexcept {
    return adler32_scalar_update(adler, data);
}
inline void slide_hash_u16_simd(u16* table, usize count, u16 sub_val) noexcept {
    slide_hash_u16_scalar(table, count, sub_val);
}
#endif

// ---------------------------------------------------------------------------
// Fast inline 64-bit little-endian match extension & overlapping LZ copy
// ---------------------------------------------------------------------------
[[nodiscard]] inline usize extend_match_fast(const u8* a, const u8* b, usize start_len, usize max_len) noexcept {
    usize ml = start_len;
    while (ml + 32u <= max_len) {
        const u64 d0 = read_le64(a + ml) ^ read_le64(b + ml);
        if (d0 != 0u) return ml + as<usize>(countr_zero(d0) >> 3);
        const u64 d1 = read_le64(a + ml + 8u) ^ read_le64(b + ml + 8u);
        if (d1 != 0u) return ml + 8u + as<usize>(countr_zero(d1) >> 3);
        const u64 d2 = read_le64(a + ml + 16u) ^ read_le64(b + ml + 16u);
        if (d2 != 0u) return ml + 16u + as<usize>(countr_zero(d2) >> 3);
        const u64 d3 = read_le64(a + ml + 24u) ^ read_le64(b + ml + 24u);
        if (d3 != 0u) return ml + 24u + as<usize>(countr_zero(d3) >> 3);
        ml += 32u;
    }
    while (ml + 8u <= max_len) {
        const u64 diff = read_le64(a + ml) ^ read_le64(b + ml);
        if (diff != 0u) return ml + as<usize>(countr_zero(diff) >> 3);
        ml += 8u;
    }
    if (ml + 4u <= max_len) {
        const u32 diff = read_le32(a + ml) ^ read_le32(b + ml);
        if (diff != 0u) return ml + as<usize>(countr_zero(diff) >> 3);
        ml += 4u;
    }
    while (ml < max_len && a[ml] == b[ml]) {
        ++ml;
    }
    return ml;
}

// Copies `length` bytes from `dst - offset` into `dst` safely for both overlapping (`offset < length`)
// and non-overlapping matches, without requiring extra slack past `dst + length`.
inline void copy_lz_match_exact(u8* dst, usize offset, usize length) noexcept {
    const u8* copy_src = dst - offset;
    if (offset >= length) {
        mem_copy(dst, copy_src, length);
        return;
    }
    if (offset == 1u) {
        mem_set(dst, *copy_src, length);
        return;
    }
    if (offset == 2u && length >= 8u) {
        const u64 pat = as<u64>(read_le16(copy_src)) * 0x0001000100010001ULL;
        usize k = 0u;
        for (; k + 8u <= length; k += 8u) write_le64(dst + k, pat);
        for (; k < length; ++k) dst[k] = dst[k - 2u];
        return;
    }
    if (offset == 4u && length >= 8u) {
        const u64 pat = as<u64>(read_le32(copy_src)) * 0x0000000100000001ULL;
        usize k = 0u;
        for (; k + 8u <= length; k += 8u) write_le64(dst + k, pat);
        for (; k < length; ++k) dst[k] = dst[k - 4u];
        return;
    }
    // Seed initial `offset` bytes, then exponentially double the copied period in-place!
    mem_copy(dst, copy_src, offset);
    usize written = offset;
    while (written < length) {
        const usize chunk = (written <= length - written) ? written : (length - written);
        mem_copy(dst + written, dst, chunk);
        written += chunk;
    }
}

// Fast wildcard copy when `dst` is guaranteed to have at least `length + 16` writable bytes!
// Note: Every `mem_copy` below is strictly non-overlapping (`offset >= copy_size`), preventing
// compiler LoopIdiomRecognize from fusing overlapping 16B steps into a wide non-overlapping `memcpy`.
inline void copy_lz_match_wild16(u8* dst, usize offset, usize length) noexcept {
    const u8* src = dst - offset;
    if (offset >= 16u && length <= 16u) [[likely]] {
        mem_copy(dst, src, 16u);
        return;
    }
    if (offset >= 32u && length <= 32u) [[likely]] {
        mem_copy(dst, src, 16u);
        mem_copy(dst + 16u, src + 16u, 16u);
        return;
    }
    if (offset >= 64u && length <= 64u) [[likely]] {
        mem_copy(dst, src, 32u);
        mem_copy(dst + 32u, src + 32u, 32u);
        return;
    }
    if (offset >= 128u && length <= 128u) {
        mem_copy(dst, src, 64u);
        mem_copy(dst + 64u, src + 64u, 64u);
        return;
    }
    if (offset == 1u) {
        const u64 pat = as<u64>(*src) * 0x0101010101010101ULL;
        if (length <= 16u) {
            write_le64(dst, pat);
            write_le64(dst + 8u, pat);
            return;
        }
        mem_set(dst, *src, length);
        return;
    }
    if (offset == 8u && length <= 16u) {
        const u64 pat = read_le64(src);
        write_le64(dst, pat);
        write_le64(dst + 8u, pat);
        return;
    }
    if (offset == 4u && length <= 16u) {
        const u64 pat = as<u64>(read_le32(src)) * 0x0000000100000001ULL;
        write_le64(dst, pat);
        write_le64(dst + 8u, pat);
        return;
    }
    if (offset == 2u && length <= 16u) {
        const u64 pat = as<u64>(read_le16(src)) * 0x0001000100010001ULL;
        write_le64(dst, pat);
        write_le64(dst + 8u, pat);
        return;
    }
    copy_lz_match_exact(dst, offset, length);
}

} // namespace keel::compress::detail
