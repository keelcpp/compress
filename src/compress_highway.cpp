#include "compress_simd.h"

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "compress_highway.cpp"
#include <hwy/foreach_target.h>
#include <hwy/highway.h>

HWY_BEFORE_NAMESPACE();
namespace keel::compress::detail {
namespace HWY_NAMESPACE {

namespace hn = hwy::HWY_NAMESPACE;

#if (HWY_ARCH_X86 && !defined(HWY_DISABLE_PCLMUL_AES) && HWY_TARGET <= HWY_SSE4) || \
    (HWY_ARCH_ARM_A64 && HWY_TARGET != HWY_NEON_WITHOUT_AES && HWY_TARGET != HWY_SCALAR && HWY_TARGET != HWY_EMU128)

struct CrcClmulConsts {
    u64 k1024_lo;
    u64 k1024_hi;
    u64 k512_lo;
    u64 k512_hi;
    u64 k128_lo;
    u64 k128_hi;
    u64 k64;
    u64 mu;
    u64 p_bar;
};

// Bit-reflected PCLMULQDQ / PMULL folding & Barrett constants for IEEE 802.3 CRC-32 (0xEDB88320).
constexpr CrcClmulConsts kIeeeCrc32Consts{
    0x00000001E88EF372ULL, // x^(1024+32) mod P << 1
    0x000000014A7FE880ULL, // x^(1024-32) mod P << 1
    0x0000000154442BD4ULL, // x^(512+32) mod P << 1
    0x00000001C6E41596ULL, // x^(512-32) mod P << 1
    0x00000001751997D0ULL, // x^(128+32) mod P << 1
    0x00000000CCAA009EULL, // x^(128-32) mod P << 1
    0x0000000163CD6124ULL, // x^64 mod P << 1
    0x00000001F7011641ULL, // floor(x^64 / P) bit-reflected
    0x00000001DB710641ULL, // (0xEDB88320 << 1) | 1
};

// Bit-reflected PCLMULQDQ / PMULL folding & Barrett constants for Castagnoli CRC-32C (0x82F63B78).
constexpr CrcClmulConsts kCastagnoliCrc32cConsts{
    0x000000006992CEA2ULL,
    0x000000000D3B6092ULL,
    0x00000000740EEF02ULL,
    0x000000009E4ADDF8ULL,
    0x00000000F20C0DFEULL,
    0x000000014CD00BD6ULL,
    0x00000000DD45AAB8ULL,
    0x00000000DEA713F1ULL,
    0x0000000105EC76F1ULL,
};

template <typename ScalarFn>
HWY_INLINE u32 Crc32ClmulImpl(const CrcClmulConsts& c, u32 crc, ByteRef data, ScalarFn scalar_fn) noexcept {
    const usize len = data.size();
    if (len < 64u) {
        return scalar_fn(crc, data);
    }

    const u8* ptr = data.data();
    const hn::FixedTag<u64, 2> d128;
    const hn::Repartition<u8, decltype(d128)> du8;

    alignas(16) const u64 k128_arr[2] = {c.k128_lo, c.k128_hi};
    alignas(16) const u64 k512_arr[2] = {c.k512_lo, c.k512_hi};
    alignas(16) const u64 init_xor[2] = {as<u64>(crc ^ 0xFFFFFFFFu), 0ULL};

    const auto k128 = hn::Load(d128, k128_arr);
    const auto k512 = hn::Load(d128, k512_arr);

    auto fold128 = [&](auto acc, auto k_pair, auto next) HWY_ATTR {
        const auto lo = hn::CLMulLower(acc, k_pair);
        const auto hi = hn::CLMulUpper(acc, k_pair);
        return hn::Xor(hn::Xor(lo, hi), next);
    };

    usize off = 0u;
    auto v0 = hn::Xor(hn::BitCast(d128, hn::LoadU(du8, ptr + 0u)), hn::Load(d128, init_xor));
    auto v1 = hn::BitCast(d128, hn::LoadU(du8, ptr + 16u));
    auto v2 = hn::BitCast(d128, hn::LoadU(du8, ptr + 32u));
    auto v3 = hn::BitCast(d128, hn::LoadU(du8, ptr + 48u));
    off = 64u;

    // 8-way (128 bytes/iter) wide carryless folding for >= 128 B inputs
    if (len >= 128u) {
        alignas(16) const u64 k1024_arr[2] = {c.k1024_lo, c.k1024_hi};
        const auto k1024 = hn::Load(d128, k1024_arr);

        auto v4 = hn::BitCast(d128, hn::LoadU(du8, ptr + 64u));
        auto v5 = hn::BitCast(d128, hn::LoadU(du8, ptr + 80u));
        auto v6 = hn::BitCast(d128, hn::LoadU(du8, ptr + 96u));
        auto v7 = hn::BitCast(d128, hn::LoadU(du8, ptr + 112u));
        off = 128u;

        while (off + 128u <= len) {
            v0 = fold128(v0, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 0u)));
            v1 = fold128(v1, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 16u)));
            v2 = fold128(v2, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 32u)));
            v3 = fold128(v3, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 48u)));
            v4 = fold128(v4, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 64u)));
            v5 = fold128(v5, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 80u)));
            v6 = fold128(v6, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 96u)));
            v7 = fold128(v7, k1024, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 112u)));
            off += 128u;
        }

        // Fold 8 registers (v0..v7) down to 4 registers (v0..v3)
        v0 = fold128(v0, k512, v4);
        v1 = fold128(v1, k512, v5);
        v2 = fold128(v2, k512, v6);
        v3 = fold128(v3, k512, v7);
    }

    // 4-way (64 bytes/iter) folding
    while (off + 64u <= len) {
        v0 = fold128(v0, k512, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 0u)));
        v1 = fold128(v1, k512, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 16u)));
        v2 = fold128(v2, k512, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 32u)));
        v3 = fold128(v3, k512, hn::BitCast(d128, hn::LoadU(du8, ptr + off + 48u)));
        off += 64u;
    }

    // Fold 4 registers (v0..v3) down to 1 register (x)
    auto x = fold128(v0, k128, v1);
    x = fold128(x, k128, v2);
    x = fold128(x, k128, v3);

    // Remaining 16-byte chunks
    while (off + 16u <= len) {
        x = fold128(x, k128, hn::BitCast(d128, hn::LoadU(du8, ptr + off)));
        off += 16u;
    }

    // Final 128 -> 96 -> 64 -> 32 Barrett reduction
    alignas(16) u64 x_lanes[2];
    hn::Store(x, d128, x_lanes);

    alignas(16) u64 p96_lanes[2];
    hn::Store(hn::CLMulLower(hn::Set(d128, x_lanes[0]), hn::Set(d128, c.k128_hi)), d128, p96_lanes);
    const u64 p96_lo = p96_lanes[0] ^ x_lanes[1];
    const u64 p96_hi = p96_lanes[1];
    const u64 p96_shr32 = (p96_lo >> 32u) | (p96_hi << 32u);

    const u64 p64 = hn::GetLane(hn::CLMulLower(hn::Set(d128, p96_lo & 0xFFFFFFFFULL), hn::Set(d128, c.k64))) ^
                    p96_shr32;
    const u64 t1 = hn::GetLane(hn::CLMulLower(hn::Set(d128, p64 & 0xFFFFFFFFULL), hn::Set(d128, c.mu)));
    const u64 t2 = hn::GetLane(hn::CLMulLower(hn::Set(d128, t1 & 0xFFFFFFFFULL), hn::Set(d128, c.p_bar)));
    u32 out_crc = as<u32>((p64 ^ t2) >> 32u) ^ 0xFFFFFFFFu;

    if (off < len) {
        out_crc = scalar_fn(out_crc, data.slice(off));
    }
    return out_crc;
}

u32 Crc32UpdateHwy(u32 crc, ByteRef data) {
    return Crc32ClmulImpl(kIeeeCrc32Consts, crc, data, crc32_scalar_update);
}

u32 Crc32cUpdateHwy(u32 crc, ByteRef data) {
    return Crc32ClmulImpl(kCastagnoliCrc32cConsts, crc, data, crc32c_scalar_update);
}

#else

u32 Crc32UpdateHwy(u32 crc, ByteRef data) {
    return crc32_scalar_update(crc, data);
}

u32 Crc32cUpdateHwy(u32 crc, ByteRef data) {
    return crc32c_scalar_update(crc, data);
}

#endif

u32 Adler32UpdateHwy(u32 adler, ByteRef data) {
#if HWY_TARGET == HWY_SCALAR || HWY_TARGET == HWY_EMU128
    return adler32_scalar_update(adler, data);
#else
    const usize len = data.size();
    const hn::CappedTag<u8, 32> du8;
    const usize W = hn::Lanes(du8);
    if (W < 16u || len < W) {
        return adler32_scalar_update(adler, data);
    }

    const hn::Repartition<i8, decltype(du8)> di8;
    const hn::Repartition<i16, decltype(du8)> di16;
    const hn::Repartition<i32, decltype(du8)> di32;
    const hn::Repartition<u64, decltype(du8)> du64;

    alignas(32) i8 weight_arr[32];
    for (usize i = 0u; i < W; ++i) {
        weight_arr[i] = as<i8>(W - i);
    }
    const auto weights = hn::Load(di8, weight_arr);
    const auto ones16 = hn::Set(di16, i16{1});

    constexpr u64 kBase = 65521ULL;
    // Process up to 32 KiB per modulo reduction (well inside signed i32 pairwise sum range < 1.4e8).
    const usize max_blk = (32768u / W) * W;

    u64 s1 = as<u64>(adler & 0xFFFFu);
    u64 s2 = as<u64>((adler >> 16u) & 0xFFFFu);
    const u8* ptr = data.data();
    usize pos = 0u;

    while (len - pos >= W) {
        usize blk = len - pos;
        if (blk > max_blk) blk = max_blk;
        blk = (blk / W) * W;

        s2 += s1 * as<u64>(blk);

        auto v_s1_total = hn::Zero(du64);
        auto v_s2_carry = hn::Zero(du64);
        auto v_s2_w = hn::Zero(di32);

        const usize blk_end = pos + blk;
        // 4x unrolled inner loop (128 bytes/iter on AVX2, 64 bytes/iter on SSE/NEON)
        while (pos + 4u * W <= blk_end) {
            const auto v0 = hn::LoadU(du8, ptr + pos);
            const auto v1 = hn::LoadU(du8, ptr + pos + W);
            const auto v2 = hn::LoadU(du8, ptr + pos + 2u * W);
            const auto v3 = hn::LoadU(du8, ptr + pos + 3u * W);

            const auto sum0 = hn::SumsOf8(v0);
            const auto sum1 = hn::SumsOf8(v1);
            const auto sum2 = hn::SumsOf8(v2);
            const auto sum3 = hn::SumsOf8(v3);

            // chunks 0..3 add: 4*v_s1_total + 3*sum0 + 2*sum1 + sum2
            const auto four_s1 = hn::Add(hn::Add(v_s1_total, v_s1_total), hn::Add(v_s1_total, v_s1_total));
            const auto three_s0 = hn::Add(hn::Add(sum0, sum0), sum0);
            const auto two_s1 = hn::Add(sum1, sum1);
            v_s2_carry = hn::Add(v_s2_carry, hn::Add(hn::Add(four_s1, three_s0), hn::Add(two_s1, sum2)));
            v_s1_total = hn::Add(v_s1_total, hn::Add(hn::Add(sum0, sum1), hn::Add(sum2, sum3)));

            const auto p01 = hn::Add(hn::SatWidenMulPairwiseAdd(di16, v0, weights),
                                     hn::SatWidenMulPairwiseAdd(di16, v1, weights));
            const auto p23 = hn::Add(hn::SatWidenMulPairwiseAdd(di16, v2, weights),
                                     hn::SatWidenMulPairwiseAdd(di16, v3, weights));
            // Max lane in p01 or p23 is 2 * 16065 = 32130 <= 32767 (fits in signed i16 without overflow!)
            const auto w01 = hn::WidenMulPairwiseAdd(di32, p01, ones16);
            const auto w23 = hn::WidenMulPairwiseAdd(di32, p23, ones16);
            v_s2_w = hn::Add(v_s2_w, hn::Add(w01, w23));

            pos += 4u * W;
        }
        while (pos + W <= blk_end) {
            const auto v0 = hn::LoadU(du8, ptr + pos);
            const auto sum0 = hn::SumsOf8(v0);
            v_s2_carry = hn::Add(v_s2_carry, v_s1_total);
            v_s1_total = hn::Add(v_s1_total, sum0);
            const auto w0 = hn::WidenMulPairwiseAdd(di32, hn::SatWidenMulPairwiseAdd(di16, v0, weights), ones16);
            v_s2_w = hn::Add(v_s2_w, w0);
            pos += W;
        }

        const u64 block_s1 = hn::ReduceSum(du64, v_s1_total);
        const u64 block_carry = hn::ReduceSum(du64, v_s2_carry);
        const u64 block_weighted = as<u64>(hn::ReduceSum(di32, v_s2_w));

        s1 = (s1 + block_s1) % kBase;
        s2 = (s2 + as<u64>(W) * block_carry + block_weighted) % kBase;
    }

    if (pos < len) {
        while (pos < len) {
            s1 += ptr[pos++];
            s2 += s1;
        }
        s1 %= kBase;
        s2 %= kBase;
    }

    return as<u32>((s2 << 16u) | s1);
#endif
}

void SlideHashU16Hwy(u16* table, usize count, u16 sub_val) {
#if HWY_TARGET == HWY_SCALAR || HWY_TARGET == HWY_EMU128
    slide_hash_u16_scalar(table, count, sub_val);
#else
    const hn::ScalableTag<u16> du16;
    const usize lanes = hn::Lanes(du16);
    const auto vsub = hn::Set(du16, sub_val);
    usize i = 0u;
    for (; i + 4u * lanes <= count; i += 4u * lanes) {
        const auto a0 = hn::SaturatedSub(hn::LoadU(du16, table + i + 0u * lanes), vsub);
        const auto a1 = hn::SaturatedSub(hn::LoadU(du16, table + i + 1u * lanes), vsub);
        const auto a2 = hn::SaturatedSub(hn::LoadU(du16, table + i + 2u * lanes), vsub);
        const auto a3 = hn::SaturatedSub(hn::LoadU(du16, table + i + 3u * lanes), vsub);
        hn::StoreU(a0, du16, table + i + 0u * lanes);
        hn::StoreU(a1, du16, table + i + 1u * lanes);
        hn::StoreU(a2, du16, table + i + 2u * lanes);
        hn::StoreU(a3, du16, table + i + 3u * lanes);
    }
    for (; i + lanes <= count; i += lanes) {
        hn::StoreU(hn::SaturatedSub(hn::LoadU(du16, table + i), vsub), du16, table + i);
    }
    for (; i < count; ++i) {
        table[i] = (table[i] > sub_val) ? as<u16>(table[i] - sub_val) : u16{0u};
    }
#endif
}

} // namespace HWY_NAMESPACE
} // namespace keel::compress::detail
HWY_AFTER_NAMESPACE();

#if HWY_ONCE
#include "keel/sysinfo.h"

namespace keel::compress::detail {

HWY_EXPORT(Crc32UpdateHwy);
HWY_EXPORT(Crc32cUpdateHwy);
HWY_EXPORT(Adler32UpdateHwy);
HWY_EXPORT(SlideHashU16Hwy);

#if HWY_ARCH_X86 && (defined(__clang__) || defined(__GNUC__))
struct VpclmulConsts {
    u64 k1024_lo;
    u64 k1024_hi;
    u64 k512_lo;
    u64 k512_hi;
    u64 k128_lo;
    u64 k128_hi;
    u64 k64;
    u64 mu;
    u64 p_bar;
};

constexpr VpclmulConsts kVpclmulIeee{
    0x00000001E88EF372ULL, 0x000000014A7FE880ULL,
    0x0000000154442BD4ULL, 0x00000001C6E41596ULL,
    0x00000001751997D0ULL, 0x00000000CCAA009EULL,
    0x0000000163CD6124ULL, 0x00000001F7011641ULL,
    0x00000001DB710641ULL,
};

constexpr VpclmulConsts kVpclmulCastagnoli{
    0x000000006992CEA2ULL, 0x000000000D3B6092ULL,
    0x00000000740EEF02ULL, 0x000000009E4ADDF8ULL,
    0x00000000F20C0DFEULL, 0x000000014CD00BD6ULL,
    0x00000000DD45AAB8ULL, 0x00000000DEA713F1ULL,
    0x0000000105EC76F1ULL,
};

[[nodiscard]] inline bool query_x86_vpclmul() noexcept {
    if (!sys_cpu_features().avx2) return false;
    u32 max_leaf = 0u;
    u32 ebx0 = 0u;
    u32 ecx0 = 0u;
    u32 edx0 = 0u;
    __asm__ volatile("cpuid" : "=a"(max_leaf), "=b"(ebx0), "=c"(ecx0), "=d"(edx0) : "a"(0u), "c"(0u));
    if (max_leaf < 7u) return false;

    u32 eax1 = 0u;
    u32 ebx1 = 0u;
    u32 ecx1 = 0u;
    u32 edx1 = 0u;
    __asm__ volatile("cpuid" : "=a"(eax1), "=b"(ebx1), "=c"(ecx1), "=d"(edx1) : "a"(1u), "c"(0u));
    if ((ecx1 & (1u << 1u)) == 0u) return false; // PCLMULQDQ

    u32 eax7 = 0u;
    u32 ebx7 = 0u;
    u32 ecx7 = 0u;
    u32 edx7 = 0u;
    __asm__ volatile("cpuid" : "=a"(eax7), "=b"(ebx7), "=c"(ecx7), "=d"(edx7) : "a"(7u), "c"(0u));
    return (ecx7 & (1u << 10u)) != 0u; // VPCLMULQDQ
}

[[nodiscard]] inline bool has_avx2_vpclmul() noexcept {
    static const bool kSupported = query_x86_vpclmul();
    return kSupported;
}

__attribute__((target("avx2,vpclmulqdq,pclmul"), always_inline))
inline __m128i fold_128_pclmul(__m128i acc, __m128i k128, __m128i next) noexcept {
    return _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(acc, k128, 0x00),
                                       _mm_clmulepi64_si128(acc, k128, 0x11)), next);
}

__attribute__((target("avx2,vpclmulqdq,pclmul")))
u32 crc32_vpclmul_256(const VpclmulConsts& c, u32 crc, ByteRef data,
                      u32 (*scalar_fn)(u32, ByteRef) noexcept) noexcept {
    const u8* ptr = data.data();
    const usize len = data.size();

    const __m256i k1024 = _mm256_setr_epi64x(as<i64>(c.k1024_lo), as<i64>(c.k1024_hi),
                                             as<i64>(c.k1024_lo), as<i64>(c.k1024_hi));
    const __m256i k512 = _mm256_setr_epi64x(as<i64>(c.k512_lo), as<i64>(c.k512_hi),
                                            as<i64>(c.k512_lo), as<i64>(c.k512_hi));
    const __m256i init_xor = _mm256_setr_epi64x(as<i64>(as<u64>(crc ^ 0xFFFFFFFFu)), 0, 0, 0);

    __m256i y0 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + 0u)), init_xor);
    __m256i y1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + 32u));
    __m256i y2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + 64u));
    __m256i y3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + 96u));
    usize off = 128u;

    while (off + 128u <= len) {
        const __m256i m0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 0u));
        const __m256i m1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 32u));
        const __m256i m2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 64u));
        const __m256i m3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 96u));

        y0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y0, k1024, 0x00),
                                               _mm256_clmulepi64_epi128(y0, k1024, 0x11)), m0);
        y1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y1, k1024, 0x00),
                                               _mm256_clmulepi64_epi128(y1, k1024, 0x11)), m1);
        y2 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y2, k1024, 0x00),
                                               _mm256_clmulepi64_epi128(y2, k1024, 0x11)), m2);
        y3 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y3, k1024, 0x00),
                                               _mm256_clmulepi64_epi128(y3, k1024, 0x11)), m3);
        off += 128u;
    }

    // Fold 128B (y0..y3) -> 64B (y0, y1)
    y0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y0, k512, 0x00),
                                           _mm256_clmulepi64_epi128(y0, k512, 0x11)), y2);
    y1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y1, k512, 0x00),
                                           _mm256_clmulepi64_epi128(y1, k512, 0x11)), y3);

    if (off + 64u <= len) {
        const __m256i m0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 0u));
        const __m256i m1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + off + 32u));
        y0 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y0, k512, 0x00),
                                               _mm256_clmulepi64_epi128(y0, k512, 0x11)), m0);
        y1 = _mm256_xor_si256(_mm256_xor_si256(_mm256_clmulepi64_epi128(y1, k512, 0x00),
                                               _mm256_clmulepi64_epi128(y1, k512, 0x11)), m1);
        off += 64u;
    }

    // Fold 4x128-bit lanes down to 1x128-bit x
    const __m128i k128 = _mm_set_epi64x(as<i64>(c.k128_hi), as<i64>(c.k128_lo));
    __m128i x = _mm256_castsi256_si128(y0);
    const __m128i x1 = _mm256_extracti128_si256(y0, 1);
    const __m128i x2 = _mm256_castsi256_si128(y1);
    const __m128i x3 = _mm256_extracti128_si256(y1, 1);

    x = fold_128_pclmul(x, k128, x1);
    x = fold_128_pclmul(x, k128, x2);
    x = fold_128_pclmul(x, k128, x3);

    while (off + 16u <= len) {
        x = fold_128_pclmul(x, k128, _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr + off)));
        off += 16u;
    }

    // 128 -> 96 -> 64 -> 32 Barrett reduction
    const __m128i p96 = _mm_xor_si128(_mm_clmulepi64_si128(x, k128, 0x10), _mm_srli_si128(x, 8));
    const __m128i k64_v = _mm_set_epi64x(0, as<i64>(c.k64));
    const __m128i mask32 = _mm_setr_epi32(-1, 0, 0, 0);
    const __m128i p64 = _mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(p96, mask32), k64_v, 0x00),
                                      _mm_srli_si128(p96, 4));
    const __m128i mu_v = _mm_set_epi64x(as<i64>(c.p_bar), as<i64>(c.mu));
    const __m128i t1 = _mm_clmulepi64_si128(_mm_and_si128(p64, mask32), mu_v, 0x00);
    const __m128i t2 = _mm_clmulepi64_si128(_mm_and_si128(t1, mask32), mu_v, 0x10);
    u32 out_crc = as<u32>(as<u64>(_mm_cvtsi128_si64(_mm_xor_si128(p64, t2))) >> 32u) ^ 0xFFFFFFFFu;

    if (off < len) {
        out_crc = scalar_fn(out_crc, data.slice(off));
    }
    return out_crc;
}
#endif

u32 crc32_simd_update(u32 crc, ByteRef data) noexcept {
    if (data.size() < 64u) {
        return crc32_scalar_update(crc, data);
    }
#if HWY_ARCH_X86 && (defined(__clang__) || defined(__GNUC__))
    if (data.size() >= 128u && has_avx2_vpclmul()) {
        return crc32_vpclmul_256(kVpclmulIeee, crc, data, crc32_scalar_update);
    }
#endif
    return HWY_DYNAMIC_DISPATCH(Crc32UpdateHwy)(crc, data);
}

u32 crc32c_simd_update(u32 crc, ByteRef data) noexcept {
    if (data.size() < 64u) {
        return crc32c_scalar_update(crc, data);
    }
#if HWY_ARCH_X86 && (defined(__clang__) || defined(__GNUC__))
    if (data.size() >= 128u && has_avx2_vpclmul()) {
        return crc32_vpclmul_256(kVpclmulCastagnoli, crc, data, crc32c_scalar_update);
    }
#endif
    return HWY_DYNAMIC_DISPATCH(Crc32cUpdateHwy)(crc, data);
}

u32 adler32_simd_update(u32 adler, ByteRef data) noexcept {
    if (data.size() < 32u) {
        return adler32_scalar_update(adler, data);
    }
    return HWY_DYNAMIC_DISPATCH(Adler32UpdateHwy)(adler, data);
}

void slide_hash_u16_simd(u16* table, usize count, u16 sub_val) noexcept {
    HWY_DYNAMIC_DISPATCH(SlideHashU16Hwy)(table, count, sub_val);
}

} // namespace keel::compress::detail
#endif
