#include "keel/compress/deflate.h"

#include "compress_simd.h"
#include "keel/arena.h"
#include "keel/bits.h"
#include "keel/compress/checksum.h"
#include "keel/memory.h"

namespace keel::compress {

namespace {

// ---------------------------------------------------------------------------
// RFC 1951 static tables
// ---------------------------------------------------------------------------
constexpr i32 kExtraLengthBits[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
};

constexpr i32 kLengthBase[29] = {
    3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
    31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
};

constexpr i32 kExtraDistBits[30] = {
    0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
    6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
};

constexpr i32 kDistBase[30] = {
    1,    2,    3,    4,    5,    7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
    193,  257,  385,  513,  769,  1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
};

constexpr i32 kCodeLengthOrder[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
};

constexpr u16 bit_reverse(u16 val, i32 len) noexcept {
    u16 res = 0u;
    for (i32 i = 0; i < len; ++i) {
        res = as<u16>((res << 1u) | ((val >> i) & 1u));
    }
    return res;
}

// ---------------------------------------------------------------------------
// Fast 64-bit BitReader for Inflate (Variant-4 branchless 64-bit refill)
// ---------------------------------------------------------------------------
class BitReader {
public:
    BitReader(const u8* src, usize len) noexcept : m_data(src), m_len(len) {}

    void refill() noexcept {
        if (m_bit_count <= 56 && m_len - m_pos >= 8u) [[likely]] {
            m_bit_buf |= read_le64(m_data + m_pos) << as<u32>(m_bit_count);
            m_pos += as<usize>((63 - m_bit_count) >> 3);
            m_bit_count |= 56;
            return;
        }
        while (m_bit_count <= 56 && m_pos < m_len) {
            m_bit_buf |= as<u64>(m_data[m_pos++]) << as<u32>(m_bit_count);
            m_bit_count += 8;
        }
    }

    [[nodiscard]] bool read_bits(i32 n, u32& out) noexcept {
        KEEL_ASSERT(n >= 0 && n <= 24);
        if (m_bit_count < n) {
            refill();
            if (m_bit_count < n) [[unlikely]] {
                return false;
            }
        }
        out = (n == 0) ? 0u : as<u32>(m_bit_buf & ((u64{1u} << as<u32>(n)) - 1u));
        m_bit_buf >>= as<u32>(n);
        m_bit_count -= n;
        return true;
    }

    [[nodiscard]] u64 peek_bits() noexcept {
        if (m_bit_count < 15) refill();
        return m_bit_buf;
    }

    [[nodiscard]] i32 available_bits() const noexcept { return m_bit_count; }

    void consume_bits(i32 n) noexcept {
        m_bit_buf >>= as<u32>(n);
        m_bit_count -= n;
    }

    void align_to_byte() noexcept {
        const i32 discard = m_bit_count & 7;
        m_bit_buf >>= as<u32>(discard);
        m_bit_count -= discard;
    }

    // Rewinds unused whole bytes from the 64-bit buffer back to m_pos.
    void sync_byte_pos() noexcept {
        const i32 whole_bytes = m_bit_count / 8;
        m_pos -= as<usize>(whole_bytes);
        m_bit_buf = 0u;
        m_bit_count = 0;
    }

    [[nodiscard]] bool read_u16_le(u16& out) noexcept {
        align_to_byte();
        sync_byte_pos();
        if (m_len - m_pos < 2u) [[unlikely]] {
            return false;
        }
        out = read_le16(m_data + m_pos);
        m_pos += 2u;
        return true;
    }

    [[nodiscard]] const u8* current_ptr() const noexcept { return m_data + m_pos; }
    [[nodiscard]] const u8* end_ptr() const noexcept { return m_data + m_len; }
    [[nodiscard]] usize remaining_bytes() const noexcept { return (m_pos <= m_len) ? (m_len - m_pos) : 0u; }
    [[nodiscard]] usize consumed_bytes() const noexcept {
        return m_pos - as<usize>(m_bit_count / 8);
    }

    void skip_bytes(usize count) noexcept {
        KEEL_ASSERT(m_bit_count == 0 && count <= remaining_bytes());
        m_pos += count;
    }

    void export_raw(const u8*& ip, u64& bit_buf, i32& bit_count) const noexcept {
        ip = m_data + m_pos;
        bit_buf = m_bit_buf;
        bit_count = m_bit_count;
    }

    void import_raw(const u8* ip, u64 bit_buf, i32 bit_count) noexcept {
        m_pos = as<usize>(ip - m_data);
        m_bit_buf = (bit_count >= 64) ? bit_buf : (bit_buf & ((u64{1u} << as<u32>(bit_count)) - 1u));
        m_bit_count = bit_count;
    }

private:
    const u8* m_data = nullptr;
    usize m_len = 0u;
    usize m_pos = 0u;
    u64 m_bit_buf = 0u;
    i32 m_bit_count = 0;
};

// ---------------------------------------------------------------------------
// Fast Code-Length Huffman Decoder (7-bit flat LUT for dynamic header trees)
// ---------------------------------------------------------------------------
class CodeLenHuff {
public:
    static constexpr i32 kMaxBits = 7;
    static constexpr usize kLutSize = usize{1u} << 7u;
    static constexpr u16 kInvalid = 0xFFFFu;

    [[nodiscard]] ErrorCode build(const u8* lens, i32 count) noexcept {
        for (usize i = 0u; i < kLutSize; ++i) m_lut[i] = kInvalid;

        i32 bl_count[kMaxBits + 1] = {};
        i32 max_len = 0;
        for (i32 i = 0; i < count; ++i) {
            const i32 len = as<i32>(lens[i]);
            if (len > kMaxBits) [[unlikely]] return ErrorCode::InvalidData;
            if (len > 0) {
                ++bl_count[len];
                if (len > max_len) max_len = len;
            }
        }
        if (max_len == 0) [[unlikely]] return ErrorCode::InvalidData;

        i32 left = 1;
        for (i32 bits = 1; bits <= max_len; ++bits) {
            left = (left << 1) - bl_count[bits];
            if (left < 0) [[unlikely]] return ErrorCode::InvalidData;
        }

        u16 next_code[kMaxBits + 1] = {};
        u16 code = 0u;
        for (i32 bits = 1; bits <= max_len; ++bits) {
            code = as<u16>((code + as<u16>(bl_count[bits - 1])) << 1u);
            next_code[bits] = code;
        }

        for (i32 i = 0; i < count; ++i) {
            const i32 len = as<i32>(lens[i]);
            if (len == 0) continue;
            const u16 rev = bit_reverse(next_code[len]++, len);
            const u16 entry = as<u16>((as<u16>(i) << 8u) | as<u16>(len));
            const usize step = usize{1u} << as<u32>(len);
            for (usize idx = as<usize>(rev); idx < kLutSize; idx += step) {
                if (m_lut[idx] != kInvalid) [[unlikely]] return ErrorCode::InvalidData;
                m_lut[idx] = entry;
            }
        }
        return ErrorCode::Ok;
    }

    [[nodiscard]] ErrorCode decode(BitReader& br, i32& sym_out) const noexcept {
        const u64 bits = br.peek_bits();
        const i32 avail = br.available_bits();
        if (avail == 0) [[unlikely]] return ErrorCode::EndOfFile;

        const u16 entry = m_lut[as<usize>(bits & (kLutSize - 1u))];
        if (entry != kInvalid) [[likely]] {
            const i32 clen = as<i32>(entry & 0xFFu);
            if (clen > avail) [[unlikely]] return ErrorCode::EndOfFile;
            br.consume_bits(clen);
            sym_out = as<i32>(entry >> 8u);
            return ErrorCode::Ok;
        }
        if (avail < kMaxBits) {
            const u64 prefix = bits & ((u64{1u} << as<u32>(avail)) - 1u);
            const usize step = usize{1u} << as<u32>(avail);
            for (usize idx = as<usize>(prefix); idx < kLutSize; idx += step) {
                if (m_lut[idx] != kInvalid) return ErrorCode::EndOfFile;
            }
        }
        return ErrorCode::InvalidData;
    }

private:
    u16 m_lut[kLutSize]{};
};

// ---------------------------------------------------------------------------
// Pre-baked Single-Lookup Huffman Tables for Fast Inflate
// Unified disjoint entry encoding:
//   bits  0..4  : total_code_len (1..15) or sub_bits (1..6)
//   bits  5..8  : extra_bits (0..13)
//   bits  9..23 : literal (0..255), len_base (3..258), dist_base (1..24577), or sub_offset
//   bits 27..31 : disjoint tag:
//       kTagLitOrDist = 0x80000000u (sign bit < 0 -> fast literal in LitHuff, valid dist in DistHuff)
//       kTagLen       = 0x40000000u (match length 257..285 in LitHuff)
//       kTagSub       = 0x20000000u (subtable pointer in primary[])
//       kTagEob       = 0x10000000u (end-of-block symbol 256)
//       kTagInvalid   = 0x08000000u (reserved invalid symbol 286..287 or dist 30..31)
//       0x00000000u                 (unassigned prefix)
// ---------------------------------------------------------------------------
constexpr u32 kHuffTagFast = 0x80000000u;
constexpr u32 kHuffTagLen = 0x40000000u;
constexpr u32 kHuffTagSub = 0x20000000u;
constexpr u32 kHuffTagEob = 0x10000000u;
constexpr u32 kHuffTagInvalidSym = 0x08000000u;

template <i32 PrimaryBits, bool IsDist>
class FastInflateHuff {
public:
    static constexpr i32 kMaxBits = 15;
    static constexpr i32 kPrimaryBits = PrimaryBits;
    static constexpr usize kPrimarySize = usize{1u} << as<u32>(PrimaryBits);
    static constexpr u64 kPrimaryMask = kPrimarySize - 1u;

    explicit FastInflateHuff(Arena& scratch) : m_sub(scratch, 256u) {}

    [[nodiscard]] static constexpr u32 make_leaf_entry(i32 sym, i32 total_len) noexcept {
        if constexpr (!IsDist) {
            if (sym < 256) {
                // Fast literal layout (bit 31 = 1):
                //   bits  0..4  : total_bits (len1, or len1+len2 for merged double-literal)
                //   bits  5..6  : num_lits (1 or 2)
                //   bits  8..15 : lit1
                //   bits 16..23 : lit2 (when num_lits == 2)
                //   bits 24..27 : single-symbol len1 (1..15, used by exact tail decoder)
                return kHuffTagFast |
                       ((as<u32>(total_len) & 0x0Fu) << 24u) |
                       (as<u32>(sym) << 8u) |
                       (1u << 5u) |
                       as<u32>(total_len);
            }
            if (sym == 256) {
                return kHuffTagEob | as<u32>(total_len);
            }
            if (sym <= 285) {
                const i32 lidx = sym - 257;
                return kHuffTagLen |
                       (as<u32>(kLengthBase[lidx]) << 9u) |
                       (as<u32>(kExtraLengthBits[lidx]) << 5u) |
                       as<u32>(total_len);
            }
            return kHuffTagInvalidSym | as<u32>(total_len);
        } else {
            if (sym < 30) {
                return kHuffTagFast |
                       (as<u32>(kDistBase[sym]) << 9u) |
                       (as<u32>(kExtraDistBits[sym]) << 5u) |
                       as<u32>(total_len);
            }
            return kHuffTagInvalidSym | as<u32>(total_len);
        }
    }

    static constexpr void populate_double_literals(u32 (&primary)[kPrimarySize]) noexcept {
        if constexpr (!IsDist) {
            for (usize idx = 0u; idx < kPrimarySize; ++idx) {
                const u32 e1 = primary[idx];
                if (as<i32>(e1) < 0) {
                    const u32 len1 = (e1 >> 24u) & 0x0Fu;
                    if (len1 > 0u && len1 < as<u32>(kPrimaryBits)) {
                        const u32 e2 = primary[idx >> len1];
                        if (as<i32>(e2) < 0) {
                            const u32 len2 = (e2 >> 24u) & 0x0Fu;
                            if (len2 > 0u && len1 + len2 <= as<u32>(kPrimaryBits)) {
                                const u32 lit1 = (e1 >> 8u) & 0xFFu;
                                const u32 lit2 = (e2 >> 8u) & 0xFFu;
                                primary[idx] = kHuffTagFast |
                                               (len1 << 24u) |
                                               (lit2 << 16u) |
                                               (lit1 << 8u) |
                                               (2u << 5u) |
                                               (len1 + len2);
                            }
                        }
                    }
                }
            }
        }
    }

    void init_fixed() noexcept {
        m_sub.clear();
        m_empty = false;
        if constexpr (!IsDist) {
            static const auto kFixedLit = []() {
                struct FixedLitPrimary {
                    u32 primary[kPrimarySize]{};
                } tbl{};
                u8 lens[288]{};
                for (i32 i = 0; i <= 143; ++i) lens[i] = 8u;
                for (i32 i = 144; i <= 255; ++i) lens[i] = 9u;
                for (i32 i = 256; i <= 279; ++i) lens[i] = 7u;
                for (i32 i = 280; i <= 287; ++i) lens[i] = 8u;

                i32 bl_count[16] = {};
                for (i32 i = 0; i < 288; ++i) ++bl_count[lens[i]];
                u16 next_code[16] = {};
                u16 code = 0u;
                for (i32 bits = 1; bits <= 9; ++bits) {
                    code = as<u16>((code + as<u16>(bl_count[bits - 1])) << 1u);
                    next_code[bits] = code;
                }
                for (i32 i = 0; i < 288; ++i) {
                    const i32 len = as<i32>(lens[i]);
                    const u16 rev = bit_reverse(next_code[len]++, len);
                    const u32 entry = make_leaf_entry(i, len);
                    const usize step = usize{1u} << as<u32>(len);
                    for (usize idx = as<usize>(rev); idx < kPrimarySize; idx += step) {
                        tbl.primary[idx] = entry;
                    }
                }
                populate_double_literals(tbl.primary);
                return tbl;
            }();
            mem_copy(m_primary, kFixedLit.primary, sizeof(m_primary));
        } else {
            static const auto kFixedDist = []() {
                struct FixedDistPrimary {
                    u32 primary[kPrimarySize]{};
                } tbl{};
                for (i32 i = 0; i < 32; ++i) {
                    const u16 rev = bit_reverse(as<u16>(i), 5);
                    const u32 entry = make_leaf_entry(i, 5);
                    for (usize idx = as<usize>(rev); idx < kPrimarySize; idx += 32u) {
                        tbl.primary[idx] = entry;
                    }
                }
                return tbl;
            }();
            mem_copy(m_primary, kFixedDist.primary, sizeof(m_primary));
        }
    }

    [[nodiscard]] ErrorCode build(const u8* lens, i32 count, bool allow_empty = false) {
        mem_zero(m_primary, sizeof(m_primary));
        m_sub.clear();
        m_empty = false;

        i32 bl_count[kMaxBits + 1] = {};
        i32 max_len = 0;
        for (i32 i = 0; i < count; ++i) {
            const i32 len = as<i32>(lens[i]);
            if (len > kMaxBits) [[unlikely]] return ErrorCode::InvalidData;
            if (len > 0) {
                ++bl_count[len];
                if (len > max_len) max_len = len;
            }
        }
        if (max_len == 0) {
            m_empty = true;
            return allow_empty ? ErrorCode::Ok : ErrorCode::InvalidData;
        }

        i32 left = 1;
        for (i32 bits = 1; bits <= max_len; ++bits) {
            left = (left << 1) - bl_count[bits];
            if (left < 0) [[unlikely]] return ErrorCode::InvalidData;
        }

        u16 next_code[kMaxBits + 1] = {};
        u16 code = 0u;
        for (i32 bits = 1; bits <= max_len; ++bits) {
            code = as<u16>((code + as<u16>(bl_count[bits - 1])) << 1u);
            next_code[bits] = code;
        }

        u16 sym_codes[320] = {};
        u8 sub_max_bits[kPrimarySize] = {};
        bool has_sub = false;
        for (i32 i = 0; i < count; ++i) {
            const i32 len = as<i32>(lens[i]);
            if (len == 0) continue;
            const u16 rev = bit_reverse(next_code[len]++, len);
            sym_codes[i] = rev;
            if (len > kPrimaryBits) {
                has_sub = true;
                const usize prefix = as<usize>(rev & kPrimaryMask);
                const u8 extra = as<u8>(len - kPrimaryBits);
                if (extra > sub_max_bits[prefix]) sub_max_bits[prefix] = extra;
            }
        }

        if (has_sub) {
            for (usize p = 0u; p < kPrimarySize; ++p) {
                if (sub_max_bits[p] > 0u) {
                    const usize sub_off = m_sub.size();
                    const usize sub_sz = usize{1u} << as<u32>(sub_max_bits[p]);
                    for (usize k = 0u; k < sub_sz; ++k) m_sub.push_back(0u);
                    m_primary[p] = kHuffTagSub | (as<u32>(sub_off) << 9u) | as<u32>(sub_max_bits[p]);
                }
            }
        }

        for (i32 i = 0; i < count; ++i) {
            const i32 len = as<i32>(lens[i]);
            if (len == 0) continue;
            const u16 rev = sym_codes[i];
            const u32 leaf = make_leaf_entry(i, len);
            if (len <= kPrimaryBits) {
                const usize step = usize{1u} << as<u32>(len);
                for (usize idx = as<usize>(rev); idx < kPrimarySize; idx += step) {
                    if (m_primary[idx] != 0u) [[unlikely]] return ErrorCode::InvalidData;
                    m_primary[idx] = leaf;
                }
            } else {
                const usize prefix = as<usize>(rev & kPrimaryMask);
                const u32 pentry = m_primary[prefix];
                const usize sub_off = as<usize>((pentry >> 9u) & 0x7FFFu);
                const u32 sub_bits = pentry & 0x1Fu;
                const usize sub_sz = usize{1u} << sub_bits;
                const u32 extra = as<u32>(len - kPrimaryBits);
                const usize step = usize{1u} << extra;
                for (usize idx = as<usize>(rev >> as<u32>(kPrimaryBits)); idx < sub_sz; idx += step) {
                    if (m_sub[sub_off + idx] != 0u) [[unlikely]] return ErrorCode::InvalidData;
                    m_sub[sub_off + idx] = leaf;
                }
            }
        }
        populate_double_literals(m_primary);
        return ErrorCode::Ok;
    }

    // Boundary-safe exact single-symbol leaf lookup for the tail loop.
    [[nodiscard]] ErrorCode decode_leaf_safe(BitReader& br, u32& leaf_out) const noexcept {
        if (m_empty) [[unlikely]] return ErrorCode::InvalidData;
        const u64 bits = br.peek_bits();
        const i32 avail = br.available_bits();
        if (avail == 0) [[unlikely]] return ErrorCode::EndOfFile;

        u32 entry = m_primary[as<usize>(bits & kPrimaryMask)];
        if ((entry & kHuffTagSub) != 0u) {
            if (avail <= kPrimaryBits) [[unlikely]] return ErrorCode::EndOfFile;
            const usize sub_off = as<usize>((entry >> 9u) & 0x7FFFu);
            const i32 sub_bits = as<i32>(entry & 0x1Fu);
            const u64 sub_val = (bits >> as<u32>(kPrimaryBits)) & ((u64{1u} << as<u32>(sub_bits)) - 1u);
            const u32 sentry = m_sub[sub_off + as<usize>(sub_val)];
            if (sentry == 0u) [[unlikely]] {
                const i32 rem_avail = avail - kPrimaryBits;
                if (rem_avail < sub_bits) {
                    const u64 rmask = (u64{1u} << as<u32>(rem_avail)) - 1u;
                    const usize sub_sz = usize{1u} << as<u32>(sub_bits);
                    const usize step = usize{1u} << as<u32>(rem_avail);
                    for (usize idx = as<usize>(sub_val & rmask); idx < sub_sz; idx += step) {
                        if (m_sub[sub_off + idx] != 0u) return ErrorCode::EndOfFile;
                    }
                }
                return ErrorCode::InvalidData;
            }
            entry = sentry;
        } else if (entry == 0u) [[unlikely]] {
            if (avail < kPrimaryBits) {
                const u64 prefix = bits & ((u64{1u} << as<u32>(avail)) - 1u);
                const usize step = usize{1u} << as<u32>(avail);
                for (usize idx = as<usize>(prefix); idx < kPrimarySize; idx += step) {
                    if (m_primary[idx] != 0u) return ErrorCode::EndOfFile;
                }
            }
            return ErrorCode::InvalidData;
        }

        i32 total_len = as<i32>(entry & 0x1Fu);
        if constexpr (!IsDist) {
            if (as<i32>(entry) < 0) {
                const i32 single_len = as<i32>((entry >> 24u) & 0x0Fu);
                if (single_len > 0) total_len = single_len;
            }
        }
        if (total_len > avail) [[unlikely]] return ErrorCode::EndOfFile;
        if ((entry & 0xF8000000u) == kHuffTagInvalidSym) [[unlikely]] return ErrorCode::InvalidData;
        br.consume_bits(total_len);
        leaf_out = entry;
        return ErrorCode::Ok;
    }

    [[nodiscard]] const u32* primary_data() const noexcept { return m_primary; }
    [[nodiscard]] const u32* sub_data() const noexcept { return m_sub.data(); }
    [[nodiscard]] bool is_empty() const noexcept { return m_empty; }

private:
    u32 m_primary[kPrimarySize]{};
    ArenaArray<u32> m_sub;
    bool m_empty = true;
};

using FastLitHuff = FastInflateHuff<11, false>;
using FastDistHuff = FastInflateHuff<9, true>;

// Unified fast raw-pointer / dynamically-growing Inflate engine.
// When `grow_arr == nullptr`, decodes strictly within `dst_buf[0 .. dst_cap)` with zero heap allocations.
// When `grow_arr != nullptr`, grows `grow_arr` geometrically up to `max_output_bytes` if needed.
[[nodiscard]] ErrorCode inflate_raw_core(ByteRef src,
                                         u8*& dst_buf,
                                         usize& dst_cap,
                                         Array<u8>* grow_arr,
                                         usize max_output_bytes,
                                         usize& wp,
                                         usize* out_consumed,
                                         Allocator* scratch_fallback) {
    ArenaTemp scratch = get_scratch(scratch_fallback);
    FastLitHuff lit_tree(scratch.arena());
    FastDistHuff dist_tree(scratch.arena());
    CodeLenHuff cl_tree{};

    auto ensure_out_room = [&](usize add_bytes) -> ErrorCode {
        if (max_output_bytes > 0u && (add_bytes > max_output_bytes || wp > max_output_bytes - add_bytes)) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        const usize needed = wp + add_bytes;
        if (needed <= dst_cap) [[likely]] {
            return ErrorCode::Ok;
        }
        if (grow_arr == nullptr) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        usize new_cap = (dst_cap == 0u) ? 4096u : dst_cap;
        while (new_cap < needed) {
            if (new_cap > Limits<usize>::kMax / 2u) {
                new_cap = needed;
                break;
            }
            new_cap *= 2u;
        }
        // Leave 296B slack where allowed so fast wildcard inner loop runs to the end of the block
        const usize slack_cap = (new_cap <= Limits<usize>::kMax - 296u) ? (new_cap + 296u) : new_cap;
        if (max_output_bytes > 0u && new_cap > max_output_bytes) {
            new_cap = max_output_bytes;
        } else if (max_output_bytes == 0u || slack_cap <= max_output_bytes) {
            new_cap = slack_cap;
        }
        grow_arr->resize(new_cap);
        dst_buf = grow_arr->data();
        dst_cap = grow_arr->size();
        return ErrorCode::Ok;
    };

    BitReader br(src.data(), src.size());
    bool bfinal = false;

    while (!bfinal) {
        u32 hdr_bits = 0u;
        if (!br.read_bits(3, hdr_bits)) [[unlikely]] {
            return ErrorCode::EndOfFile;
        }
        bfinal = (hdr_bits & 1u) != 0u;
        const u32 btype = hdr_bits >> 1u;

        if (btype == 0u) {
            u16 blen = 0u;
            u16 nlen = 0u;
            if (!br.read_u16_le(blen) || !br.read_u16_le(nlen)) [[unlikely]] {
                return ErrorCode::EndOfFile;
            }
            if (as<u16>(blen ^ 0xFFFFu) != nlen) [[unlikely]] {
                return ErrorCode::InvalidData;
            }
            if (br.remaining_bytes() < blen) [[unlikely]] {
                return ErrorCode::EndOfFile;
            }
            if (blen > 0u) {
                const ErrorCode rc = ensure_out_room(blen);
                if (rc != ErrorCode::Ok) [[unlikely]] return rc;
                mem_copy(dst_buf + wp, br.current_ptr(), blen);
                wp += blen;
                br.skip_bytes(blen);
            }
        } else if (btype == 1u || btype == 2u) {
            if (btype == 1u) {
                lit_tree.init_fixed();
                dist_tree.init_fixed();
            } else {
                u32 hdr14 = 0u;
                if (!br.read_bits(14, hdr14)) [[unlikely]] {
                    return ErrorCode::EndOfFile;
                }
                const i32 hlit = as<i32>(hdr14 & 0x1Fu) + 257;
                const i32 hdist = as<i32>((hdr14 >> 5u) & 0x1Fu) + 1;
                const i32 hclen = as<i32>((hdr14 >> 10u) & 0x0Fu) + 4;
                if (hlit > 286 || hdist > 30) [[unlikely]] {
                    return ErrorCode::InvalidData;
                }

                u8 cl_code_lens[19] = {};
                for (i32 i = 0; i < hclen; ++i) {
                    u32 cl_val = 0u;
                    if (!br.read_bits(3, cl_val)) [[unlikely]] {
                        return ErrorCode::EndOfFile;
                    }
                    cl_code_lens[kCodeLengthOrder[i]] = as<u8>(cl_val);
                }

                const ErrorCode cl_ec = cl_tree.build(cl_code_lens, 19);
                if (cl_ec != ErrorCode::Ok) [[unlikely]] return cl_ec;

                const i32 total_codes = hlit + hdist;
                u8 all_lens[320] = {};
                i32 idx = 0;
                while (idx < total_codes) {
                    i32 sym = 0;
                    const ErrorCode dec_ec = cl_tree.decode(br, sym);
                    if (dec_ec != ErrorCode::Ok) [[unlikely]] return dec_ec;

                    if (sym < 16) {
                        all_lens[idx++] = as<u8>(sym);
                    } else if (sym == 16) {
                        if (idx == 0) [[unlikely]] return ErrorCode::InvalidData;
                        u32 rep_extra = 0u;
                        if (!br.read_bits(2, rep_extra)) [[unlikely]] return ErrorCode::EndOfFile;
                        const i32 rep = as<i32>(rep_extra) + 3;
                        if (idx + rep > total_codes) [[unlikely]] return ErrorCode::InvalidData;
                        const u8 prev = all_lens[idx - 1];
                        for (i32 r = 0; r < rep; ++r) all_lens[idx++] = prev;
                    } else if (sym == 17 || sym == 18) {
                        u32 rep_extra = 0u;
                        const i32 extra_bits = (sym == 17) ? 3 : 7;
                        const i32 base_rep = (sym == 17) ? 3 : 11;
                        if (!br.read_bits(extra_bits, rep_extra)) [[unlikely]] return ErrorCode::EndOfFile;
                        const i32 rep = as<i32>(rep_extra) + base_rep;
                        if (idx + rep > total_codes) [[unlikely]] return ErrorCode::InvalidData;
                        for (i32 r = 0; r < rep; ++r) all_lens[idx++] = 0u;
                    } else {
                        return ErrorCode::InvalidData;
                    }
                }

                if (all_lens[256] == 0u) [[unlikely]] return ErrorCode::InvalidData;

                const ErrorCode lit_ec = lit_tree.build(all_lens, hlit);
                if (lit_ec != ErrorCode::Ok) [[unlikely]] return lit_ec;
                const ErrorCode dist_ec = dist_tree.build(all_lens + hlit, hdist, true);
                if (dist_ec != ErrorCode::Ok) [[unlikely]] return dist_ec;
            }

            const u32* const lit_primary = lit_tree.primary_data();
            const u32* const lit_sub = lit_tree.sub_data();
            const u32* const dist_primary = dist_tree.primary_data();
            const u32* const dist_sub = dist_tree.sub_data();
            const bool dist_empty = dist_tree.is_empty();
            const u8* const ip_end = br.end_ptr();

            while (true) {
                // Fast register-resident inner loop when >= 24 input bytes and >= 292 output bytes remain!
                const usize out_limit = (max_output_bytes > 0u)
                    ? keel::min<usize>(dst_cap, max_output_bytes)
                    : dst_cap;

                if (br.remaining_bytes() >= 24u && out_limit - wp >= 292u) [[likely]] {
                    const u8* ip = nullptr;
                    u64 bit_buf = 0u;
                    i32 bit_count = 0;
                    br.export_raw(ip, bit_buf, bit_count);

                    u8* const out_base = dst_buf;
                    u8* op = out_base + wp;
                    u8* const op_fast_limit = out_base + out_limit - 292u;
                    const u8* const ip_fast_limit = ip_end - 24u;
                    bool hit_eob = false;

                    while (ip <= ip_fast_limit && op <= op_fast_limit) {
                        // Unconditional branchless Variant-4 64-bit refill (`bit_count` is always 0..63 -> becomes 56..63)
                        bit_buf |= read_le64(ip) << as<u32>(bit_count);
                        ip += as<usize>((63 - bit_count) >> 3);
                        bit_count |= 56;

                        u32 entry = lit_primary[as<usize>(bit_buf & FastLitHuff::kPrimaryMask)];
                        if (as<i32>(entry) < 0) [[likely]] {
                            // Fast primary literal(s) #1 (writes 1 or 2 literals in a single branchless store!)
                            write_le16(op, as<u16>(entry >> 8u));
                            op += (entry >> 5u) & 3u;
                            const u32 c1 = entry & 0x1Fu;
                            bit_buf >>= c1;
                            bit_count -= as<i32>(c1);

                            entry = lit_primary[as<usize>(bit_buf & FastLitHuff::kPrimaryMask)];
                            if (as<i32>(entry) < 0) [[likely]] {
                                // Fast primary literal(s) #2 (up to 4 literals emitted per loop turn!)
                                write_le16(op, as<u16>(entry >> 8u));
                                op += (entry >> 5u) & 3u;
                                const u32 c2 = entry & 0x1Fu;
                                bit_buf >>= c2;
                                bit_count -= as<i32>(c2);
                                continue;
                            }

                            // Next token is a match / subtable / EOB — refill back to 56..63 bits and fall right through!
                            bit_buf |= read_le64(ip) << as<u32>(bit_count);
                            ip += as<usize>((63 - bit_count) >> 3);
                            bit_count |= 56;
                        }

                        // Resolve rare (>11-bit) subtable entry
                        if ((entry & kHuffTagSub) != 0u) [[unlikely]] {
                            const u32 sb = entry & 0x1Fu;
                            const usize soff = as<usize>((entry >> 9u) & 0x7FFFu);
                            entry = lit_sub[soff + as<usize>((bit_buf >> FastLitHuff::kPrimaryBits) &
                                                             ((u64{1u} << sb) - 1u))];
                            if (as<i32>(entry) < 0) {
                                *op++ = as<u8>((entry >> 8u) & 0xFFu);
                                const u32 cl = entry & 0x1Fu;
                                bit_buf >>= cl;
                                bit_count -= as<i32>(cl);
                                continue;
                            }
                        }

                        if ((entry & kHuffTagLen) != 0u) [[likely]] {
                            const u32 lclen = entry & 0x1Fu;
                            const u32 lebits = (entry >> 5u) & 0x0Fu;
                            const usize length = as<usize>((entry >> 9u) & 0x7FFFu) +
                                                 as<usize>((bit_buf >> lclen) & ((u64{1u} << lebits) - 1u));
                            const u32 total_lbits = lclen + lebits;
                            bit_buf >>= total_lbits;
                            bit_count -= as<i32>(total_lbits);

                            if (dist_empty) [[unlikely]] return ErrorCode::InvalidData;
                            u32 dentry = dist_primary[as<usize>(bit_buf & FastDistHuff::kPrimaryMask)];
                            if ((dentry & kHuffTagSub) != 0u) [[unlikely]] {
                                const u32 dsb = dentry & 0x1Fu;
                                const usize dsoff = as<usize>((dentry >> 9u) & 0x7FFFu);
                                dentry = dist_sub[dsoff + as<usize>((bit_buf >> FastDistHuff::kPrimaryBits) &
                                                                    ((u64{1u} << dsb) - 1u))];
                            }
                            if (as<i32>(dentry) >= 0) [[unlikely]] {
                                return ErrorCode::InvalidData;
                            }

                            const u32 dclen = dentry & 0x1Fu;
                            const u32 debits = (dentry >> 5u) & 0x0Fu;
                            const usize dist = as<usize>((dentry >> 9u) & 0x7FFFu) +
                                               as<usize>((bit_buf >> dclen) & ((u64{1u} << debits) - 1u));
                            const u32 total_dbits = dclen + debits;
                            bit_buf >>= total_dbits;
                            bit_count -= as<i32>(total_dbits);

                            if (dist > as<usize>(op - out_base)) [[unlikely]] {
                                return ErrorCode::InvalidData;
                            }

                            if (dist >= 16u) [[likely]] {
                                const u8* const msrc = op - dist;
                                mem_copy(op, msrc, 16u);
                                if (length > 16u) {
                                    if (dist >= 32u && length <= 32u) [[likely]] {
                                        mem_copy(op + 16u, msrc + 16u, 16u);
                                    } else if (dist >= 64u && length <= 64u) [[likely]] {
                                        mem_copy(op + 16u, msrc + 16u, 16u);
                                        mem_copy(op + 32u, msrc + 32u, 32u);
                                    } else {
                                        detail::copy_lz_match_exact(op, dist, length);
                                    }
                                }
                            } else {
                                detail::copy_lz_match_wild16(op, dist, length);
                            }
                            op += length;
                            continue;
                        }

                        if ((entry & kHuffTagEob) != 0u) {
                            const u32 cl = entry & 0x1Fu;
                            bit_buf >>= cl;
                            bit_count -= as<i32>(cl);
                            hit_eob = true;
                            break;
                        }

                        return ErrorCode::InvalidData;
                    }

                    wp = as<usize>(op - out_base);
                    br.import_raw(ip, bit_buf, bit_count);
                    if (hit_eob) break;

                    // If we stopped only because growable output buffer ran low, expand and re-enter fast loop!
                    if (grow_arr != nullptr && br.remaining_bytes() >= 24u && out_limit - wp < 292u) {
                        if (max_output_bytes == 0u || wp + 292u <= max_output_bytes) {
                            const ErrorCode grow_ec = ensure_out_room(292u);
                            if (grow_ec == ErrorCode::Ok) continue;
                        }
                    }
                }

                // Boundary-exact tail decode step
                u32 leaf = 0u;
                const ErrorCode sym_ec = lit_tree.decode_leaf_safe(br, leaf);
                if (sym_ec != ErrorCode::Ok) [[unlikely]] return sym_ec;

                if (as<i32>(leaf) < 0) [[likely]] {
                    const ErrorCode rc = ensure_out_room(1u);
                    if (rc != ErrorCode::Ok) [[unlikely]] return rc;
                    dst_buf[wp++] = as<u8>((leaf >> 8u) & 0xFFu);
                } else if ((leaf & kHuffTagEob) != 0u) {
                    break;
                } else if ((leaf & kHuffTagLen) != 0u) {
                    usize length = as<usize>((leaf >> 9u) & 0x7FFFu);
                    const i32 extra_bits = as<i32>((leaf >> 5u) & 0x0Fu);
                    if (extra_bits > 0) {
                        u32 extra_val = 0u;
                        if (!br.read_bits(extra_bits, extra_val)) [[unlikely]] return ErrorCode::EndOfFile;
                        length += as<usize>(extra_val);
                    }

                    u32 dleaf = 0u;
                    const ErrorCode dist_ec = dist_tree.decode_leaf_safe(br, dleaf);
                    if (dist_ec != ErrorCode::Ok) [[unlikely]] return dist_ec;

                    usize dist = as<usize>((dleaf >> 9u) & 0x7FFFu);
                    const i32 extra_dist_bits = as<i32>((dleaf >> 5u) & 0x0Fu);
                    if (extra_dist_bits > 0) {
                        u32 extra_val = 0u;
                        if (!br.read_bits(extra_dist_bits, extra_val)) [[unlikely]] return ErrorCode::EndOfFile;
                        dist += as<usize>(extra_val);
                    }

                    if (dist > wp) [[unlikely]] return ErrorCode::InvalidData;
                    const ErrorCode rc = ensure_out_room(length);
                    if (rc != ErrorCode::Ok) [[unlikely]] return rc;
                    detail::copy_lz_match_exact(dst_buf + wp, dist, length);
                    wp += length;
                } else {
                    return ErrorCode::InvalidData;
                }
            }
        } else {
            return ErrorCode::InvalidData;
        }
    }

    if (out_consumed) {
        *out_consumed = br.consumed_bytes();
    }
    return ErrorCode::Ok;
}

[[nodiscard]] Result<Array<u8>> inflate_raw_impl(ByteRef src, const InflateOptions& opts,
                                                 Allocator* alloc, usize* out_consumed) {
    Allocator* dst_alloc = alloc ? alloc : default_allocator();
    Array<u8> out(dst_alloc);

    if (!src.empty()) {
        constexpr usize kMaxInitial = 16ULL * 1024u * 1024u;
        usize init_cap = 0u;
        if (opts.expected_size_hint > 0u) {
            const usize with_slack = (opts.expected_size_hint <= Limits<usize>::kMax - 296u)
                ? (opts.expected_size_hint + 296u)
                : opts.expected_size_hint;
            init_cap = keel::min(with_slack, kMaxInitial + 296u);
        } else {
            init_cap = keel::clamp<usize>(src.size() * 4u, 304u, 65536u);
        }
        if (opts.max_output_bytes > 0u && init_cap > opts.max_output_bytes) {
            init_cap = opts.max_output_bytes;
        }
        if (init_cap > 0u) {
            out.resize(init_cap);
        }
    }

    u8* dst_buf = out.data();
    usize dst_cap = out.size();
    usize wp = 0u;
    const ErrorCode ec = inflate_raw_core(src, dst_buf, dst_cap, &out, opts.max_output_bytes,
                                          wp, out_consumed, dst_alloc);
    if (ec != ErrorCode::Ok) [[unlikely]] {
        return ec;
    }
    out.resize(wp);
    return out;
}

// ---------------------------------------------------------------------------
// Deflate 64-bit BitWriter + Fixed & Dynamic Huffman Encoder
// ---------------------------------------------------------------------------
struct HuffCode {
    u16 bits = 0u;
    u8 len = 0u;
};

struct Token {
    u16 lit_or_len; // 0..255 literal when dist==0; 3..258 length when dist>0
    u16 dist;       // 0 for literal, 1..32768 for match
};

class BitWriter {
public:
    BitWriter(Array<u8>& dst, u64& bit_buf, i32& bit_count) noexcept
        : m_bytes(dst), m_bit_buf(bit_buf), m_bit_count(bit_count) {}

    void write_bits(u32 val, i32 n) {
        KEEL_ASSERT(n >= 0 && n <= 32);
        m_bit_buf |= (as<u64>(val) << as<u32>(m_bit_count));
        m_bit_count += n;
        if (m_bit_count >= 32) {
            u8 tmp[4];
            write_le32(tmp, as<u32>(m_bit_buf));
            m_bytes.append(ByteRef(tmp, 4u));
            m_bit_buf >>= 32u;
            m_bit_count -= 32;
        }
    }

    void align_to_byte() {
        while (m_bit_count >= 8) {
            m_bytes.push_back(as<u8>(m_bit_buf & 0xFFu));
            m_bit_buf >>= 8u;
            m_bit_count -= 8;
        }
        if (m_bit_count > 0) {
            m_bytes.push_back(as<u8>(m_bit_buf & 0xFFu));
            m_bit_buf = 0u;
            m_bit_count = 0;
        }
    }

    void write_bytes(const u8* data, usize len) {
        align_to_byte();
        if (len > 0u) {
            m_bytes.append(ByteRef(data, len));
        }
    }

    // Reserves exact block capacity once and emits all tokens via register-resident 64-bit buffer + 32-bit stores.
    template <typename DistCodeFn>
    void emit_tokens_fast(const Token* tokens, usize num_tokens,
                          const HuffCode* lit_codes,
                          DistCodeFn&& get_dist_code,
                          u64 approx_payload_bits,
                          const u8* len_idx_lut,
                          const u8* dist_small_lut) {
        const usize old_size = m_bytes.size();
        const usize add_bytes = as<usize>((as<u64>(m_bit_count) + approx_payload_bits + 128ULL) >> 3u);
        m_bytes.resize(old_size + add_bytes);

        u8* op = m_bytes.data() + old_size;
        u64 bit_buf = m_bit_buf;
        i32 bit_count = m_bit_count;

        auto find_didx = [&](u16 dist) noexcept -> i32 {
            if (dist <= 512u) return as<i32>(dist_small_lut[dist]);
            i32 idx = 16;
            for (i32 i = 17; i < 30; ++i) {
                if (as<u16>(kDistBase[i]) <= dist) idx = i;
                else break;
            }
            return idx;
        };

        for (usize t = 0u; t < num_tokens; ++t) {
            const Token tok = tokens[t];
            if (tok.dist == 0u) [[likely]] {
                const HuffCode lc = lit_codes[tok.lit_or_len];
                bit_buf |= as<u64>(lc.bits) << as<u32>(bit_count);
                bit_count += as<i32>(lc.len);
                if (bit_count >= 32) {
                    write_le32(op, as<u32>(bit_buf));
                    op += 4u;
                    bit_buf >>= 32u;
                    bit_count -= 32;
                }
            } else {
                const i32 lidx = as<i32>(len_idx_lut[tok.lit_or_len]);
                const HuffCode lc = lit_codes[257 + lidx];
                const i32 el = kExtraLengthBits[lidx];
                const u64 lword = as<u64>(lc.bits) |
                                  (as<u64>(tok.lit_or_len - as<u16>(kLengthBase[lidx])) << as<u32>(lc.len));
                bit_buf |= lword << as<u32>(bit_count);
                bit_count += as<i32>(lc.len) + el;
                if (bit_count >= 32) {
                    write_le32(op, as<u32>(bit_buf));
                    op += 4u;
                    bit_buf >>= 32u;
                    bit_count -= 32;
                }

                const i32 didx = find_didx(tok.dist);
                const HuffCode dc = get_dist_code(didx);
                const i32 ed = kExtraDistBits[didx];
                const u64 dword = as<u64>(dc.bits) |
                                  (as<u64>(tok.dist - as<u16>(kDistBase[didx])) << as<u32>(dc.len));
                bit_buf |= dword << as<u32>(bit_count);
                bit_count += as<i32>(dc.len) + ed;
                if (bit_count >= 32) {
                    write_le32(op, as<u32>(bit_buf));
                    op += 4u;
                    bit_buf >>= 32u;
                    bit_count -= 32;
                }
            }
        }

        const HuffCode eob = lit_codes[256];
        bit_buf |= as<u64>(eob.bits) << as<u32>(bit_count);
        bit_count += as<i32>(eob.len);
        if (bit_count >= 32) {
            write_le32(op, as<u32>(bit_buf));
            op += 4u;
            bit_buf >>= 32u;
            bit_count -= 32;
        }

        m_bit_buf = bit_buf;
        m_bit_count = bit_count;
        m_bytes.resize(as<usize>(op - m_bytes.data()));
    }

    [[nodiscard]] i32 pending_bits() const noexcept { return m_bit_count; }

private:
    Array<u8>& m_bytes;
    u64& m_bit_buf;
    i32& m_bit_count;
};

struct FixedLitTable {
    HuffCode codes[288]{};
    u8 dist_codes[30]{};
};

consteval FixedLitTable make_fixed_lit_table() noexcept {
    FixedLitTable tbl{};
    for (i32 sym = 0; sym < 288; ++sym) {
        if (sym <= 143) {
            tbl.codes[sym] = {bit_reverse(as<u16>(0x30 + sym), 8), 8u};
        } else if (sym <= 255) {
            tbl.codes[sym] = {bit_reverse(as<u16>(0x190 + (sym - 144)), 9), 9u};
        } else if (sym <= 279) {
            tbl.codes[sym] = {bit_reverse(as<u16>(sym - 256), 7), 7u};
        } else {
            tbl.codes[sym] = {bit_reverse(as<u16>(0xC0 + (sym - 280)), 8), 8u};
        }
    }
    for (i32 d = 0; d < 30; ++d) {
        tbl.dist_codes[d] = as<u8>(bit_reverse(as<u16>(d), 5));
    }
    return tbl;
}

constexpr FixedLitTable kFixedLitTable = make_fixed_lit_table();

// Fast O(1) lookup tables for length (3..258) -> len_idx (0..28) and small distances
struct LenDistLut {
    u8 len_idx[259]{};
    u8 dist_small[513]{};
};

consteval LenDistLut make_len_dist_lut() noexcept {
    LenDistLut lut{};
    for (i32 l = 3; l <= 258; ++l) {
        i32 idx = 0;
        for (i32 i = 0; i < 29; ++i) {
            if (kLengthBase[i] <= l) idx = i;
            else break;
        }
        lut.len_idx[l] = as<u8>(idx);
    }
    for (i32 d = 1; d <= 512; ++d) {
        i32 idx = 0;
        for (i32 i = 0; i < 30; ++i) {
            if (kDistBase[i] <= d) idx = i;
            else break;
        }
        lut.dist_small[d] = as<u8>(idx);
    }
    return lut;
}

constexpr LenDistLut kLenDistLut = make_len_dist_lut();

inline i32 find_dist_idx(usize dist) noexcept {
    if (dist <= 512u) return as<i32>(kLenDistLut.dist_small[dist]);
    i32 idx = 16;
    for (i32 i = 17; i < 30; ++i) {
        if (as<usize>(kDistBase[i]) <= dist) idx = i;
        else break;
    }
    return idx;
}

// Length-limited canonical Huffman builder (max_bits <= 15)
void build_huffman_lengths(const u32* freqs, i32 num_syms, i32 max_bits, u8* lens_out) noexcept {
    for (i32 i = 0; i < num_syms; ++i) lens_out[i] = 0u;

    struct Node {
        u32 freq;
        i16 sym;    // >= 0 for leaf, -1 for internal
        i16 left;
        i16 right;
    };

    Node nodes[576]{};
    i16 heap[288]{};
    i32 heap_sz = 0;
    i32 node_cnt = 0;

    auto heap_less = [&](i16 a, i16 b) noexcept -> bool {
        if (nodes[a].freq != nodes[b].freq) return nodes[a].freq < nodes[b].freq;
        return a < b;
    };
    auto heap_push = [&](i16 idx) noexcept {
        i32 cur = heap_sz++;
        heap[cur] = idx;
        while (cur > 0) {
            const i32 par = (cur - 1) >> 1;
            if (!heap_less(heap[cur], heap[par])) break;
            const i16 tmp = heap[cur];
            heap[cur] = heap[par];
            heap[par] = tmp;
            cur = par;
        }
    };
    auto heap_pop = [&]() noexcept -> i16 {
        const i16 top = heap[0];
        heap[0] = heap[--heap_sz];
        i32 cur = 0;
        while (true) {
            const i32 l = cur * 2 + 1;
            const i32 r = l + 1;
            i32 best = cur;
            if (l < heap_sz && heap_less(heap[l], heap[best])) best = l;
            if (r < heap_sz && heap_less(heap[r], heap[best])) best = r;
            if (best == cur) break;
            const i16 tmp = heap[cur];
            heap[cur] = heap[best];
            heap[best] = tmp;
            cur = best;
        }
        return top;
    };

    for (i32 i = 0; i < num_syms; ++i) {
        if (freqs[i] > 0u) {
            const i16 id = as<i16>(node_cnt++);
            nodes[id] = {freqs[i], as<i16>(i), -1, -1};
            heap_push(id);
        }
    }

    if (heap_sz == 0) return;
    if (heap_sz == 1) {
        lens_out[nodes[heap[0]].sym] = 1u;
        return;
    }

    while (heap_sz > 1) {
        const i16 a = heap_pop();
        const i16 b = heap_pop();
        const i16 p = as<i16>(node_cnt++);
        nodes[p] = {nodes[a].freq + nodes[b].freq, -1, a, b};
        heap_push(p);
    }

    i16 stk_node[576]{};
    u8 stk_depth[576]{};
    i32 sp = 0;
    stk_node[sp] = heap[0];
    stk_depth[sp] = 0u;
    ++sp;

    bool needs_limit = false;
    while (sp > 0) {
        --sp;
        const i16 id = stk_node[sp];
        const u8 d = stk_depth[sp];
        if (nodes[id].sym >= 0) {
            if (d > as<u8>(max_bits)) {
                lens_out[nodes[id].sym] = as<u8>(max_bits);
                needs_limit = true;
            } else {
                lens_out[nodes[id].sym] = d;
            }
        } else {
            stk_node[sp] = nodes[id].left;
            stk_depth[sp] = as<u8>(d + 1u);
            ++sp;
            stk_node[sp] = nodes[id].right;
            stk_depth[sp] = as<u8>(d + 1u);
            ++sp;
        }
    }

    if (!needs_limit) return;

    const u32 target = u32{1u} << as<u32>(max_bits);
    u32 kraft = 0u;
    for (i32 i = 0; i < num_syms; ++i) {
        if (lens_out[i] > 0u) kraft += u32{1u} << as<u32>(max_bits - as<i32>(lens_out[i]));
    }

    while (kraft > target) {
        i32 best_sym = -1;
        for (i32 i = 0; i < num_syms; ++i) {
            if (lens_out[i] > 0u && lens_out[i] < as<u8>(max_bits)) {
                if (best_sym < 0 || lens_out[i] > lens_out[best_sym] ||
                    (lens_out[i] == lens_out[best_sym] && freqs[i] < freqs[best_sym])) {
                    best_sym = i;
                }
            }
        }
        if (best_sym < 0) break;
        const u32 delta = u32{1u} << as<u32>(max_bits - as<i32>(lens_out[best_sym]) - 1);
        ++lens_out[best_sym];
        kraft -= delta;
    }

    while (kraft < target) {
        i32 best_sym = -1;
        for (i32 i = 0; i < num_syms; ++i) {
            if (lens_out[i] > 1u) {
                const u32 delta = u32{1u} << as<u32>(max_bits - as<i32>(lens_out[i]));
                if (kraft + delta <= target) {
                    if (best_sym < 0 || freqs[i] > freqs[best_sym]) {
                        best_sym = i;
                    }
                }
            }
        }
        if (best_sym < 0) break;
        const u32 delta = u32{1u} << as<u32>(max_bits - as<i32>(lens_out[best_sym]));
        --lens_out[best_sym];
        kraft += delta;
    }
}

void build_canonical_codes(const u8* lens, i32 count, HuffCode* codes_out) noexcept {
    i32 bl_count[16] = {};
    for (i32 i = 0; i < count; ++i) {
        codes_out[i] = {0u, lens[i]};
        if (lens[i] > 0u) ++bl_count[lens[i]];
    }
    u16 next_code[16] = {};
    u16 code = 0u;
    for (i32 bits = 1; bits <= 15; ++bits) {
        code = as<u16>((code + as<u16>(bl_count[bits - 1])) << 1u);
        next_code[bits] = code;
    }
    for (i32 i = 0; i < count; ++i) {
        const i32 len = as<i32>(lens[i]);
        if (len > 0) {
            codes_out[i].bits = bit_reverse(next_code[len]++, len);
        }
    }
}

struct RleCode {
    u8 sym;
    u8 extra;
    u8 extra_bits;
};

void rle_encode_code_lengths(const u8* lens, i32 total, RleCode* out, i32& out_cnt, u32 cl_freqs[19]) noexcept {
    for (i32 i = 0; i < 19; ++i) cl_freqs[i] = 0u;
    out_cnt = 0;
    i32 i = 0;
    while (i < total) {
        const u8 cur = lens[i];
        i32 run = 1;
        while (i + run < total && lens[i + run] == cur) ++run;
        const i32 advance = run;

        if (cur == 0u) {
            while (run >= 11) {
                const i32 take = (run > 138) ? 138 : run;
                out[out_cnt++] = {18u, as<u8>(take - 11), 7u};
                ++cl_freqs[18];
                run -= take;
            }
            if (run >= 3) {
                out[out_cnt++] = {17u, as<u8>(run - 3), 3u};
                ++cl_freqs[17];
                run = 0;
            }
            while (run-- > 0) {
                out[out_cnt++] = {0u, 0u, 0u};
                ++cl_freqs[0];
            }
        } else {
            out[out_cnt++] = {cur, 0u, 0u};
            ++cl_freqs[cur];
            --run;
            while (run >= 3) {
                const i32 take = (run > 6) ? 6 : run;
                out[out_cnt++] = {16u, as<u8>(take - 3), 2u};
                ++cl_freqs[16];
                run -= take;
            }
            while (run-- > 0) {
                out[out_cnt++] = {cur, 0u, 0u};
                ++cl_freqs[cur];
            }
        }
        i += advance;
    }
}

void write_stored_blocks(BitWriter& bw, const u8* data, usize len, bool is_final_stream) {
    usize pos = 0u;
    while (pos < len || len == 0u) {
        const usize chunk = keel::min<usize>(len - pos, 65535u);
        const bool is_last = is_final_stream && (pos + chunk >= len);
        bw.write_bits(is_last ? 1u : 0u, 1);
        bw.write_bits(0u, 2); // BTYPE = 00
        bw.align_to_byte();
        const u16 blen = as<u16>(chunk);
        const u16 nlen = as<u16>(blen ^ 0xFFFFu);
        bw.write_bits(blen, 16);
        bw.write_bits(nlen, 16);
        if (chunk > 0u) {
            bw.write_bytes(data + pos, chunk);
        }
        pos += chunk;
        if (pos >= len) break;
    }
}

[[nodiscard]] inline usize deflate_hash4(u32 v, u32 hash_bits) noexcept {
    return as<usize>((v * 0x1E35A7BDu) >> (32u - hash_bits));
}

[[nodiscard]] inline usize deflate_hash3(const u8* p) noexcept {
    const u32 v = as<u32>(p[0]) | (as<u32>(p[1]) << 8u) | (as<u32>(p[2]) << 16u);
    return as<usize>((v * 0x1E35A7BDu) >> 17u);
}

// Persistent L1/L2-friendly u16 LZ77 hash & chain state shared across multi-block deflate_into() calls.
struct DeflateHashState {
    static constexpr usize kFastHashBits = 14u;
    static constexpr usize kFastHashSize = usize{1u} << kFastHashBits; // 16384 x u16 = 32 KiB (L1d!)
    static constexpr usize kChainHashBits = 15u;
    static constexpr usize kChainHashSize = usize{1u} << kChainHashBits; // 32768 x u16 = 64 KiB
    static constexpr usize kWindowSize = 32768u;
    static constexpr u16 kSlideStep = 32767u;

    u16* head = nullptr;
    u16* prev = nullptr;
    Token* tokens = nullptr;
    usize head_size = 0u;
    usize window_base = 0u;

    void init(Arena& arena, i32 level, usize max_block_tokens) {
        if (level <= 2) {
            head_size = kFastHashSize;
            head = arena.alloc_array<u16>(head_size);
            mem_zero(head, head_size * sizeof(u16));
            prev = nullptr;
        } else {
            head_size = kChainHashSize;
            head = arena.alloc_array<u16>(head_size);
            prev = arena.alloc_array<u16>(kWindowSize);
            mem_zero(head, head_size * sizeof(u16));
            mem_zero(prev, kWindowSize * sizeof(u16));
        }
        tokens = arena.alloc_array<Token>(max_block_tokens);
        window_base = 0u;
    }

    inline void maybe_slide(usize pos) noexcept {
        while (pos - window_base >= 65535u) [[unlikely]] {
            detail::slide_hash_u16_simd(head, head_size, kSlideStep);
            if (prev != nullptr) {
                detail::slide_hash_u16_simd(prev, kWindowSize, kSlideStep);
            }
            window_base += as<usize>(kSlideStep);
        }
    }
};

void emit_deflate_block_from_tokens(BitWriter& bw,
                                    const u8* raw_block_ptr,
                                    usize block_len,
                                    const Token* tokens,
                                    usize num_tokens,
                                    u32 (&lit_freqs)[286],
                                    const u32 (&dist_freqs)[30],
                                    bool is_final) {
    ++lit_freqs[256]; // EOB

    u8 lit_lens[286] = {};
    u8 dist_lens[30] = {};
    build_huffman_lengths(lit_freqs, 286, 15, lit_lens);
    build_huffman_lengths(dist_freqs, 30, 15, dist_lens);

    i32 hlit = 286;
    while (hlit > 257 && lit_lens[hlit - 1] == 0u) --hlit;
    i32 hdist = 30;
    while (hdist > 1 && dist_lens[hdist - 1] == 0u) --hdist;

    u8 combined_lens[316] = {};
    for (i32 i = 0; i < hlit; ++i) combined_lens[i] = lit_lens[i];
    for (i32 i = 0; i < hdist; ++i) combined_lens[hlit + i] = dist_lens[i];

    RleCode rle[320]{};
    i32 rle_cnt = 0;
    u32 cl_freqs[19] = {};
    rle_encode_code_lengths(combined_lens, hlit + hdist, rle, rle_cnt, cl_freqs);

    u8 cl_lens[19] = {};
    build_huffman_lengths(cl_freqs, 19, 7, cl_lens);
    i32 hclen = 19;
    while (hclen > 4 && cl_lens[kCodeLengthOrder[hclen - 1]] == 0u) --hclen;

    u64 dyn_hdr_bits = 3u + 5u + 5u + 4u + as<u64>(hclen) * 3u;
    for (i32 i = 0; i < rle_cnt; ++i) {
        dyn_hdr_bits += as<u64>(cl_lens[rle[i].sym]) + as<u64>(rle[i].extra_bits);
    }
    u64 dyn_payload_bits = 0u;
    u64 fix_payload_bits = 0u;

    for (i32 i = 0; i < 286; ++i) {
        if (lit_freqs[i] > 0u) {
            const u64 extra = (i >= 257) ? as<u64>(kExtraLengthBits[i - 257]) : 0u;
            dyn_payload_bits += as<u64>(lit_freqs[i]) * (as<u64>(lit_lens[i]) + extra);
            fix_payload_bits += as<u64>(lit_freqs[i]) * (as<u64>(kFixedLitTable.codes[i].len) + extra);
        }
    }
    for (i32 i = 0; i < 30; ++i) {
        if (dist_freqs[i] > 0u) {
            const u64 extra = as<u64>(kExtraDistBits[i]);
            dyn_payload_bits += as<u64>(dist_freqs[i]) * (as<u64>(dist_lens[i]) + extra);
            fix_payload_bits += as<u64>(dist_freqs[i]) * (5u + extra);
        }
    }

    const u64 dyn_bits = dyn_hdr_bits + dyn_payload_bits;
    const u64 fix_bits = 3u + fix_payload_bits;
    const usize num_stored_chunks = (block_len + 65534u) / 65535u;
    const u64 pad_bits = as<u64>((8 - ((bw.pending_bits() + 3) & 7)) & 7);
    const u64 stored_bits = pad_bits + as<u64>(num_stored_chunks) * 40u + as<u64>(block_len) * 8u;

    if (stored_bits <= fix_bits && stored_bits <= dyn_bits) {
        write_stored_blocks(bw, raw_block_ptr, block_len, is_final);
        return;
    }

    if (dyn_bits < fix_bits) {
        HuffCode cl_codes[19]{};
        HuffCode lit_codes[286]{};
        HuffCode dist_codes[30]{};
        build_canonical_codes(cl_lens, 19, cl_codes);
        build_canonical_codes(lit_lens, hlit, lit_codes);
        build_canonical_codes(dist_lens, hdist, dist_codes);

        const u32 hdr17 = (is_final ? 1u : 0u) |
                          (2u << 1u) |
                          (as<u32>(hlit - 257) << 3u) |
                          (as<u32>(hdist - 1) << 8u) |
                          (as<u32>(hclen - 4) << 13u);
        bw.write_bits(hdr17, 17);

        for (i32 i = 0; i < hclen; ++i) {
            bw.write_bits(cl_lens[kCodeLengthOrder[i]], 3);
        }
        for (i32 i = 0; i < rle_cnt; ++i) {
            const HuffCode cc = cl_codes[rle[i].sym];
            const u32 word = as<u32>(cc.bits) | (as<u32>(rle[i].extra) << as<u32>(cc.len));
            bw.write_bits(word, as<i32>(cc.len) + as<i32>(rle[i].extra_bits));
        }

        bw.emit_tokens_fast(
            tokens, num_tokens, lit_codes,
            [&](i32 didx) noexcept -> HuffCode { return dist_codes[didx]; },
            dyn_payload_bits,
            kLenDistLut.len_idx,
            kLenDistLut.dist_small);
    } else {
        bw.write_bits((is_final ? 1u : 0u) | (1u << 1u), 3); // BTYPE = 01
        bw.emit_tokens_fast(
            tokens, num_tokens, kFixedLitTable.codes,
            [&](i32 didx) noexcept -> HuffCode { return {kFixedLitTable.dist_codes[didx], 5u}; },
            fix_payload_bits,
            kLenDistLut.len_idx,
            kLenDistLut.dist_small);
    }
}

// Fast L1..L2 single-table greedy Deflate block compressor (32 KiB L1d hash table + 64-bit match extension).
void deflate_block_fast_l1(BitWriter& bw, DeflateHashState& hs,
                           const u8* data, usize block_start, usize block_len, bool is_final) {
    constexpr usize kWindowSize = 32768u;
    constexpr usize kMaxMatch = 258u;
    const usize total_end = block_start + block_len;

    u32 lit_freqs[286] = {};
    u32 dist_freqs[30] = {};
    Token* const tokens = hs.tokens;
    u16* const head = hs.head;
    usize num_tokens = 0u;

    usize pos = block_start;
    const usize safe_end = (total_end >= 8u) ? (total_end - 8u) : 0u;
    u32 miss_cnt = 1u << 5u;

    while (pos < safe_end) {
        hs.maybe_slide(pos);
        const u32 cur4 = read_le32(data + pos);
        const usize h = deflate_hash4(cur4, DeflateHashState::kFastHashBits);
        const u16 ref_rel = head[h];
        head[h] = as<u16>(pos - hs.window_base + 1u);

        if (ref_rel != 0u) {
            const usize match_pos = hs.window_base + as<usize>(ref_rel - 1u);
            const usize dist = pos - match_pos;
            if (dist <= kWindowSize && read_le32(data + match_pos) == cur4) {
                miss_cnt = 1u << 5u;
                const usize max_ml = keel::min<usize>(total_end - pos, kMaxMatch);
                const usize mlen = detail::extend_match_fast(data + pos, data + match_pos, 4u, max_ml);

                const i32 lidx = as<i32>(kLenDistLut.len_idx[mlen]);
                const i32 didx = find_dist_idx(dist);
                tokens[num_tokens++] = {as<u16>(mlen), as<u16>(dist)};
                ++lit_freqs[257 + lidx];
                ++dist_freqs[didx];

                pos += mlen;
                if (pos < safe_end) {
                    hs.maybe_slide(pos - 1u);
                    const usize h_end = deflate_hash4(read_le32(data + pos - 2u), DeflateHashState::kFastHashBits);
                    head[h_end] = as<u16>((pos - 2u) - hs.window_base + 1u);
                }
                continue;
            }
        }

        // Step acceleration on incompressible stretches
        const usize step = 1u + as<usize>(miss_cnt >> 5u);
        ++miss_cnt;
        const usize lit_end = keel::min<usize>(pos + step, safe_end);
        while (pos < lit_end) {
            const u8 lit = data[pos++];
            tokens[num_tokens++] = {as<u16>(lit), 0u};
            ++lit_freqs[lit];
        }
    }

    while (pos < total_end) {
        const u8 lit = data[pos++];
        tokens[num_tokens++] = {as<u16>(lit), 0u};
        ++lit_freqs[lit];
    }

    emit_deflate_block_from_tokens(bw, data + block_start, block_len, tokens, num_tokens,
                                   lit_freqs, dist_freqs, is_final);
}

// Chained / lazy Deflate block compressor for levels 3..9 using persistent u16 window tables.
void deflate_block_chained(BitWriter& bw, DeflateHashState& hs,
                           const u8* data, usize block_start, usize block_len,
                           i32 level, bool is_final) {
    constexpr usize kWindowSize = 32768u;
    constexpr usize kWindowMask = kWindowSize - 1u;
    constexpr usize kMinMatch = 3u;
    constexpr usize kMaxMatch = 258u;
    const usize total_end = block_start + block_len;

    const i32 max_chain = (level <= 3) ? 6 : ((level <= 4) ? 12 : ((level <= 6) ? 24 : ((level <= 8) ? 96 : 256)));
    const usize nice_len = (level <= 3) ? 24u : ((level <= 6) ? 48u : ((level <= 8) ? 128u : 258u));
    const bool use_lazy = (level >= 4);
    const usize max_lazy = (level <= 6) ? 16u : ((level <= 8) ? 64u : 258u);
    const usize max_insert_len = (level <= 5) ? 16u : ((level <= 6) ? 24u : 258u);
    const bool use_hash4 = (level <= 7);

    u16* const head = hs.head;
    u16* const prev = hs.prev;
    Token* const tokens = hs.tokens;

    auto hash_at = [&](const u8* p) noexcept -> usize {
        return use_hash4
            ? deflate_hash4(read_le32(p), DeflateHashState::kChainHashBits)
            : deflate_hash3(p);
    };

    const usize min_match_len = use_hash4 ? 4u : kMinMatch;

    auto insert_pos = [&](usize p) noexcept {
        if (p + min_match_len <= total_end) {
            hs.maybe_slide(p);
            const usize h = hash_at(data + p);
            const u16 rel = as<u16>(p - hs.window_base + 1u);
            prev[p & kWindowMask] = head[h];
            head[h] = rel;
        }
    };

    auto find_match = [&](usize pos, usize prev_len, usize& out_len, usize& out_dist) noexcept {
        out_len = 0u;
        out_dist = 0u;
        if (pos + min_match_len > total_end) return;

        hs.maybe_slide(pos);
        const usize h = hash_at(data + pos);
        u16 match_rel = head[h];
        prev[pos & kWindowMask] = match_rel;
        head[h] = as<u16>(pos - hs.window_base + 1u);

        i32 chain_limit = max_chain;
        if (prev_len >= (nice_len >> 2u)) {
            chain_limit >>= 2; // zlib "good_length" heuristic: quarter chain search when we already have a good match!
        }

        const usize max_len_possible = keel::min<usize>(total_end - pos, kMaxMatch);
        if (prev_len >= max_len_possible) return;
        const u32 pos_first4 = (max_len_possible >= 4u) ? read_le32(data + pos) : 0u;
        usize best = prev_len;

        while (match_rel != 0u && chain_limit-- > 0) {
            const usize match_pos = hs.window_base + as<usize>(match_rel - 1u);
            const usize cur_dist = pos - match_pos;
            if (cur_dist > kWindowSize) break;

            bool cand_ok = false;
            usize start_cmp = 0u;
            if (best >= 4u && max_len_possible >= 4u) {
                // Compare both first 4 bytes and trailing 4 bytes of current `best` in 2 unaligned u32 loads!
                cand_ok = (read_le32(data + match_pos + best - 3u) == read_le32(data + pos + best - 3u)) &&
                          (read_le32(data + match_pos) == pos_first4);
                start_cmp = 4u;
            } else if (use_hash4 && max_len_possible >= 4u) {
                cand_ok = (read_le32(data + match_pos) == pos_first4);
                start_cmp = 4u;
            } else {
                cand_ok = (data[match_pos + best] == data[pos + best] && data[match_pos] == data[pos]);
                start_cmp = 1u;
            }

            if (cand_ok) {
                const usize mlen = detail::extend_match_fast(data + pos, data + match_pos, start_cmp, max_len_possible);
                if (mlen > best && mlen >= min_match_len) {
                    best = mlen;
                    out_len = mlen;
                    out_dist = cur_dist;
                    if (best >= nice_len || best >= max_len_possible) break;
                }
            }
            match_rel = prev[match_pos & kWindowMask];
        }
    };

    u32 lit_freqs[286] = {};
    u32 dist_freqs[30] = {};
    usize num_tokens = 0u;

    usize pos = block_start;
    while (pos < total_end) {
        usize best_len = 0u;
        usize best_dist = 0u;
        find_match(pos, 0u, best_len, best_dist);

        if (use_lazy && best_len >= min_match_len && best_len < max_lazy && pos + 1u < total_end) {
            usize next_len = 0u;
            usize next_dist = 0u;
            find_match(pos + 1u, best_len, next_len, next_dist);
            if (next_len > best_len) {
                const u8 lit = data[pos];
                tokens[num_tokens++] = {as<u16>(lit), 0u};
                ++lit_freqs[lit];
                ++pos;
                best_len = next_len;
                best_dist = next_dist;
            } else {
                const i32 lidx = as<i32>(kLenDistLut.len_idx[best_len]);
                const i32 didx = find_dist_idx(best_dist);
                tokens[num_tokens++] = {as<u16>(best_len), as<u16>(best_dist)};
                ++lit_freqs[257 + lidx];
                ++dist_freqs[didx];
                if (best_len <= max_insert_len) {
                    for (usize k = 2u; k < best_len; ++k) insert_pos(pos + k);
                } else {
                    insert_pos(pos + best_len - 1u);
                }
                pos += best_len;
                continue;
            }
        }

        if (best_len >= min_match_len) {
            const i32 lidx = as<i32>(kLenDistLut.len_idx[best_len]);
            const i32 didx = find_dist_idx(best_dist);
            tokens[num_tokens++] = {as<u16>(best_len), as<u16>(best_dist)};
            ++lit_freqs[257 + lidx];
            ++dist_freqs[didx];
            if (best_len <= max_insert_len) {
                for (usize k = 1u; k < best_len; ++k) insert_pos(pos + k);
            } else {
                insert_pos(pos + best_len - 1u);
            }
            pos += best_len;
        } else {
            const u8 lit = data[pos++];
            tokens[num_tokens++] = {as<u16>(lit), 0u};
            ++lit_freqs[lit];
        }
    }

    emit_deflate_block_from_tokens(bw, data + block_start, block_len, tokens, num_tokens,
                                   lit_freqs, dist_freqs, is_final);
}

// Standalone block helper used by streaming DeflateStream (with up to 32 KiB prior history).
void deflate_block(BitWriter& bw, const u8* data, usize block_start, usize block_len,
                   i32 level, bool is_final, Allocator* scratch_fallback) {
    if (level <= 0 || block_len == 0u) {
        write_stored_blocks(bw, data + block_start, block_len, is_final);
        return;
    }

    ArenaTemp scratch = get_scratch(scratch_fallback);
    DeflateHashState hs{};
    hs.init(scratch.arena(), level, block_len);

    constexpr usize kWindowSize = 32768u;
    const usize hist_begin = (block_start > kWindowSize) ? (block_start - kWindowSize) : 0u;
    hs.window_base = hist_begin;
    const usize total_end = block_start + block_len;

    if (level <= 2) {
        for (usize p = hist_begin; p < block_start; ++p) {
            if (p + 4u <= total_end) {
                hs.maybe_slide(p);
                const usize h = deflate_hash4(read_le32(data + p), DeflateHashState::kFastHashBits);
                hs.head[h] = as<u16>(p - hs.window_base + 1u);
            }
        }
        deflate_block_fast_l1(bw, hs, data, block_start, block_len, is_final);
    } else {
        const bool use_hash4 = (level <= 7);
        const usize min_m = use_hash4 ? 4u : 3u;
        for (usize p = hist_begin; p < block_start; ++p) {
            if (p + min_m <= total_end) {
                hs.maybe_slide(p);
                const usize h = use_hash4
                    ? deflate_hash4(read_le32(data + p), DeflateHashState::kChainHashBits)
                    : deflate_hash3(data + p);
                const u16 rel = as<u16>(p - hs.window_base + 1u);
                hs.prev[p & (kWindowSize - 1u)] = hs.head[h];
                hs.head[h] = rel;
            }
        }
        deflate_block_chained(bw, hs, data, block_start, block_len, level, is_final);
    }
}

void deflate_into(Array<u8>& out, ArrayRef<u8> src, i32 level) {
    u64 bit_buf = 0u;
    i32 bit_count = 0;
    BitWriter bw(out, bit_buf, bit_count);

    if (level <= 0 || src.empty()) {
        write_stored_blocks(bw, src.data(), src.size(), true);
        bw.align_to_byte();
        return;
    }

    constexpr usize kBlockBytes = 131072u;
    const usize max_blk = keel::min<usize>(src.size(), kBlockBytes);
    ArenaTemp scratch = get_scratch(out.allocator());
    DeflateHashState hs{};
    hs.init(scratch.arena(), level, max_blk);

    usize pos = 0u;
    while (pos < src.size()) {
        const usize chunk = keel::min<usize>(src.size() - pos, kBlockBytes);
        const bool is_final = (pos + chunk >= src.size());
        if (level <= 2) {
            deflate_block_fast_l1(bw, hs, src.data(), pos, chunk, is_final);
        } else {
            deflate_block_chained(bw, hs, src.data(), pos, chunk, level, is_final);
        }
        pos += chunk;
    }
    bw.align_to_byte();
}

void write_zlib_header(Array<u8>& out, i32 level) {
    const u8 cmf = 0x78u;
    u8 flg = (level <= 0) ? 0x00u : ((level <= 3) ? 0x40u : ((level <= 6) ? 0x80u : 0xC0u));
    const u32 rem = ((as<u32>(cmf) << 8u) + as<u32>(flg)) % 31u;
    if (rem != 0u) {
        flg = as<u8>(flg + (31u - rem));
    }
    out.push_back(cmf);
    out.push_back(flg);
}

void write_gzip_minimal_header(Array<u8>& out, i32 level) {
    out.push_back(0x1Fu);
    out.push_back(0x8Bu);
    out.push_back(0x08u); // CM = deflate
    out.push_back(0x00u); // FLG = 0
    for (usize i = 0u; i < 4u; ++i) out.push_back(0x00u); // MTIME = 0
    out.push_back((level >= 9) ? 0x02u : ((level <= 1) ? 0x04u : 0x00u)); // XFL
    out.push_back(0xFFu); // OS = unknown
}

} // namespace

namespace detail {

ErrorCode inflate_raw_into_fast(ByteRef src, u8* dst, usize dst_cap,
                                usize* out_written, usize* out_consumed,
                                Allocator* scratch_alloc) noexcept {
    u8* buf_ptr = dst;
    usize cap = dst_cap;
    usize wp = 0u;
    const ErrorCode ec = inflate_raw_core(src, buf_ptr, cap, nullptr, 0u, wp, out_consumed, scratch_alloc);
    if (ec != ErrorCode::Ok) [[unlikely]] {
        return ec;
    }
    if (out_written) {
        *out_written = wp;
    }
    return ErrorCode::Ok;
}

} // namespace detail

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
Result<Array<u8>> inflate_raw(ByteRef src, const InflateOptions& opts, Allocator* alloc) {
    return inflate_raw_impl(src, opts, alloc, nullptr);
}

Result<InflateResult> inflate_raw_ex(ByteRef src, const InflateOptions& opts, Allocator* alloc) {
    usize consumed = 0u;
    KEEL_TRY_ASSIGN(Array<u8> data, inflate_raw_impl(src, opts, alloc, &consumed));
    return InflateResult{keel::move(data), consumed};
}

Result<usize> inflate_raw_into(ByteRef src, MutByteRef dst, Allocator* scratch_alloc) {
    usize written = 0u;
    const ErrorCode ec = detail::inflate_raw_into_fast(src, dst.data(), dst.size(), &written, nullptr, scratch_alloc);
    if (ec != ErrorCode::Ok) [[unlikely]] {
        return ec;
    }
    return written;
}

Array<u8> deflate_raw(ByteRef src, i32 level, Allocator* alloc) {
    Array<u8> out(alloc);
    out.reserve((src.size() / 2u) + 64u);
    deflate_into(out, src, level);
    return out;
}

Result<usize> deflate_raw_into(ByteRef src, i32 level, MutByteRef dst, Allocator* scratch_alloc) {
    ArenaTemp scratch = get_scratch(scratch_alloc);
    Array<u8> comp = deflate_raw(src, level, scratch.allocator());
    if (comp.size() > dst.size()) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    if (!comp.empty()) {
        mem_copy(dst.data(), comp.data(), comp.size());
    }
    return comp.size();
}

Result<Array<u8>> zlib_decompress(ByteRef src, const InflateOptions& opts, Allocator* alloc) {
    if (src.size() < 6u) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    const u8 cmf = src[0];
    const u8 flg = src[1];
    if (((as<u32>(cmf) << 8u) + as<u32>(flg)) % 31u != 0u) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    if ((cmf & 0x0Fu) != 8u || (cmf >> 4u) > 7u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }
    if ((flg & 0x20u) != 0u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }

    usize consumed_deflate = 0u;
    KEEL_TRY_ASSIGN(Array<u8> uncompressed,
                    inflate_raw_impl(src.slice(2u, src.size() - 6u), opts, alloc, &consumed_deflate));

    const usize adler_pos = 2u + consumed_deflate;
    if (adler_pos + 4u > src.size()) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }
    const u32 expected_adler = read_be32(src.data() + adler_pos);
    const u32 actual_adler = adler32(uncompressed);
    if (expected_adler != actual_adler) [[unlikely]] {
        return ErrorCode::InvalidData;
    }

    return uncompressed;
}

Result<usize> zlib_decompress_into(ByteRef src, MutByteRef dst, Allocator* scratch_alloc) {
    if (src.size() < 6u) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    const u8 cmf = src[0];
    const u8 flg = src[1];
    if (((as<u32>(cmf) << 8u) + as<u32>(flg)) % 31u != 0u) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    if ((cmf & 0x0Fu) != 8u || (cmf >> 4u) > 7u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }
    if ((flg & 0x20u) != 0u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }

    usize written = 0u;
    usize consumed_deflate = 0u;
    const ErrorCode ec = detail::inflate_raw_into_fast(
        src.slice(2u, src.size() - 6u),
        dst.data(),
        dst.size(),
        &written,
        &consumed_deflate,
        scratch_alloc);
    if (ec != ErrorCode::Ok) [[unlikely]] {
        return ec;
    }

    const usize adler_pos = 2u + consumed_deflate;
    if (adler_pos + 4u > src.size()) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }
    const u32 expected_adler = read_be32(src.data() + adler_pos);
    const u32 actual_adler = adler32(ByteRef(dst.data(), written));
    if (expected_adler != actual_adler) [[unlikely]] {
        return ErrorCode::InvalidData;
    }

    return written;
}

Array<u8> zlib_compress(ByteRef src, i32 level, Allocator* alloc) {
    Array<u8> out(alloc);
    out.reserve((src.size() / 2u) + 64u);
    write_zlib_header(out, level);
    deflate_into(out, src, level);

    const u32 adler = adler32(src);
    u8 tr[4];
    write_be32(tr, adler);
    out.append(ByteRef(tr, 4u));
    return out;
}

Result<usize> zlib_compress_into(ByteRef src, i32 level, MutByteRef dst, Allocator* scratch_alloc) {
    ArenaTemp scratch = get_scratch(scratch_alloc);
    Array<u8> comp = zlib_compress(src, level, scratch.allocator());
    if (comp.size() > dst.size()) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    if (!comp.empty()) {
        mem_copy(dst.data(), comp.data(), comp.size());
    }
    return comp.size();
}

// ---------------------------------------------------------------------------
// Streaming DeflateStream
// ---------------------------------------------------------------------------
DeflateStream::DeflateStream(StreamFormat fmt, i32 level, Allocator* alloc)
    : m_format(fmt),
      m_level(level),
      m_alloc(alloc ? alloc : default_allocator()),
      m_window(m_alloc),
      m_out(m_alloc) {
    m_window.reserve(98304u);
}

void DeflateStream::flush_block(bool is_final) {
    if (!m_header_written) {
        if (m_format == StreamFormat::Zlib) {
            write_zlib_header(m_out, m_level);
        } else if (m_format == StreamFormat::Gzip) {
            write_gzip_minimal_header(m_out, m_level);
        }
        m_header_written = true;
    }

    const usize pending = m_window.size() - m_hist_len;
    BitWriter bw(m_out, m_bit_buf, m_bit_count);
    deflate_block(bw, m_window.data(), m_hist_len, pending, m_level, is_final, m_alloc);
    if (is_final) {
        bw.align_to_byte();
    }

    // Retain last 32 KiB as sliding window history for subsequent blocks
    constexpr usize kKeep = 32768u;
    if (m_window.size() > kKeep) {
        const usize drop = m_window.size() - kKeep;
        mem_move(m_window.data(), m_window.data() + drop, kKeep);
        m_window.resize(kKeep);
    }
    m_hist_len = m_window.size();
}

void DeflateStream::update(ArrayRef<u8> data) {
    if (m_finished || data.empty()) return;

    m_total_in += as<u64>(data.size());
    if (m_format == StreamFormat::Zlib) {
        m_adler = adler32_update(m_adler, data);
    } else if (m_format == StreamFormat::Gzip) {
        m_crc = crc32_update(m_crc, data);
    }

    constexpr usize kBlockBytes = 65536u;
    usize off = 0u;
    while (off < data.size()) {
        const usize pending = m_window.size() - m_hist_len;
        const usize room = (pending < kBlockBytes) ? (kBlockBytes - pending) : 0u;
        const usize take = keel::min<usize>(data.size() - off, room);
        if (take > 0u) {
            m_window.append(ArrayRef<u8>(data.data() + off, take));
            off += take;
        }
        if ((m_window.size() - m_hist_len) >= kBlockBytes) {
            flush_block(false);
        }
    }
}

Array<u8> DeflateStream::take_output() {
    Array<u8> res(keel::move(m_out));
    m_out = Array<u8>(m_alloc);
    return res;
}

Array<u8> DeflateStream::finish() {
    if (!m_finished) {
        flush_block(true);
        if (m_format == StreamFormat::Zlib) {
            m_out.push_back(as<u8>((m_adler >> 24u) & 0xFFu));
            m_out.push_back(as<u8>((m_adler >> 16u) & 0xFFu));
            m_out.push_back(as<u8>((m_adler >> 8u) & 0xFFu));
            m_out.push_back(as<u8>(m_adler & 0xFFu));
        } else if (m_format == StreamFormat::Gzip) {
            for (u32 s = 0u; s < 32u; s += 8u) m_out.push_back(as<u8>((m_crc >> s) & 0xFFu));
            const u32 isize = as<u32>(m_total_in & 0xFFFFFFFFull);
            for (u32 s = 0u; s < 32u; s += 8u) m_out.push_back(as<u8>((isize >> s) & 0xFFu));
        }
        m_finished = true;
    }
    return take_output();
}

// ---------------------------------------------------------------------------
// Streaming InflateStream (bounded 32 KiB sliding window)
// ---------------------------------------------------------------------------
ErrorCode InflateStream::StreamHuff::build(ByteRef lens, bool allow_empty) {
    const i32 count = as<i32>(lens.size());
    for (usize i = 0u; i < kPrimarySize; ++i) primary[i] = kInvalid;
    sub.clear();
    empty = false;

    i32 bl_count[16] = {};
    i32 max_len = 0;
    for (i32 i = 0; i < count; ++i) {
        const i32 len = as<i32>(lens[as<usize>(i)]);
        if (len > 15) return ErrorCode::InvalidData;
        if (len > 0) {
            ++bl_count[len];
            if (len > max_len) max_len = len;
        }
    }
    if (max_len == 0) {
        empty = true;
        return allow_empty ? ErrorCode::Ok : ErrorCode::InvalidData;
    }

    i32 left = 1;
    for (i32 bits = 1; bits <= max_len; ++bits) {
        left <<= 1;
        left -= bl_count[bits];
        if (left < 0) return ErrorCode::InvalidData;
    }

    u16 next_code[16] = {};
    u16 code = 0u;
    for (i32 bits = 1; bits <= max_len; ++bits) {
        code = as<u16>((code + as<u16>(bl_count[bits - 1])) << 1u);
        next_code[bits] = code;
    }

    u16 sym_codes[320] = {};
    u8 sub_max[kPrimarySize] = {};
    constexpr u64 kMask = kPrimarySize - 1u;
    for (i32 i = 0; i < count; ++i) {
        const i32 len = as<i32>(lens[as<usize>(i)]);
        if (len == 0) continue;
        const u16 rev = bit_reverse(next_code[len]++, len);
        sym_codes[i] = rev;
        if (len > kPrimaryBits) {
            const usize p = as<usize>(rev & kMask);
            const u8 ex = as<u8>(len - kPrimaryBits);
            if (ex > sub_max[p]) sub_max[p] = ex;
        }
    }

    for (usize p = 0u; p < kPrimarySize; ++p) {
        if (sub_max[p] > 0u) {
            const usize off = sub.size();
            const usize sz = usize{1u} << as<u32>(sub_max[p]);
            for (usize k = 0u; k < sz; ++k) sub.push_back(kInvalid);
            primary[p] = (as<u32>(off) << 16u) | (as<u32>(sub_max[p]) << 8u) | 1u;
        }
    }

    for (i32 i = 0; i < count; ++i) {
        const i32 len = as<i32>(lens[as<usize>(i)]);
        if (len == 0) continue;
        const u16 rev = sym_codes[i];
        if (len <= kPrimaryBits) {
            const u32 entry = (as<u32>(i) << 16u) | (as<u32>(len) << 8u);
            const usize step = usize{1u} << as<u32>(len);
            for (usize idx = as<usize>(rev); idx < kPrimarySize; idx += step) {
                if (primary[idx] != kInvalid) return ErrorCode::InvalidData;
                primary[idx] = entry;
            }
        } else {
            const usize p = as<usize>(rev & kMask);
            const u32 pe = primary[p];
            const usize off = as<usize>(pe >> 16u);
            const i32 sb = as<i32>((pe >> 8u) & 0xFFu);
            const usize ssz = usize{1u} << as<u32>(sb);
            const i32 ex = len - kPrimaryBits;
            const u32 entry = (as<u32>(i) << 16u) | (as<u32>(ex) << 8u);
            const usize step = usize{1u} << as<u32>(ex);
            for (usize idx = as<usize>(rev >> as<u32>(kPrimaryBits)); idx < ssz; idx += step) {
                if (sub[off + idx] != kInvalid) return ErrorCode::InvalidData;
                sub[off + idx] = entry;
            }
        }
    }
    return ErrorCode::Ok;
}

InflateStream::InflateStream(StreamFormat fmt, const InflateOptions& opts, Allocator* alloc)
    : m_format(fmt),
      m_max_out(opts.max_output_bytes),
      m_alloc(alloc ? alloc : default_allocator()),
      m_window(32768u, u8{0u}, m_alloc),
      m_out(m_alloc),
      m_lit_tree(m_alloc),
      m_dist_tree(m_alloc),
      m_cl_tree(m_alloc) {
    if (opts.expected_size_hint > 0u) {
        constexpr usize kMaxInitialReserve = 16ULL * 1024u * 1024u;
        usize reserve_cap = keel::min(opts.expected_size_hint, kMaxInitialReserve);
        if (m_max_out > 0u) reserve_cap = keel::min(reserve_cap, m_max_out);
        m_out.reserve(reserve_cap);
    }
    if (fmt == StreamFormat::Zlib) {
        m_state = State::ZlibHdr;
        m_tmp_need = 2u;
    } else if (fmt == StreamFormat::Gzip) {
        m_state = State::GzipHdrFixed;
        m_tmp_need = 10u;
    } else {
        m_state = State::BlockHdr;
    }
}

void InflateStream::reset_for_next_gzip_member() noexcept {
    m_bit_buf = 0u;
    m_bit_count = 0;
    m_win_pos = 0u;
    m_win_fill = 0u;
    m_bfinal = false;
    m_finished = false;
    m_crc = 0u;
    m_member_out = 0u;
    m_tmp_pos = 0u;
    m_tmp_need = 10u;
    m_gz_flg = 0u;
    m_gz_hcrc = 0u;
    m_state = State::GzipHdrFixed;
}

ErrorCode InflateStream::emit_byte(u8 b) {
    if (m_max_out > 0u && m_total_out >= m_max_out) [[unlikely]] {
        m_error = ErrorCode::OutOfRange;
        m_state = State::Failed;
        return m_error;
    }
    m_out.push_back(b);
    m_window[m_win_pos] = b;
    m_win_pos = (m_win_pos + 1u) & 32767u;
    if (m_win_fill < 32768u) ++m_win_fill;
    ++m_member_out;
    ++m_total_out;
    if (m_format == StreamFormat::Zlib) {
        m_adler = adler32_update(m_adler, ByteRef(&b, 1u));
    } else if (m_format == StreamFormat::Gzip) {
        m_crc = crc32_update(m_crc, ByteRef(&b, 1u));
    }
    return ErrorCode::Ok;
}

ErrorCode InflateStream::emit_match(usize length, usize dist) {
    if (dist == 0u || dist > m_win_fill) [[unlikely]] {
        m_error = ErrorCode::InvalidData;
        m_state = State::Failed;
        return m_error;
    }
    if (m_max_out > 0u && (length > m_max_out || m_total_out > m_max_out - length)) [[unlikely]] {
        m_error = ErrorCode::OutOfRange;
        m_state = State::Failed;
        return m_error;
    }
    const usize old_sz = m_out.size();
    m_out.resize(old_sz + length);
    u8* dst = m_out.data() + old_sz;
    for (usize k = 0u; k < length; ++k) {
        const u8 b = m_window[(m_win_pos - dist) & 32767u];
        dst[k] = b;
        m_window[m_win_pos] = b;
        m_win_pos = (m_win_pos + 1u) & 32767u;
        if (m_win_fill < 32768u) ++m_win_fill;
    }
    m_member_out += length;
    m_total_out += length;
    if (m_format == StreamFormat::Zlib) {
        m_adler = adler32_update(m_adler, ByteRef(dst, length));
    } else if (m_format == StreamFormat::Gzip) {
        m_crc = crc32_update(m_crc, ByteRef(dst, length));
    }
    return ErrorCode::Ok;
}

Error InflateStream::update(ByteRef chunk) {
    if (m_error != ErrorCode::Ok) return m_error;

    const u8* data = chunk.data();
    const usize len = chunk.size();
    usize pos = 0u;

    auto fail = [&](ErrorCode ec) noexcept -> ErrorCode {
        m_error = ec;
        m_state = State::Failed;
        return ec;
    };

    auto refill = [&]() noexcept {
        while (m_bit_count <= 56 && pos < len) {
            m_bit_buf |= as<u64>(data[pos++]) << as<u32>(m_bit_count);
            m_bit_count += 8;
        }
    };

    auto take_bits = [&](i32 n, u32& val) noexcept -> bool {
        if (m_bit_count < n) refill();
        if (m_bit_count < n) return false;
        val = (n == 0) ? 0u : as<u32>(m_bit_buf & ((u64{1u} << as<u32>(n)) - 1u));
        m_bit_buf >>= as<u32>(n);
        m_bit_count -= n;
        return true;
    };

    auto align_byte_pull = [&](u8& byte_out) noexcept -> bool {
        const i32 disc = m_bit_count & 7;
        if (disc > 0) {
            m_bit_buf >>= as<u32>(disc);
            m_bit_count -= disc;
        }
        if (m_bit_count >= 8) {
            byte_out = as<u8>(m_bit_buf & 0xFFu);
            m_bit_buf >>= 8u;
            m_bit_count -= 8;
            return true;
        }
        if (pos < len) {
            byte_out = data[pos++];
            return true;
        }
        return false;
    };

    // Returns: 1 = decoded sym, 0 = need more input, -1 = invalid data
    auto decode_huff = [&](const StreamHuff& h, i32& sym_out) noexcept -> i32 {
        if (h.empty) return -1;
        if (m_bit_count < 15) refill();
        if (m_bit_count == 0) return 0;

        constexpr u64 kMask = StreamHuff::kPrimarySize - 1u;
        const u32 entry = h.primary[as<usize>(m_bit_buf & kMask)];
        const u32 kind = entry & 0xFFu;
        if (kind == 0u) [[likely]] {
            const i32 clen = as<i32>((entry >> 8u) & 0xFFu);
            if (clen > m_bit_count) return 0;
            m_bit_buf >>= as<u32>(clen);
            m_bit_count -= clen;
            sym_out = as<i32>(entry >> 16u);
            return 1;
        }
        if (kind == 1u) {
            if (m_bit_count <= StreamHuff::kPrimaryBits) return 0;
            const usize off = as<usize>(entry >> 16u);
            const i32 sb = as<i32>((entry >> 8u) & 0xFFu);
            const u64 smask = (u64{1u} << as<u32>(sb)) - 1u;
            const u64 sval = (m_bit_buf >> as<u32>(StreamHuff::kPrimaryBits)) & smask;
            const u32 se = h.sub[off + as<usize>(sval)];
            if ((se & 0xFFu) != 0u) {
                const i32 rem = m_bit_count - StreamHuff::kPrimaryBits;
                if (rem < sb) {
                    const u64 rmask = (u64{1u} << as<u32>(rem)) - 1u;
                    const usize ssz = usize{1u} << as<u32>(sb);
                    const usize step = usize{1u} << as<u32>(rem);
                    for (usize idx = as<usize>(sval & rmask); idx < ssz; idx += step) {
                        if ((h.sub[off + idx] & 0xFFu) == 0u) return 0;
                    }
                }
                return -1;
            }
            const i32 total = StreamHuff::kPrimaryBits + as<i32>((se >> 8u) & 0xFFu);
            if (total > m_bit_count) return 0;
            m_bit_buf >>= as<u32>(total);
            m_bit_count -= total;
            sym_out = as<i32>(se >> 16u);
            return 1;
        }
        if (m_bit_count < StreamHuff::kPrimaryBits) {
            const u64 mask = (u64{1u} << as<u32>(m_bit_count)) - 1u;
            const usize step = usize{1u} << as<u32>(m_bit_count);
            for (usize idx = as<usize>(m_bit_buf & mask); idx < StreamHuff::kPrimarySize; idx += step) {
                if (h.primary[idx] != StreamHuff::kInvalid) return 0;
            }
        }
        return -1;
    };

    while (true) {
        switch (m_state) {
        case State::ZlibHdr: {
            u8 b = 0u;
            while (m_tmp_pos < 2u && align_byte_pull(b)) m_tmp[m_tmp_pos++] = b;
            if (m_tmp_pos < 2u) return ErrorCode::Ok;
            const u8 cmf = m_tmp[0];
            const u8 flg = m_tmp[1];
            if (((as<u32>(cmf) << 8u) + as<u32>(flg)) % 31u != 0u) return fail(ErrorCode::InvalidData);
            if ((cmf & 0x0Fu) != 8u || (cmf >> 4u) > 7u) return fail(ErrorCode::NotSupported);
            if ((flg & 0x20u) != 0u) return fail(ErrorCode::NotSupported);
            m_state = State::BlockHdr;
            break;
        }

        case State::GzipHdrFixed: {
            u8 b = 0u;
            while (m_tmp_pos < 10u && align_byte_pull(b)) {
                m_tmp[m_tmp_pos++] = b;
                m_gz_hcrc = crc32_update(m_gz_hcrc, ByteRef(&b, 1u));
            }
            if (m_tmp_pos < 10u) return ErrorCode::Ok;
            if (m_tmp[0] != 0x1Fu || m_tmp[1] != 0x8Bu) return fail(ErrorCode::InvalidData);
            if (m_tmp[2] != 8u) return fail(ErrorCode::NotSupported);
            m_gz_flg = m_tmp[3];
            if ((m_gz_flg & 0xE0u) != 0u) return fail(ErrorCode::InvalidData);
            m_tmp_pos = 0u;
            if ((m_gz_flg & 0x04u) != 0u) m_state = State::GzipExtraLen;
            else if ((m_gz_flg & 0x08u) != 0u) m_state = State::GzipNameSkip;
            else if ((m_gz_flg & 0x10u) != 0u) m_state = State::GzipCommentSkip;
            else if ((m_gz_flg & 0x02u) != 0u) m_state = State::GzipHcrc;
            else m_state = State::BlockHdr;
            break;
        }

        case State::GzipExtraLen: {
            u8 b = 0u;
            while (m_tmp_pos < 2u && align_byte_pull(b)) {
                m_tmp[m_tmp_pos++] = b;
                m_gz_hcrc = crc32_update(m_gz_hcrc, ByteRef(&b, 1u));
            }
            if (m_tmp_pos < 2u) return ErrorCode::Ok;
            m_stored_rem = as<usize>(m_tmp[0]) | (as<usize>(m_tmp[1]) << 8u);
            m_tmp_pos = 0u;
            m_state = State::GzipExtraSkip;
            break;
        }

        case State::GzipExtraSkip: {
            u8 b = 0u;
            while (m_stored_rem > 0u && align_byte_pull(b)) {
                m_gz_hcrc = crc32_update(m_gz_hcrc, ByteRef(&b, 1u));
                --m_stored_rem;
            }
            if (m_stored_rem > 0u) return ErrorCode::Ok;
            if ((m_gz_flg & 0x08u) != 0u) m_state = State::GzipNameSkip;
            else if ((m_gz_flg & 0x10u) != 0u) m_state = State::GzipCommentSkip;
            else if ((m_gz_flg & 0x02u) != 0u) m_state = State::GzipHcrc;
            else m_state = State::BlockHdr;
            break;
        }

        case State::GzipNameSkip: {
            u8 b = 0u;
            bool done = false;
            while (align_byte_pull(b)) {
                m_gz_hcrc = crc32_update(m_gz_hcrc, ByteRef(&b, 1u));
                if (b == 0u) { done = true; break; }
            }
            if (!done) return ErrorCode::Ok;
            if ((m_gz_flg & 0x10u) != 0u) m_state = State::GzipCommentSkip;
            else if ((m_gz_flg & 0x02u) != 0u) m_state = State::GzipHcrc;
            else m_state = State::BlockHdr;
            break;
        }

        case State::GzipCommentSkip: {
            u8 b = 0u;
            bool done = false;
            while (align_byte_pull(b)) {
                m_gz_hcrc = crc32_update(m_gz_hcrc, ByteRef(&b, 1u));
                if (b == 0u) { done = true; break; }
            }
            if (!done) return ErrorCode::Ok;
            m_state = ((m_gz_flg & 0x02u) != 0u) ? State::GzipHcrc : State::BlockHdr;
            break;
        }

        case State::GzipHcrc: {
            u8 b = 0u;
            while (m_tmp_pos < 2u && align_byte_pull(b)) m_tmp[m_tmp_pos++] = b;
            if (m_tmp_pos < 2u) return ErrorCode::Ok;
            const u16 exp = as<u16>(as<u16>(m_tmp[0]) | (as<u16>(m_tmp[1]) << 8u));
            if (exp != as<u16>(m_gz_hcrc & 0xFFFFu)) return fail(ErrorCode::InvalidData);
            m_tmp_pos = 0u;
            m_state = State::BlockHdr;
            break;
        }

        case State::BlockHdr: {
            u32 hdr = 0u;
            if (!take_bits(3, hdr)) return ErrorCode::Ok;
            m_bfinal = (hdr & 1u) != 0u;
            const u32 btype = hdr >> 1u;
            if (btype == 0u) {
                m_tmp_pos = 0u;
                m_state = State::StoredHdr;
            } else if (btype == 1u) {
                u8 lit_lens[288];
                for (i32 i = 0; i <= 143; ++i) lit_lens[i] = 8u;
                for (i32 i = 144; i <= 255; ++i) lit_lens[i] = 9u;
                for (i32 i = 256; i <= 279; ++i) lit_lens[i] = 7u;
                for (i32 i = 280; i <= 287; ++i) lit_lens[i] = 8u;
                u8 dist_lens[32];
                for (i32 i = 0; i < 32; ++i) dist_lens[i] = 5u;
                [[maybe_unused]] const ErrorCode e1 = m_lit_tree.build(ByteRef(lit_lens, 288u));
                [[maybe_unused]] const ErrorCode e2 = m_dist_tree.build(ByteRef(dist_lens, 32u));
                m_state = State::DecodeLitLen;
            } else if (btype == 2u) {
                m_state = State::DynHdr;
            } else {
                return fail(ErrorCode::InvalidData);
            }
            break;
        }

        case State::StoredHdr: {
            u8 b = 0u;
            while (m_tmp_pos < 4u && align_byte_pull(b)) m_tmp[m_tmp_pos++] = b;
            if (m_tmp_pos < 4u) return ErrorCode::Ok;
            const u16 blen = as<u16>(as<u16>(m_tmp[0]) | (as<u16>(m_tmp[1]) << 8u));
            const u16 nlen = as<u16>(as<u16>(m_tmp[2]) | (as<u16>(m_tmp[3]) << 8u));
            if (as<u16>(blen ^ 0xFFFFu) != nlen) return fail(ErrorCode::InvalidData);
            m_stored_rem = as<usize>(blen);
            m_tmp_pos = 0u;
            m_state = State::StoredBody;
            break;
        }

        case State::StoredBody: {
            u8 b = 0u;
            while (m_stored_rem > 0u && align_byte_pull(b)) {
                const ErrorCode ec = emit_byte(b);
                if (ec != ErrorCode::Ok) return ec;
                --m_stored_rem;
            }
            if (m_stored_rem > 0u) return ErrorCode::Ok;
            if (m_bfinal) {
                m_tmp_pos = 0u;
                if (m_format == StreamFormat::Zlib) m_state = State::ZlibTrailer;
                else if (m_format == StreamFormat::Gzip) m_state = State::GzipTrailer;
                else { m_finished = true; m_state = State::Done; }
            } else {
                m_state = State::BlockHdr;
            }
            break;
        }

        case State::DynHdr: {
            u32 bits = 0u;
            if (!take_bits(14, bits)) return ErrorCode::Ok;
            m_hlit = as<i32>(bits & 0x1Fu) + 257;
            m_hdist = as<i32>((bits >> 5u) & 0x1Fu) + 1;
            m_hclen = as<i32>((bits >> 10u) & 0x0Fu) + 4;
            if (m_hlit > 286 || m_hdist > 30) return fail(ErrorCode::InvalidData);
            for (usize i = 0u; i < 19u; ++i) m_cl_lens[i] = 0u;
            m_cl_idx = 0;
            m_state = State::DynClLens;
            break;
        }

        case State::DynClLens: {
            while (m_cl_idx < m_hclen) {
                u32 v = 0u;
                if (!take_bits(3, v)) return ErrorCode::Ok;
                m_cl_lens[as<usize>(kCodeLengthOrder[m_cl_idx++])] = as<u8>(v);
            }
            const ErrorCode ec = m_cl_tree.build(ByteRef(m_cl_lens.data(), 19u));
            if (ec != ErrorCode::Ok) return fail(ec);
            for (usize i = 0u; i < 320u; ++i) m_all_lens[i] = 0u;
            m_lens_idx = 0;
            m_pending_cl_sym = -1;
            m_state = State::DynCodeLens;
            break;
        }

        case State::DynCodeLens: {
            const i32 total = m_hlit + m_hdist;
            while (m_lens_idx < total) {
                if (m_pending_cl_sym < 0) {
                    i32 sym = 0;
                    const i32 rc = decode_huff(m_cl_tree, sym);
                    if (rc == 0) return ErrorCode::Ok;
                    if (rc < 0) return fail(ErrorCode::InvalidData);
                    if (sym < 16) {
                        m_all_lens[as<usize>(m_lens_idx++)] = as<u8>(sym);
                        continue;
                    }
                    m_pending_cl_sym = sym;
                }
                const i32 sym = m_pending_cl_sym;
                if (sym == 16) {
                    if (m_lens_idx == 0) return fail(ErrorCode::InvalidData);
                    u32 ex = 0u;
                    if (!take_bits(2, ex)) return ErrorCode::Ok;
                    const i32 rep = as<i32>(ex) + 3;
                    if (m_lens_idx + rep > total) return fail(ErrorCode::InvalidData);
                    const u8 prev = m_all_lens[as<usize>(m_lens_idx - 1)];
                    for (i32 r = 0; r < rep; ++r) m_all_lens[as<usize>(m_lens_idx++)] = prev;
                } else if (sym == 17 || sym == 18) {
                    const i32 ebits = (sym == 17) ? 3 : 7;
                    const i32 base = (sym == 17) ? 3 : 11;
                    u32 ex = 0u;
                    if (!take_bits(ebits, ex)) return ErrorCode::Ok;
                    const i32 rep = as<i32>(ex) + base;
                    if (m_lens_idx + rep > total) return fail(ErrorCode::InvalidData);
                    for (i32 r = 0; r < rep; ++r) m_all_lens[as<usize>(m_lens_idx++)] = 0u;
                } else {
                    return fail(ErrorCode::InvalidData);
                }
                m_pending_cl_sym = -1;
            }
            if (m_all_lens[256] == 0u) return fail(ErrorCode::InvalidData);
            ErrorCode ec = m_lit_tree.build(ByteRef(m_all_lens.data(), as<usize>(m_hlit)));
            if (ec != ErrorCode::Ok) return fail(ec);
            ec = m_dist_tree.build(ByteRef(m_all_lens.data() + m_hlit, as<usize>(m_hdist)), true);
            if (ec != ErrorCode::Ok) return fail(ec);
            m_state = State::DecodeLitLen;
            break;
        }

        case State::DecodeLitLen: {
            i32 sym = 0;
            const i32 rc = decode_huff(m_lit_tree, sym);
            if (rc == 0) return ErrorCode::Ok;
            if (rc < 0) return fail(ErrorCode::InvalidData);
            if (sym < 256) [[likely]] {
                const ErrorCode ec = emit_byte(as<u8>(sym));
                if (ec != ErrorCode::Ok) return ec;
            } else if (sym == 256) {
                if (m_bfinal) {
                    m_tmp_pos = 0u;
                    if (m_format == StreamFormat::Zlib) m_state = State::ZlibTrailer;
                    else if (m_format == StreamFormat::Gzip) m_state = State::GzipTrailer;
                    else { m_finished = true; m_state = State::Done; }
                } else {
                    m_state = State::BlockHdr;
                }
            } else if (sym <= 285) {
                m_pending_len_idx = sym - 257;
                m_state = State::DecodeLenExtra;
            } else {
                return fail(ErrorCode::InvalidData);
            }
            break;
        }

        case State::DecodeLenExtra: {
            const i32 ebits = kExtraLengthBits[m_pending_len_idx];
            u32 ex = 0u;
            if (ebits > 0 && !take_bits(ebits, ex)) return ErrorCode::Ok;
            m_pending_length = as<usize>(kLengthBase[m_pending_len_idx]) + as<usize>(ex);
            m_state = State::DecodeDist;
            break;
        }

        case State::DecodeDist: {
            i32 dsym = 0;
            const i32 rc = decode_huff(m_dist_tree, dsym);
            if (rc == 0) return ErrorCode::Ok;
            if (rc < 0 || dsym < 0 || dsym >= 30) return fail(ErrorCode::InvalidData);
            m_pending_dist_sym = dsym;
            m_state = State::DecodeDistExtra;
            break;
        }

        case State::DecodeDistExtra: {
            const i32 ebits = kExtraDistBits[m_pending_dist_sym];
            u32 ex = 0u;
            if (ebits > 0 && !take_bits(ebits, ex)) return ErrorCode::Ok;
            const usize dist = as<usize>(kDistBase[m_pending_dist_sym]) + as<usize>(ex);
            const ErrorCode ec = emit_match(m_pending_length, dist);
            if (ec != ErrorCode::Ok) return ec;
            m_state = State::DecodeLitLen;
            break;
        }

        case State::ZlibTrailer: {
            u8 b = 0u;
            while (m_tmp_pos < 4u && align_byte_pull(b)) m_tmp[m_tmp_pos++] = b;
            if (m_tmp_pos < 4u) return ErrorCode::Ok;
            const u32 exp_adler = (as<u32>(m_tmp[0]) << 24u) | (as<u32>(m_tmp[1]) << 16u) |
                                  (as<u32>(m_tmp[2]) << 8u) | as<u32>(m_tmp[3]);
            if (exp_adler != m_adler) return fail(ErrorCode::InvalidData);
            m_finished = true;
            m_state = State::Done;
            break;
        }

        case State::GzipTrailer: {
            u8 b = 0u;
            while (m_tmp_pos < 8u && align_byte_pull(b)) m_tmp[m_tmp_pos++] = b;
            if (m_tmp_pos < 8u) return ErrorCode::Ok;
            const u32 exp_crc = as<u32>(m_tmp[0]) | (as<u32>(m_tmp[1]) << 8u) |
                                (as<u32>(m_tmp[2]) << 16u) | (as<u32>(m_tmp[3]) << 24u);
            const u32 exp_isize = as<u32>(m_tmp[4]) | (as<u32>(m_tmp[5]) << 8u) |
                                  (as<u32>(m_tmp[6]) << 16u) | (as<u32>(m_tmp[7]) << 24u);
            if (exp_crc != m_crc || exp_isize != as<u32>(as<u64>(m_member_out) & 0xFFFFFFFFull)) {
                return fail(ErrorCode::InvalidData);
            }
            m_finished = true;
            m_state = State::GzipNextMember;
            break;
        }

        case State::GzipNextMember: {
            u8 b = 0u;
            if (!align_byte_pull(b)) return ErrorCode::Ok;
            // Start of next concatenated GZIP member
            reset_for_next_gzip_member();
            m_tmp[0] = b;
            m_tmp_pos = 1u;
            m_gz_hcrc = crc32_update(0u, ByteRef(&b, 1u));
            break;
        }

        case State::Done:
            return ErrorCode::Ok;

        case State::Failed:
            return m_error;
        }
    }
}

Array<u8> InflateStream::take_output() {
    Array<u8> res(keel::move(m_out));
    m_out = Array<u8>(m_alloc);
    return res;
}

Result<Array<u8>> InflateStream::finish() {
    if (m_error != ErrorCode::Ok) return m_error;
    if (!m_finished) {
        m_error = ErrorCode::EndOfFile;
        m_state = State::Failed;
        return m_error;
    }
    return take_output();
}

} // namespace keel::compress
