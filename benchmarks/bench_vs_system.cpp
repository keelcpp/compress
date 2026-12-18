#include "keel/array.h"
#include "keel/bits.h"
#include "keel/compress.h"
#include "keel/core.h"
#include "keel/dynlib.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/memory.h"
#include "keel/string.h"
#include "keel/sysinfo.h"
#include "keel/time.h"

namespace {

using namespace keel;
using namespace keel::compress;

#if defined(_WIN32)
using ZlibULong = u32;
#else
using ZlibULong = usize;
#endif

struct SystemLibs {
    DynLib zlib{};
    DynLib deflate{};
    DynLib lz4{};
    DynLib xxhash{};

    // zlib
    ZlibULong (*z_crc32)(ZlibULong crc, const u8* buf, u32 len) = nullptr;
    ZlibULong (*z_adler32)(ZlibULong adler, const u8* buf, u32 len) = nullptr;
    i32 (*z_compress2)(u8* dst, ZlibULong* dst_len, const u8* src, ZlibULong src_len, i32 level) = nullptr;
    i32 (*z_uncompress)(u8* dst, ZlibULong* dst_len, const u8* src, ZlibULong src_len) = nullptr;

    // libdeflate
    u32 (*ld_crc32)(u32 crc, const void* buf, usize len) = nullptr;
    u32 (*ld_adler32)(u32 adler, const void* buf, usize len) = nullptr;
    void* (*ld_alloc_compressor)(i32 level) = nullptr;
    void (*ld_free_compressor)(void* c) = nullptr;
    usize (*ld_zlib_compress)(void* c, const void* in, usize in_n, void* out, usize out_cap) = nullptr;
    usize (*ld_gzip_compress)(void* c, const void* in, usize in_n, void* out, usize out_cap) = nullptr;
    void* (*ld_alloc_decompressor)() = nullptr;
    void (*ld_free_decompressor)(void* d) = nullptr;
    i32 (*ld_zlib_decompress)(void* d, const void* in, usize in_n, void* out, usize out_cap, usize* actual_out) =
        nullptr;
    i32 (*ld_gzip_decompress)(void* d, const void* in, usize in_n, void* out, usize out_cap, usize* actual_out) =
        nullptr;

    // liblz4
    i32 (*lz4_compress_default)(const char* src, char* dst, i32 src_size, i32 dst_cap) = nullptr;
    i32 (*lz4_decompress_safe)(const char* src, char* dst, i32 comp_size, i32 dst_cap) = nullptr;
    usize (*lz4f_compress_frame_bound)(usize src_size, const void* prefs) = nullptr;
    usize (*lz4f_compress_frame)(void* dst, usize dst_cap, const void* src, usize src_size, const void* prefs) =
        nullptr;

    // libxxhash
    u32 (*xxh32)(const void* input, usize len, u32 seed) = nullptr;
    u64 (*xxh64)(const void* input, usize len, u64 seed) = nullptr;

    static DynLib try_open_any(ArrayRef<StringRef> names) {
        for (usize i = 0u; i < names.size(); ++i) {
            auto res = DynLib::open(names[i]);
            if (res.is_ok()) return keel::move(res.value());
        }
        return DynLib{};
    }

    void load() {
        const StringRef zlib_names[] = {"libz.so.1", "libz.so", "libz.dylib", "zlib1.dll"};
        zlib = try_open_any(zlib_names);
        if (zlib.is_open()) {
            z_crc32 = zlib.symbol<decltype(z_crc32)>("crc32");
            z_adler32 = zlib.symbol<decltype(z_adler32)>("adler32");
            z_compress2 = zlib.symbol<decltype(z_compress2)>("compress2");
            z_uncompress = zlib.symbol<decltype(z_uncompress)>("uncompress");
        }

        const StringRef ld_names[] = {"libdeflate.so.0", "libdeflate.so", "libdeflate.dylib", "libdeflate.dll"};
        deflate = try_open_any(ld_names);
        if (deflate.is_open()) {
            ld_crc32 = deflate.symbol<decltype(ld_crc32)>("libdeflate_crc32");
            ld_adler32 = deflate.symbol<decltype(ld_adler32)>("libdeflate_adler32");
            ld_alloc_compressor = deflate.symbol<decltype(ld_alloc_compressor)>("libdeflate_alloc_compressor");
            ld_free_compressor = deflate.symbol<decltype(ld_free_compressor)>("libdeflate_free_compressor");
            ld_zlib_compress = deflate.symbol<decltype(ld_zlib_compress)>("libdeflate_zlib_compress");
            ld_gzip_compress = deflate.symbol<decltype(ld_gzip_compress)>("libdeflate_gzip_compress");
            ld_alloc_decompressor = deflate.symbol<decltype(ld_alloc_decompressor)>("libdeflate_alloc_decompressor");
            ld_free_decompressor = deflate.symbol<decltype(ld_free_decompressor)>("libdeflate_free_decompressor");
            ld_zlib_decompress = deflate.symbol<decltype(ld_zlib_decompress)>("libdeflate_zlib_decompress");
            ld_gzip_decompress = deflate.symbol<decltype(ld_gzip_decompress)>("libdeflate_gzip_decompress");
        }

        const StringRef lz4_names[] = {"liblz4.so.1", "liblz4.so", "liblz4.dylib", "liblz4.dll"};
        lz4 = try_open_any(lz4_names);
        if (lz4.is_open()) {
            lz4_compress_default = lz4.symbol<decltype(lz4_compress_default)>("LZ4_compress_default");
            lz4_decompress_safe = lz4.symbol<decltype(lz4_decompress_safe)>("LZ4_decompress_safe");
            lz4f_compress_frame_bound = lz4.symbol<decltype(lz4f_compress_frame_bound)>("LZ4F_compressFrameBound");
            lz4f_compress_frame = lz4.symbol<decltype(lz4f_compress_frame)>("LZ4F_compressFrame");
        }

        const StringRef xxh_names[] = {"libxxhash.so.0", "libxxhash.so", "libxxhash.dylib", "libxxhash.dll"};
        xxhash = try_open_any(xxh_names);
        if (xxhash.is_open()) {
            xxh32 = xxhash.symbol<decltype(xxh32)>("XXH32");
            xxh64 = xxhash.symbol<decltype(xxh64)>("XXH64");
        }
    }
};

volatile u64 g_sink = 0u;

template <typename Fn>
f64 measure_mb_per_sec(usize bytes_per_iter, u64 min_time_ns, Fn&& fn) {
    // Warmup
    fn();
    fn();

    u64 batch = 1u;
    while (true) {
        const u64 t0 = monotonic_ns();
        for (u64 i = 0u; i < batch; ++i) {
            fn();
        }
        const u64 dt = monotonic_ns() - t0;
        if (dt >= 15'000'000ULL) break; // >= 15 ms calibration
        batch *= 2u;
        if (batch >= (1ULL << 20)) break;
    }

    u64 best_ns = Limits<u64>::kMax;
    u64 elapsed_total = 0u;
    u32 trials = 0u;
    while (trials < 3u || elapsed_total < min_time_ns) {
        const u64 t0 = monotonic_ns();
        for (u64 i = 0u; i < batch; ++i) {
            fn();
        }
        const u64 dt = monotonic_ns() - t0;
        if (dt < best_ns) best_ns = dt;
        elapsed_total += dt;
        ++trials;
        if (trials >= 9u) break;
    }

    const f64 total_bytes = as<f64>(bytes_per_iter) * as<f64>(batch);
    const f64 secs = as<f64>(best_ns) * 1e-9;
    return (total_bytes / secs) * 1e-6; // MB/s (10^6 bytes/s)
}

Array<u8> make_json_corpus(usize target_size) {
    Array<u8> out;
    out.reserve(target_size + 256u);
    const StringRef keys[] = {
        "{\"ts\":17331000", ",\"level\":\"INFO\",\"service\":\"telemetry-gateway\",\"host\":\"node-",
        "\",\"trace_id\":\"4bf92f3577b34da6a3ce929d0e0e4736\",\"latency_us\":",
        ",\"bytes_in\":", ",\"status\":200,\"ok\":true,\"tags\":[\"prod\",\"eu-central\",\"v2\"]}\n"
    };
    u32 rng = 0x12345678u;
    u32 seq = 0u;
    while (out.size() < target_size) {
        rng = rng * 1664525u + 1013904223u;
        auto append_str = [&](StringRef s) {
            out.append(ByteRef(reinterpret_cast<const u8*>(s.data()), s.size()));
        };
        auto append_u32 = [&](u32 v) {
            auto buf = format_fixed<16>("{}", v);
            append_str(buf.as_ref());
        };
        append_str(keys[0]);
        append_u32(seq % 100u);
        append_str(keys[1]);
        append_u32((rng >> 24u) & 31u);
        append_str(keys[2]);
        append_u32(50u + ((rng >> 12u) & 2047u));
        append_str(keys[3]);
        append_u32(128u + (rng & 8191u));
        append_str(keys[4]);
        ++seq;
    }
    out.resize(target_size);
    return out;
}

Array<u8> make_binary_struct_corpus(usize target_size) {
    Array<u8> out(target_size);
    u8* p = out.data();
    u32 rng = 0x9E3779B9u;
    usize i = 0u;
    while (i + 32u <= target_size) {
        rng = rng * 1664525u + 1013904223u;
        const u32 kind = (rng >> 28u) & 7u;
        if (kind < 3u) {
            // Structured sensor packet with slowly varying header + fields
            write_le32(p + i + 0u, 0xA55A0100u | (kind & 0xFFu));
            write_le32(p + i + 4u, as<u32>(i / 32u));
            write_le64(p + i + 8u, 0x3FF0000000000000ULL | (as<u64>(rng & 0xFFFFu) << 20u));
            write_le64(p + i + 16u, 0x4024000000000000ULL | (as<u64>((rng >> 8u) & 0xFFFFu) << 20u));
            write_le64(p + i + 24u, 0x0000000100000002ULL);
        } else if (kind < 5u && i >= 256u) {
            // Back-reference with minor mutation
            const usize dist = 32u * (1u + ((rng >> 16u) & 7u));
            mem_copy(p + i, p + i - dist, 32u);
            p[i + 29u] = as<u8>(rng & 0xFFu);
        } else {
            // Short period pattern (period 4) or zero-padded fields
            const u32 pat = (kind == 5u) ? 0u : (0x01020300u | ((rng >> 20u) & 0x0Fu));
            for (usize k = 0u; k < 32u; k += 4u) {
                write_le32(p + i + k, pat);
            }
        }
        i += 32u;
    }
    while (i < target_size) {
        p[i++] = 0x42u;
    }
    return out;
}

Array<u8> make_rle_corpus(usize target_size) {
    Array<u8> out(target_size);
    u8* p = out.data();
    usize i = 0u;
    u32 block = 0u;
    while (i < target_size) {
        const usize rem = target_size - i;
        const usize run = keel::min<usize>(rem, 1024u);
        const u32 mode = block & 3u;
        if (mode == 0u) {
            mem_set(p + i, as<u8>(block & 0xFFu), run);
        } else if (mode == 1u) {
            // Period-4 overlapping pattern (dist == 4 < match_len)
            for (usize k = 0u; k < run; ++k) {
                p[i + k] = as<u8>((k & 3u) + (block & 7u));
            }
        } else if (mode == 2u) {
            // Period-7 overlapping pattern
            for (usize k = 0u; k < run; ++k) {
                p[i + k] = as<u8>((k % 7u) + 65u);
            }
        } else {
            // Period-12 overlapping pattern
            for (usize k = 0u; k < run; ++k) {
                p[i + k] = as<u8>((k % 12u) + 97u);
            }
        }
        i += run;
        ++block;
    }
    return out;
}

void print_row(StringRef name, f64 keel_mbs, StringRef ref1_name, f64 ref1_mbs,
               StringRef ref2_name = {}, f64 ref2_mbs = 0.0, StringRef extra = {}) {
    if (ref1_mbs > 0.0 && ref2_mbs > 0.0) {
        keel::println("  {:<28} {:>9.1f} MB/s | {}: {:>8.1f} ({:>5.2f}x) | {}: {:>8.1f} ({:>5.2f}x) {}",
                      name, keel_mbs, ref1_name, ref1_mbs, keel_mbs / ref1_mbs,
                      ref2_name, ref2_mbs, keel_mbs / ref2_mbs, extra);
    } else if (ref1_mbs > 0.0) {
        keel::println("  {:<28} {:>9.1f} MB/s | {}: {:>8.1f} ({:>5.2f}x) {}",
                      name, keel_mbs, ref1_name, ref1_mbs, keel_mbs / ref1_mbs, extra);
    } else {
        keel::println("  {:<28} {:>9.1f} MB/s {}", name, keel_mbs, extra);
    }
}

} // namespace

int main() {
    SystemLibs sys;
    sys.load();

    const CpuTopology& topo = sys_cpu_topology();
    const CpuFeatures& feat = sys_cpu_features();
    const String brand = sys_cpu_brand();

    keel::println("==============================================================================================");
    keel::println("keel::compress Benchmark Suite");
    keel::println("CPU: {} ({} physical / {} logical cores, max SIMD = {} B, AVX2={}, AVX512={})",
                  brand, topo.physical_cores, topo.logical_cores, feat.max_simd_bytes,
                  feat.x86.avx2 ? "yes" : "no", feat.x86.avx512f ? "yes" : "no");
    keel::println("Reference libs loaded: zlib={} | libdeflate={} | liblz4={} | libxxhash={}",
                  sys.zlib.is_open() ? "yes" : "no",
                  sys.deflate.is_open() ? "yes" : "no",
                  sys.lz4.is_open() ? "yes" : "no",
                  sys.xxhash.is_open() ? "yes" : "no");
    keel::println("==============================================================================================");

    constexpr usize kSize = 1024u * 1024u; // 1 MiB
    constexpr u64 kMinBenchNs = 80'000'000ULL;

    const Array<u8> json_data = make_json_corpus(kSize);
    const Array<u8> bin_data = make_binary_struct_corpus(kSize);
    const Array<u8> rle_data = make_rle_corpus(kSize);

    // -----------------------------------------------------------------------
    // 1. Checksums & Hashes (1 MiB buffer)
    // -----------------------------------------------------------------------
    keel::println("\n[1] Checksums & Hashes (1 MiB)");
    {
        const f64 k_crc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            g_sink = crc32(json_data);
        });
        f64 z_crc = 0.0;
        if (sys.z_crc32) {
            z_crc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.z_crc32(0u, json_data.data(), as<u32>(json_data.size()));
            });
        }
        f64 ld_crc = 0.0;
        if (sys.ld_crc32) {
            ld_crc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.ld_crc32(0u, json_data.data(), json_data.size());
            });
        }
        print_row("CRC-32 (IEEE)", k_crc, "zlib", z_crc, "libdeflate", ld_crc);

        const f64 k_crc32c = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            g_sink = crc32c(json_data);
        });
        print_row("CRC-32C (Castagnoli)", k_crc32c, "", 0.0);

        const f64 k_adler = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            g_sink = adler32(json_data);
        });
        f64 z_adler = 0.0;
        if (sys.z_adler32) {
            z_adler = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.z_adler32(1u, json_data.data(), as<u32>(json_data.size()));
            });
        }
        f64 ld_adler = 0.0;
        if (sys.ld_adler32) {
            ld_adler = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.ld_adler32(1u, json_data.data(), json_data.size());
            });
        }
        print_row("Adler-32", k_adler, "zlib", z_adler, "libdeflate", ld_adler);

        const f64 k_xxh32 = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            g_sink = xxhash32(json_data, 0u);
        });
        f64 ref_xxh32 = 0.0;
        if (sys.xxh32) {
            ref_xxh32 = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.xxh32(json_data.data(), json_data.size(), 0u);
            });
        }
        print_row("XXH32", k_xxh32, "libxxhash", ref_xxh32);

        const f64 k_xxh64 = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            g_sink = xxhash64(json_data, 0u);
        });
        f64 ref_xxh64 = 0.0;
        if (sys.xxh64) {
            ref_xxh64 = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                g_sink = sys.xxh64(json_data.data(), json_data.size(), 0u);
            });
        }
        print_row("XXH64", k_xxh64, "libxxhash", ref_xxh64);
    }

    // -----------------------------------------------------------------------
    // 2. LZ4 Block & Frame (JSON, Binary, RLE)
    // -----------------------------------------------------------------------
    keel::println("\n[2] LZ4 Block & Frame (1 MiB)");
    const struct {
        StringRef label;
        ByteRef data;
    } corpora[] = {
        {"json", json_data.as_ref()},
        {"binary", bin_data.as_ref()},
        {"rle", rle_data.as_ref()},
    };

    for (usize c = 0u; c < 3u; ++c) {
        const ByteRef src = corpora[c].data;
        const StringRef cname = corpora[c].label;

        Array<u8> comp_buf(lz4_compress_bound(src.size()));
        Array<u8> dec_buf(src.size());
        usize k_comp_sz = 0u;

        const f64 k_enc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
            auto r = lz4_compress_block_into(src, comp_buf);
            k_comp_sz = r.value();
            g_sink = k_comp_sz;
        });

        f64 ref_enc = 0.0;
        usize ref_comp_sz = 0u;
        Array<u8> ref_comp_buf(lz4_compress_bound(src.size()));
        if (sys.lz4_compress_default) {
            ref_enc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                const i32 n = sys.lz4_compress_default(
                    reinterpret_cast<const char*>(src.data()),
                    reinterpret_cast<char*>(ref_comp_buf.data()),
                    as<i32>(src.size()),
                    as<i32>(ref_comp_buf.size()));
                ref_comp_sz = as<usize>(n);
                g_sink = ref_comp_sz;
            });
        }

        const auto enc_label = format_fixed<40>("LZ4 block enc ({})", cname);
        const auto ratio_info = format_fixed<48>("[ratio {:.1f}% vs {:.1f}%]",
                                                 100.0 * as<f64>(k_comp_sz) / as<f64>(src.size()),
                                                 ref_comp_sz > 0u ? (100.0 * as<f64>(ref_comp_sz) / as<f64>(src.size())) : 0.0);
        print_row(enc_label.as_ref(), k_enc, "liblz4", ref_enc, {}, 0.0, ratio_info.as_ref());

        // Decompress identical stream (keel compressed block) in both keel & liblz4
        const ByteRef comp_slice = comp_buf.slice(0u, k_comp_sz);
        const f64 k_dec_into = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
            auto r = lz4_decompress_block_into(comp_slice, dec_buf);
            g_sink = r.value();
        });
        f64 ref_dec = 0.0;
        if (sys.lz4_decompress_safe) {
            ref_dec = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                const i32 n = sys.lz4_decompress_safe(
                    reinterpret_cast<const char*>(comp_slice.data()),
                    reinterpret_cast<char*>(dec_buf.data()),
                    as<i32>(comp_slice.size()),
                    as<i32>(dec_buf.size()));
                g_sink = as<u64>(n);
            });
        }
        const auto dec_label = format_fixed<40>("LZ4 block dec_into ({})", cname);
        print_row(dec_label.as_ref(), k_dec_into, "liblz4", ref_dec);

        const f64 k_dec_alloc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
            auto r = lz4_decompress_block(comp_slice, src.size());
            g_sink = r.value().size();
        });
        const auto dec_a_label = format_fixed<40>("LZ4 block dec_alloc ({})", cname);
        print_row(dec_a_label.as_ref(), k_dec_alloc, "liblz4", ref_dec);
    }

    // LZ4 Frame (JSON 1 MiB — apples-to-apples without content checksum matching LZ4F default, plus with XXH32)
    {
        Lz4FrameOptions fopts_no_crc{};
        fopts_no_crc.content_checksum = false;
        const Array<u8> k_frame_nocrc = lz4_frame_compress(json_data, fopts_no_crc);
        Array<u8> k_fbuf(kSize + 1024u);

        Array<u8> k_fenc_buf(lz4_compress_bound(kSize) + 64u);
        const f64 k_fenc_into = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            auto r = lz4_frame_compress_into(json_data, fopts_no_crc, k_fenc_buf);
            g_sink = r.value();
        });
        const f64 k_fenc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            Array<u8> f = lz4_frame_compress(json_data, fopts_no_crc);
            g_sink = f.size();
        });
        f64 ref_fenc = 0.0;
        if (sys.lz4f_compress_frame && sys.lz4f_compress_frame_bound) {
            const usize bound = sys.lz4f_compress_frame_bound(json_data.size(), nullptr);
            Array<u8> fbuf(bound);
            ref_fenc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                const usize n = sys.lz4f_compress_frame(fbuf.data(), fbuf.size(),
                                                        json_data.data(), json_data.size(), nullptr);
                g_sink = n;
            });
        }
        print_row("LZ4 frame enc_into (json)", k_fenc_into, "liblz4", ref_fenc);
        print_row("LZ4 frame enc (json)", k_fenc, "liblz4", ref_fenc);

        const f64 k_fdec_into = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            auto d = lz4_frame_decompress_into(k_frame_nocrc, MutByteRef(k_fbuf).slice(0u, kSize));
            g_sink = d.value();
        });
        print_row("LZ4 frame dec_into (json)", k_fdec_into, "", 0.0);

        const Array<u8> k_frame_crc = lz4_frame_compress(json_data);
        const f64 k_fdec_crc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            auto d = lz4_frame_decompress(k_frame_crc);
            g_sink = d.value().size();
        });
        print_row("LZ4 frame dec+xxh32 (json)", k_fdec_crc, "", 0.0);
    }

    // -----------------------------------------------------------------------
    // 3. Deflate / ZLIB / GZIP (Levels 1 & 6, JSON & Binary)
    // -----------------------------------------------------------------------
    keel::println("\n[3] ZLIB & GZIP (1 MiB)");
    void* ld_comp_1 = sys.ld_alloc_compressor ? sys.ld_alloc_compressor(1) : nullptr;
    void* ld_comp_6 = sys.ld_alloc_compressor ? sys.ld_alloc_compressor(6) : nullptr;
    void* ld_decomp = sys.ld_alloc_decompressor ? sys.ld_alloc_decompressor() : nullptr;

    for (usize c = 0u; c < 2u; ++c) {
        const ByteRef src = corpora[c].data;
        const StringRef cname = corpora[c].label;

        for (i32 lvl : {1, 6}) {
            void* ld_c = (lvl == 1) ? ld_comp_1 : ld_comp_6;
            Array<u8> k_zcomp = zlib_compress(src, lvl);

            const f64 k_enc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                Array<u8> z = zlib_compress(src, lvl);
                g_sink = z.size();
            });

            f64 z_enc = 0.0;
            usize z_sz = 0u;
            Array<u8> z_buf(zlib_compress_bound(src.size()));
            if (sys.z_compress2) {
                z_enc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                    ZlibULong dlen = as<ZlibULong>(z_buf.size());
                    keel::discard(sys.z_compress2(z_buf.data(), &dlen, src.data(), as<ZlibULong>(src.size()), lvl));
                    z_sz = as<usize>(dlen);
                    g_sink = z_sz;
                });
            }

            f64 ld_enc = 0.0;
            usize ld_sz = 0u;
            Array<u8> ld_buf(zlib_compress_bound(src.size()));
            if (ld_c && sys.ld_zlib_compress) {
                ld_enc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                    ld_sz = sys.ld_zlib_compress(ld_c, src.data(), src.size(), ld_buf.data(), ld_buf.size());
                    g_sink = ld_sz;
                });
            }

            const auto elab = format_fixed<40>("ZLIB enc L{} ({})", lvl, cname);
            const auto rinfo = format_fixed<56>("[ratio k={:.1f}% z={:.1f}% ld={:.1f}%]",
                                                100.0 * as<f64>(k_zcomp.size()) / as<f64>(src.size()),
                                                z_sz > 0u ? 100.0 * as<f64>(z_sz) / as<f64>(src.size()) : 0.0,
                                                ld_sz > 0u ? 100.0 * as<f64>(ld_sz) / as<f64>(src.size()) : 0.0);
            print_row(elab.as_ref(), k_enc, "zlib", z_enc, "libdeflate", ld_enc, rinfo.as_ref());

            // Decompress identical stream (`k_zcomp`) across keel, zlib, and libdeflate
            Array<u8> dec_out(src.size());
            const f64 k_dec_into = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                auto r = zlib_decompress_into(k_zcomp, dec_out);
                g_sink = r.value();
            });
            const f64 k_dec_alloc = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                InflateOptions iopts{};
                iopts.expected_size_hint = src.size();
                auto r = zlib_decompress(k_zcomp, iopts);
                g_sink = r.value().size();
            });

            f64 z_dec = 0.0;
            if (sys.z_uncompress) {
                z_dec = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                    ZlibULong dlen = as<ZlibULong>(dec_out.size());
                    keel::discard(sys.z_uncompress(dec_out.data(), &dlen, k_zcomp.data(), as<ZlibULong>(k_zcomp.size())));
                    g_sink = as<u64>(dlen);
                });
            }
            f64 ld_dec = 0.0;
            if (ld_decomp && sys.ld_zlib_decompress) {
                ld_dec = measure_mb_per_sec(src.size(), kMinBenchNs, [&]() {
                    usize actual = 0u;
                    keel::discard(sys.ld_zlib_decompress(ld_decomp, k_zcomp.data(), k_zcomp.size(),
                                                          dec_out.data(), dec_out.size(), &actual));
                    g_sink = actual;
                });
            }

            const auto dlab_into = format_fixed<40>("ZLIB dec_into L{} ({})", lvl, cname);
            print_row(dlab_into.as_ref(), k_dec_into, "zlib", z_dec, "libdeflate", ld_dec);
            const auto dlab_alloc = format_fixed<40>("ZLIB dec_alloc L{} ({})", lvl, cname);
            print_row(dlab_alloc.as_ref(), k_dec_alloc, "zlib", z_dec, "libdeflate", ld_dec);
        }
    }

    // GZIP L6 (JSON 1 MiB)
    {
        const Array<u8> k_gz = gzip_compress(json_data, 6);
        const f64 k_gz_enc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            Array<u8> g = gzip_compress(json_data, 6);
            g_sink = g.size();
        });
        f64 ld_gz_enc = 0.0;
        Array<u8> ld_gz_buf(zlib_compress_bound(kSize) + 32u);
        if (ld_comp_6 && sys.ld_gzip_compress) {
            ld_gz_enc = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                const usize n = sys.ld_gzip_compress(ld_comp_6, json_data.data(), json_data.size(),
                                                     ld_gz_buf.data(), ld_gz_buf.size());
                g_sink = n;
            });
        }
        print_row("GZIP enc L6 (json)", k_gz_enc, "libdeflate", ld_gz_enc);

        Array<u8> dec_out(kSize);
        const f64 k_gz_dec = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
            auto r = gzip_decompress_into(k_gz, dec_out);
            g_sink = r.value();
        });
        f64 ld_gz_dec = 0.0;
        if (ld_decomp && sys.ld_gzip_decompress) {
            ld_gz_dec = measure_mb_per_sec(kSize, kMinBenchNs, [&]() {
                usize actual = 0u;
                keel::discard(sys.ld_gzip_decompress(ld_decomp, k_gz.data(), k_gz.size(),
                                                     dec_out.data(), dec_out.size(), &actual));
                g_sink = actual;
            });
        }
        print_row("GZIP dec_into L6 (json)", k_gz_dec, "libdeflate", ld_gz_dec);
    }

    if (ld_comp_1 && sys.ld_free_compressor) sys.ld_free_compressor(ld_comp_1);
    if (ld_comp_6 && sys.ld_free_compressor) sys.ld_free_compressor(ld_comp_6);
    if (ld_decomp && sys.ld_free_decompressor) sys.ld_free_decompressor(ld_decomp);

    // -----------------------------------------------------------------------
    // 4. ZIP Multi-file Archive (32 files x 64 KiB = 2 MiB)
    // -----------------------------------------------------------------------
    keel::println("\n[4] ZIP Multi-File Archive (32 files, 2 MiB total)");
    {
        constexpr usize kNumFiles = 32u;
        constexpr usize kFileSize = 64u * 1024u;
        constexpr usize kTotalZipRaw = kNumFiles * kFileSize;

        Array<u8> zip_bytes;
        const f64 zip_write_mbs = measure_mb_per_sec(kTotalZipRaw, kMinBenchNs, [&]() {
            ZipWriter zw;
            for (usize i = 0u; i < kNumFiles; ++i) {
                const auto name = format_fixed<32>("pkg/sub_{}/file_{}.dat", i & 3u, i);
                const ByteRef slice = ((i & 1u) == 0u)
                    ? json_data.slice((i * 16384u) % (kSize - kFileSize), kFileSize)
                    : bin_data.slice((i * 16384u) % (kSize - kFileSize), kFileSize);
                keel::discard(zw.add_file(name.as_ref(), slice, 6));
            }
            zip_bytes = zw.finish();
            g_sink = zip_bytes.size();
        });
        print_row("ZipWriter (32 files L6)", zip_write_mbs, "", 0.0);

        const f64 zip_read_mbs = measure_mb_per_sec(kTotalZipRaw, kMinBenchNs, [&]() {
            auto zr = ZipReader::open(zip_bytes);
            usize sum = 0u;
            for (usize i = 0u; i < zr->entry_count(); ++i) {
                auto ex = zr->extract(i);
                sum += ex->size();
            }
            g_sink = sum;
        });
        print_row("ZipReader::extract all", zip_read_mbs, "", 0.0);

        auto tmp_dir = fs_create_temp_dir("keel_zip_bench_");
        if (tmp_dir.is_ok()) {
            const f64 zip_dir_st_mbs = measure_mb_per_sec(kTotalZipRaw, kMinBenchNs, [&]() {
                ZipExtractOptions zopts{};
                zopts.parallel = false;
                keel::discard(zip_extract_all_to_dir(zip_bytes.as_ref(), *tmp_dir, zopts));
            });
            print_row("zip_extract_all_to_dir (1T)", zip_dir_st_mbs, "", 0.0);

            const f64 zip_dir_mt_mbs = measure_mb_per_sec(kTotalZipRaw, kMinBenchNs, [&]() {
                ZipExtractOptions zopts{};
                zopts.parallel = true;
                keel::discard(zip_extract_all_to_dir(zip_bytes.as_ref(), *tmp_dir, zopts));
            });
            print_row("zip_extract_all_to_dir (MT)", zip_dir_mt_mbs, "1T", zip_dir_st_mbs);

            keel::discard(fs_remove_all(*tmp_dir));
        }
    }

    return 0;
}
