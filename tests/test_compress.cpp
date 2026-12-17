#include "keel/compress.h"

#include "keel/arena.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/number.h"
#include "keel/string.h"

using namespace keel;
using namespace keel::compress;

namespace {

i32 g_tests_passed = 0;
i32 g_tests_failed = 0;

#define TEST_CHECK(cond)                                                                                               \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            keel::eprintln("FAIL: {} ({}:{})", #cond, __FILE__, __LINE__);                                             \
            ++g_tests_failed;                                                                                          \
        } else {                                                                                                       \
            ++g_tests_passed;                                                                                          \
        }                                                                                                              \
    } while (0)

void test_checksums() {
    const u8 empty_dummy = 0u;
    ArrayRef<u8> empty(&empty_dummy, 0u);
    TEST_CHECK(crc32(empty) == 0x00000000u);
    TEST_CHECK(crc32c(empty) == 0x00000000u);
    TEST_CHECK(adler32(empty) == 0x00000001u);

    const char* text = "123456789";
    ArrayRef<u8> vec(reinterpret_cast<const u8*>(text), 9u);
    TEST_CHECK(crc32(vec) == 0xCBF43926u);
    TEST_CHECK(crc32c(vec) == 0xE3069283u);
    TEST_CHECK(adler32(vec) == 0x091E01DEu);

    // Incremental update & combine equivalence across slicing-by-8 boundaries
    Array<u8> buf(16384u);
    u32 rng = 0xCAFEBABEu;
    for (usize i = 0u; i < buf.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        buf[i] = as<u8>(rng >> 24u);
    }

    const usize split = 7777u;
    const ArrayRef<u8> part1 = buf.slice(0u, split);
    const ArrayRef<u8> part2 = buf.slice(split);

    TEST_CHECK(crc32_update(crc32(part1), part2) == crc32(buf));
    TEST_CHECK(crc32_combine(crc32(part1), crc32(part2), part2.size()) == crc32(buf));
    TEST_CHECK(crc32c_update(crc32c(part1), part2) == crc32c(buf));
    TEST_CHECK(crc32c_combine(crc32c(part1), crc32c(part2), part2.size()) == crc32c(buf));
    TEST_CHECK(adler32_update(adler32(part1), part2) == adler32(buf));
    TEST_CHECK(adler32_combine(adler32(part1), adler32(part2), part2.size()) == adler32(buf));

    // Official xxHash32 & xxHash64 test vectors (Cyan4973/xxHash xsum_sanity_check.c)
    constexpr u32 kPrime32 = 2654435761u;
    constexpr u64 kPrime64 = 11400714785074694797ull;
    Array<u8> xxh_buf(222u);
    u64 byte_gen = kPrime32;
    for (usize i = 0u; i < xxh_buf.size(); ++i) {
        xxh_buf[i] = as<u8>(byte_gen >> 56u);
        byte_gen *= kPrime64;
    }
    TEST_CHECK(xxhash32(empty, 0u) == 0x02CC5D05u);
    TEST_CHECK(xxhash32(empty, kPrime32) == 0x36B78AE7u);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 1u), 0u) == 0xCF65B03Eu);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 1u), kPrime32) == 0xB4545AA4u);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 14u), 0u) == 0x1208E7E2u);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 14u), kPrime32) == 0x6AF1D1FEu);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 222u), 0u) == 0x5BD11DBDu);
    TEST_CHECK(xxhash32(xxh_buf.slice(0u, 222u), kPrime32) == 0x58803C5Fu);

    TEST_CHECK(xxhash64(empty, 0u) == 0xEF46DB3751D8E999ull);
    TEST_CHECK(xxhash64(empty, kPrime32) == 0xAC75FDA2929B17EFull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 1u), 0u) == 0xE934A84ADB052768ull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 1u), kPrime32) == 0x5014607643A9B4C3ull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 4u), 0u) == 0x9136A0DCA57457EEull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 14u), 0u) == 0x8282DCC4994E35C8ull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 14u), kPrime32) == 0xC3BD6BF63DEB6DF0ull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 222u), 0u) == 0xB641AE8CB691C174ull);
    TEST_CHECK(xxhash64(xxh_buf.slice(0u, 222u), kPrime32) == 0x20CB8AB7AE10C14Aull);

    // Streaming xxHash32/64 chunk-by-chunk equivalence
    XxHash32 x32(0x12345678u);
    XxHash64 x64(0x123456789ABCDEF0ull);
    for (usize i = 0u; i < buf.size(); i += 13u) {
        const usize n = keel::min<usize>(buf.size() - i, 13u);
        x32.update(buf.slice(i, n));
        x64.update(buf.slice(i, n));
    }
    TEST_CHECK(x32.finalize() == xxhash32(buf, 0x12345678u));
    TEST_CHECK(x64.finalize() == xxhash64(buf, 0x123456789ABCDEF0ull));
}

void test_deflate_zlib_and_streaming() {
    ArrayRef<u8> empty{};
    for (i32 lvl : {0, 1, 3, 6, 9}) {
        Array<u8> raw_comp = deflate_raw(empty, lvl);
        auto raw_dec = inflate_raw(raw_comp);
        TEST_CHECK(raw_dec.is_ok() && raw_dec->empty());

        Array<u8> z_comp = zlib_compress(empty, lvl);
        auto z_dec = zlib_decompress(z_comp);
        TEST_CHECK(z_dec.is_ok() && z_dec->empty());
    }

    // Skewed-alphabet payload that strongly benefits from Dynamic Huffman (BTYPE=2)
    Array<u8> skewed(32000u);
    u32 rng = 0x13579BDFu;
    for (usize i = 0u; i < skewed.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        const u32 r = (rng >> 24u) & 15u;
        skewed[i] = (r < 9u) ? as<u8>('A') : ((r < 13u) ? as<u8>('B') : ((r < 15u) ? as<u8>('C') : as<u8>('D')));
    }
    Array<u8> dyn_raw = deflate_raw(skewed, 6);
    TEST_CHECK(((dyn_raw[0] >> 1u) & 3u) == 2u); // Dynamic Huffman chosen
    TEST_CHECK(dyn_raw.size() < skewed.size() / 3u);
    auto dyn_dec = inflate_raw(dyn_raw);
    TEST_CHECK(dyn_dec.is_ok() && *dyn_dec == skewed);

    // Incompressible random payload must automatically fall back to Stored (BTYPE=0, minimal overhead)
    Array<u8> random_incomp(10000u);
    for (usize i = 0u; i < random_incomp.size(); ++i) {
        rng = rng * 1664525u + 1013904223u;
        random_incomp[i] = as<u8>(rng >> 24u);
    }
    Array<u8> incomp_raw = deflate_raw(random_incomp, 6);
    TEST_CHECK(incomp_raw.size() <= random_incomp.size() + 16u);
    auto incomp_dec = inflate_raw(incomp_raw);
    TEST_CHECK(incomp_dec.is_ok() && *incomp_dec == random_incomp);

    // Multi-block repetitive + patterned 150 KB payload across levels 0..9
    Array<u8> big(150000u);
    for (usize i = 0u; i < big.size(); ++i) {
        big[i] = as<u8>((i < 50000u) ? 0x42u : ((i % 97u) ^ ((i / 1024u) & 0xFFu)));
    }
    for (i32 lvl : {0, 1, 6, 9}) {
        Array<u8> zc = zlib_compress(big, lvl);
        auto zd = zlib_decompress(zc, InflateOptions{.expected_size_hint = big.size()});
        TEST_CHECK(zd.is_ok() && *zd == big);
    }

    // Fibonacci-distributed symbols (shuffled to defeat LZ77) force Huffman depth > 15
    // and exercise Kraft-balanced length limiting in build_huffman_lengths().
    {
        Array<u8> fib_payload;
        u32 f0 = 1u;
        u32 f1 = 1u;
        for (u32 sym = 0u; sym < 20u; ++sym) {
            for (u32 c = 0u; c < f0; ++c) fib_payload.push_back(as<u8>(sym));
            const u32 fn = f0 + f1;
            f0 = f1;
            f1 = fn;
        }
        // Deterministic Fisher-Yates shuffle
        u32 srng = 0x55AA33CCu;
        for (usize i = fib_payload.size() - 1u; i > 0u; --i) {
            srng = srng * 1664525u + 1013904223u;
            const usize j = as<usize>(srng) % (i + 1u);
            const u8 tmp = fib_payload[i];
            fib_payload[i] = fib_payload[j];
            fib_payload[j] = tmp;
        }
        Array<u8> fib_z = zlib_compress(fib_payload, 6);
        auto fib_d = zlib_decompress(fib_z);
        TEST_CHECK(fib_d.is_ok() && *fib_d == fib_payload);
    }

    // Streaming DeflateStream (ZLIB + GZIP + Raw) with irregular chunks AND empty stream
    for (StreamFormat fmt : {StreamFormat::Raw, StreamFormat::Zlib, StreamFormat::Gzip}) {
        // Empty stream (finish() without update())
        {
            DeflateStream empty_ds(fmt, 6);
            Array<u8> empty_comp = empty_ds.finish();
            Result<Array<u8>> empty_dec = (fmt == StreamFormat::Raw)
                ? inflate_raw(empty_comp)
                : ((fmt == StreamFormat::Zlib) ? zlib_decompress(empty_comp) : gzip_decompress(empty_comp));
            TEST_CHECK(empty_dec.is_ok() && empty_dec->empty());
        }

        DeflateStream ds(fmt, 6);
        Array<u8> streamed;
        for (usize off = 0u; off < big.size(); off += 11111u) {
            const usize n = keel::min<usize>(big.size() - off, 11111u);
            ds.update(big.slice(off, n));
            Array<u8> part = ds.take_output();
            streamed.append(part.as_ref());
        }
        Array<u8> tail = ds.finish();
        streamed.append(tail.as_ref());

        Result<Array<u8>> dec = (fmt == StreamFormat::Raw)
            ? inflate_raw(streamed)
            : ((fmt == StreamFormat::Zlib) ? zlib_decompress(streamed) : gzip_decompress(streamed));
        TEST_CHECK(dec.is_ok() && *dec == big);

        // Streaming InflateStream with small irregular chunks (13 bytes at a time)
        InflateStream is(fmt);
        Array<u8> is_out;
        Error err = Error::ok();
        for (usize off = 0u; off < streamed.size() && err.is_ok(); off += 13u) {
            const usize n = keel::min<usize>(streamed.size() - off, 13u);
            err = is.update(streamed.slice(off, n));
            if (err.is_ok()) {
                Array<u8> part = is.take_output();
                is_out.append(part.as_ref());
            }
        }
        auto tail_dec = is.finish();
        if (tail_dec.is_ok()) is_out.append(tail_dec->as_ref());
        TEST_CHECK(err.is_ok() && tail_dec.is_ok() && is_out == big);
    }

    // Streaming InflateStream byte-by-byte on multi-member GZIP with FEXTRA/FNAME/FCOMMENT/FHCRC + error checks
    {
        const u8 ex[] = {1u, 2u, 3u, 4u};
        GzipOptions go{};
        go.filename = "stream.dat";
        go.comment = "comment";
        go.extra = ByteRef(ex, sizeof(ex));
        go.write_header_crc = true;
        Array<u8> p1(1000u, as<u8>('X'));
        Array<u8> p2(500u, as<u8>('Y'));
        Array<u8> gz = gzip_compress(p1, go);
        Array<u8> gz_part2 = gzip_compress(p2, 9);
        gz.append(gz_part2.as_ref());

        InflateStream is(StreamFormat::Gzip);
        Error err = Error::ok();
        for (usize i = 0u; i < gz.size() && err.is_ok(); ++i) {
            err = is.update(gz.slice(i, 1u));
        }
        auto out = is.finish();
        Array<u8> expected_cat = p1.clone();
        expected_cat.append(p2.as_ref());
        TEST_CHECK(err.is_ok() && out.is_ok() && *out == expected_cat);

        // Truncated stream must fail on finish()
        InflateStream trunc(StreamFormat::Gzip);
        TEST_CHECK(trunc.update(gz.slice(0u, gz.size() - 3u)).is_ok());
        TEST_CHECK(trunc.finish().error().code == ErrorCode::EndOfFile);

        // Bomb cap enforced during streaming update()
        InflateStream capped(StreamFormat::Gzip, InflateOptions{.max_output_bytes = 256u});
        TEST_CHECK(capped.update(gz).code == ErrorCode::OutOfRange);
    }

    // Official BTYPE=2 vector produced by standard zlib
    const u8 dyn_vec[] = {
        0x78, 0xDA, 0x25, 0x8F, 0x89, 0x0D, 0x80, 0x30, 0x0C, 0x03, 0x67, 0xF3, 0xB3, 0xFF, 0x4C, 0xF5, 0xA5,
        0x2A, 0xA8, 0x26, 0xF1, 0x47, 0xE2, 0xB6, 0xA9, 0x76, 0x4B, 0xEE, 0x4E, 0x92, 0x1B, 0x39, 0x1B, 0x80,
        0x63, 0x8B, 0xDD, 0x40, 0x93, 0xE1, 0x42, 0xF1, 0x09, 0xA7, 0x34, 0x8A, 0x68, 0xCF, 0x50, 0x6F, 0x5F,
        0x6B, 0xC7, 0x9A, 0xC7, 0xF6, 0x0C, 0xEF, 0xBD, 0x8F, 0xD9, 0x8E, 0x39, 0x3A, 0x6C, 0xBC, 0x43, 0xCE,
        0x44, 0xA4, 0x1F, 0xBF, 0x38, 0x1B, 0x03, 0x32, 0x90, 0x41, 0x09, 0x4D, 0xCF, 0x3C, 0x57, 0x66, 0xEE,
        0x21, 0x87, 0xC6, 0x60, 0x7E, 0xE0, 0x97, 0x81, 0x30, 0x6B, 0x11, 0xB5, 0x11, 0xD4, 0x9B, 0xCD, 0x7C,
        0x3A, 0x61, 0x21, 0xBA, 0x10, 0xF7, 0x00, 0x73, 0xE3, 0x42, 0x96,
    };
    Array<u8> expected(256u);
    u32 r2 = 1u;
    for (usize i = 0u; i < 256u; ++i) {
        r2 = (r2 * 1103515245u + 12345u) & 0x7FFFFFFFu;
        expected[i] = as<u8>(65u + ((r2 >> 16u) & 3u));
    }
    auto dec_v = zlib_decompress(dyn_vec);
    TEST_CHECK(dec_v.is_ok() && *dec_v == expected);
}

void test_gzip_rfc1952() {
    const StringRef s1 = "First member of RFC 1952 GZIP stream with metadata and FHCRC!";
    const StringRef s2 = "Second concatenated GZIP member!";
    ArrayRef<u8> b1(reinterpret_cast<const u8*>(s1.data()), s1.size());
    ArrayRef<u8> b2(reinterpret_cast<const u8*>(s2.data()), s2.size());

    const u8 extra_bytes[] = {'K', 'L', 0x02u, 0x00u, 0xCAu, 0xFEu};
    const GzipOptions gopts{
        .level = 6,
        .mtime = 1700000000u,
        .os = 3u,
        .filename = "report.txt",
        .comment = "keel::compress gzip test",
        .extra = ArrayRef<u8>(extra_bytes, sizeof(extra_bytes)),
        .write_header_crc = true,
    };

    Array<u8> gz1 = gzip_compress(b1, gopts);
    auto hdr = gzip_peek_header(gz1);
    TEST_CHECK(hdr.is_ok());
    if (hdr.is_ok()) {
        TEST_CHECK(hdr->mtime == 1700000000u);
        TEST_CHECK(hdr->os == 3u);
        TEST_CHECK(hdr->filename.as_ref() == "report.txt");
        TEST_CHECK(hdr->comment.as_ref() == "keel::compress gzip test");
        TEST_CHECK(hdr->extra == ArrayRef<u8>(extra_bytes, sizeof(extra_bytes)));
    }

    auto dec1 = gzip_decompress(gz1);
    TEST_CHECK(dec1.is_ok() && *dec1 == b1);

    // Concatenated multi-member GZIP (RFC 1952 §2.2)
    Array<u8> gz2 = gzip_compress(b2, 9);
    Array<u8> multi = gz1.clone();
    multi.append(gz2.as_ref());
    auto dec_multi = gzip_decompress(multi);
    Array<u8> joined;
    joined.append(b1);
    joined.append(b2);
    TEST_CHECK(dec_multi.is_ok() && *dec_multi == joined);

    // Corruption detection: bad FHCRC, bad CRC32, bad ISIZE, decompression bomb
    Array<u8> bad_hcrc = gz1.clone();
    bad_hcrc[4] ^= 1u;
    TEST_CHECK(gzip_decompress(bad_hcrc).is_err());

    Array<u8> bad_crc = gz2.clone();
    bad_crc[bad_crc.size() - 8u] ^= 1u;
    TEST_CHECK(gzip_decompress(bad_crc).is_err());

    Array<u8> bad_isize = gz2.clone();
    bad_isize[bad_isize.size() - 1u] ^= 1u;
    TEST_CHECK(gzip_decompress(bad_isize).is_err());

    Array<u8> zeros(64u * 1024u, u8{0u});
    Array<u8> gzbomb = gzip_compress(zeros, 6);
    TEST_CHECK(gzip_decompress(gzbomb, InflateOptions{.max_output_bytes = 512u}).error().code == ErrorCode::OutOfRange);
}

void test_lz4_block_and_frame() {
    // Empty, tiny (<12B), repetitive, random, and multi-block (> 64KB) payloads
    ArrayRef<u8> empty{};
    TEST_CHECK(lz4_decompress_block(lz4_compress_block(empty)).is_ok());

    const StringRef tiny = "hi!";
    ArrayRef<u8> tiny_b(reinterpret_cast<const u8*>(tiny.data()), tiny.size());
    auto tiny_d = lz4_decompress_block(lz4_compress_block(tiny_b));
    TEST_CHECK(tiny_d.is_ok() && *tiny_d == tiny_b);

    Array<u8> big(150000u);
    u32 rng = 0x99887766u;
    for (usize i = 0u; i < big.size(); ++i) {
        if (i < 40000u) {
            big[i] = as<u8>('A' + (i % 5u));
        } else if (i < 80000u) {
            big[i] = 0x7Eu;
        } else {
            rng = rng * 1664525u + 1013904223u;
            big[i] = as<u8>(rng >> 24u);
        }
    }

    Array<u8> blk = lz4_compress_block(big);
    auto blk_dec = lz4_decompress_block(blk);
    TEST_CHECK(blk_dec.is_ok() && *blk_dec == big);

    // Zero-allocation `*_into(ByteRef, MutByteRef)` round-trips & tight-buffer OutOfRange checks
    {
        Array<u8> cbuf(lz4_compress_bound(big.size()));
        Array<u8> dbuf(big.size());
        auto cn = lz4_compress_block_into(big, cbuf);
        TEST_CHECK(cn.is_ok() && *cn == blk.size());
        auto dn = lz4_decompress_block_into(cbuf.slice(0u, *cn), dbuf);
        TEST_CHECK(dn.is_ok() && *dn == big.size() && dbuf == big);
        TEST_CHECK(lz4_compress_block_into(big, MutByteRef(cbuf).slice(0u, 16u)).error().code == ErrorCode::OutOfRange);
        TEST_CHECK(lz4_decompress_block_into(cbuf.slice(0u, *cn), MutByteRef(dbuf).slice(0u, big.size() - 1u))
                       .error()
                       .code == ErrorCode::OutOfRange);

        Array<u8> zcbuf(zlib_compress_bound(4096u));
        Array<u8> zdbuf(4096u);
        auto zcn = zlib_compress_into(big.slice(0u, 4096u), zcbuf);
        TEST_CHECK(zcn.is_ok());
        auto zdn = zlib_decompress_into(zcbuf.slice(0u, *zcn), zdbuf);
        TEST_CHECK(zdn.is_ok() && *zdn == 4096u && zdbuf == big.slice(0u, 4096u));
        TEST_CHECK(zlib_decompress_into(zcbuf.slice(0u, *zcn), MutByteRef(zdbuf).slice(0u, 100u)).error().code ==
                   ErrorCode::OutOfRange);
    }

    // LZ4 Frame across block sizes & checksum combinations
    for (Lz4BlockSize bs : {Lz4BlockSize::Max64KB, Lz4BlockSize::Max256KB, Lz4BlockSize::Max4MB}) {
        const Lz4FrameOptions fopts{
            .block_size = bs,
            .content_checksum = true,
            .block_checksum = (bs == Lz4BlockSize::Max64KB),
            .write_content_size = (bs != Lz4BlockSize::Max256KB),
        };

        Array<u8> fr = lz4_frame_compress(big, fopts);
        auto fr_dec = lz4_frame_decompress(fr);
        TEST_CHECK(fr_dec.is_ok() && *fr_dec == big);

        // Corrupted content checksum must fail
        Array<u8> bad = fr.clone();
        bad[bad.size() - 1u] ^= 1u;
        TEST_CHECK(lz4_frame_decompress(bad).is_err());

        // Corrupted header checksum must fail
        Array<u8> bad_hc = fr.clone();
        bad_hc[4] ^= 0x04u;
        TEST_CHECK(lz4_frame_decompress(bad_hc).is_err());
    }

    // Skippable frame prepended to valid LZ4 frame
    Array<u8> with_skip;
    const u8 skip_hdr[] = {0x50u, 0x2Au, 0x4Du, 0x18u, 0x04u, 0x00u, 0x00u, 0x00u, 0xDEu, 0xADu, 0xBEu, 0xEFu};
    with_skip.append(ArrayRef<u8>(skip_hdr, sizeof(skip_hdr)));
    Array<u8> fr_tiny = lz4_frame_compress(tiny_b);
    with_skip.append(fr_tiny.as_ref());
    auto skip_dec = lz4_frame_decompress(with_skip);
    TEST_CHECK(skip_dec.is_ok() && *skip_dec == tiny_b);

    // Concatenated LZ4 frames + cumulative max_output_bytes enforcement
    Array<u8> f_a = lz4_frame_compress(ArrayRef<u8>(big.data(), 4000u));
    Array<u8> f_b = lz4_frame_compress(ArrayRef<u8>(big.data() + 4000u, 4000u));
    Array<u8> concat_lz4 = f_a.clone();
    concat_lz4.append(f_b.as_ref());
    auto concat_dec = lz4_frame_decompress(concat_lz4);
    TEST_CHECK(concat_dec.is_ok() && *concat_dec == big.slice(0u, 8000u));
    TEST_CHECK(lz4_frame_decompress(concat_lz4, InflateOptions{.max_output_bytes = 6000u}).error().code ==
               ErrorCode::OutOfRange);

    // Decompression bomb cap on LZ4 Frame
    Array<u8> zeros(128u * 1024u, u8{0u});
    Array<u8> lz4_bomb = lz4_frame_compress(zeros);
    TEST_CHECK(lz4_frame_decompress(lz4_bomb, InflateOptions{.max_output_bytes = 1024u}).error().code ==
               ErrorCode::OutOfRange);
}

void test_zip_archive() {
    // Path traversal / Zip Slip safety checks
    TEST_CHECK(is_safe_zip_path("docs/readme.txt"));
    TEST_CHECK(is_safe_zip_path("a/b/c.bin"));
    TEST_CHECK(is_safe_zip_path("dir/"));
    TEST_CHECK(!is_safe_zip_path(""));
    TEST_CHECK(!is_safe_zip_path("."));
    TEST_CHECK(!is_safe_zip_path("./a.txt"));
    TEST_CHECK(!is_safe_zip_path("a/./b.txt"));
    TEST_CHECK(!is_safe_zip_path("a//b.txt"));
    TEST_CHECK(!is_safe_zip_path("/etc/passwd"));
    TEST_CHECK(!is_safe_zip_path("\\windows\\system32"));
    TEST_CHECK(!is_safe_zip_path("C:/secret.txt"));
    TEST_CHECK(!is_safe_zip_path("../escape.txt"));
    TEST_CHECK(!is_safe_zip_path("foo/../../bar.txt"));

    ZipWriter zw;
    const StringRef f1_text = "Hello ZIP world! Repeated Repeated Repeated Repeated Repeated!";
    Array<u8> f2_bin(20000u);
    for (usize i = 0u; i < f2_bin.size(); ++i) f2_bin[i] = as<u8>((i * 7u) % 251u);

    TEST_CHECK(zw.add_directory("dir").is_ok());
    TEST_CHECK(zw.add_file("dir/hello.txt",
                           ByteRef(reinterpret_cast<const u8*>(f1_text.data()), f1_text.size()), 6).is_ok());
    TEST_CHECK(zw.add_file("data.bin", f2_bin.as_ref(), 0).is_ok());
    TEST_CHECK(zw.add_file("empty.txt", ByteRef{}, 6).is_ok());

    Array<u8> archive = zw.finish("keel::compress zip comment");

    // Non-contiguous streaming ByteReader test (simulates FileReader on disk without contiguous_view())
    {
        class ChunkedReader final : public ByteReader {
        public:
            explicit ChunkedReader(ByteRef b) noexcept : m_b(b) {}
            [[nodiscard]] u64 size() const noexcept override { return as<u64>(m_b.size()); }
            [[nodiscard]] Result<usize> read_at(u64 offset, MutByteRef buf) const noexcept override {
                if (offset >= as<u64>(m_b.size()) || buf.empty()) return usize{0u};
                const usize off = as<usize>(offset);
                const usize n = keel::min<usize>(buf.size(), m_b.size() - off);
                mem_copy(buf.data(), m_b.data() + off, n);
                return n;
            }
        private:
            ByteRef m_b;
        };
        const ChunkedReader cr(archive);
        auto zstream = ZipReader::open(cr);
        TEST_CHECK(zstream.is_ok() && zstream->entry_count() == 4u);
        if (zstream.is_ok()) {
            auto ex_s = zstream->extract("dir/hello.txt");
            TEST_CHECK(ex_s.is_ok() &&
                       *ex_s == ByteRef(reinterpret_cast<const u8*>(f1_text.data()), f1_text.size()));
            auto ex_b = zstream->extract("data.bin");
            TEST_CHECK(ex_b.is_ok() && *ex_b == f2_bin);
        }
    }
    auto zr = ZipReader::open(archive);
    TEST_CHECK(zr.is_ok());
    if (zr.is_ok()) {
        TEST_CHECK(zr->entry_count() == 4u);
        TEST_CHECK(zr->comment() == "keel::compress zip comment");
        TEST_CHECK(zr->entry(0u).is_directory());

        auto ex1 = zr->extract("dir/hello.txt");
        TEST_CHECK(ex1.is_ok() &&
                   *ex1 == ArrayRef<u8>(reinterpret_cast<const u8*>(f1_text.data()), f1_text.size()));
        auto ex2 = zr->extract("data.bin");
        TEST_CHECK(ex2.is_ok() && *ex2 == f2_bin);
        auto ex3 = zr->extract("empty.txt");
        TEST_CHECK(ex3.is_ok() && ex3->empty());
        TEST_CHECK(zr->extract("missing.txt").error().code == ErrorCode::NotFound);

        // Bomb cap
        TEST_CHECK(zr->extract("data.bin", InflateOptions{.max_output_bytes = 100u}).error().code ==
                   ErrorCode::OutOfRange);

        // Zero-allocation extract_into
        Array<u8> into_buf(f2_bin.size());
        auto into_n = zr->extract_into(2u, into_buf);
        TEST_CHECK(into_n.is_ok() && *into_n == f2_bin.size() && into_buf == f2_bin);
        TEST_CHECK(zr->extract_into(2u, MutByteRef(into_buf).slice(0u, 10u)).error().code == ErrorCode::OutOfRange);
    }

    // End-to-end zip_extract_all_to_dir (disk path, ByteRef, parallel multi-file, Zip-Slip, symlink escape, caps)
    auto tmp_root = fs_create_temp_dir("keel_zip_test_");
    TEST_CHECK(tmp_root.is_ok());
    if (tmp_root.is_ok()) {
        const String zip_disk_path = path_join(*tmp_root, "sample.zip");
        const String out_dir_1 = path_join(*tmp_root, "out_disk");
        TEST_CHECK(fs_write_file(zip_disk_path, archive).is_ok());

        // 1. Extract from .zip path on disk
        TEST_CHECK(zip_extract_all_to_dir(zip_disk_path, out_dir_1).is_ok());
        TEST_CHECK(fs_is_dir(path_join(out_dir_1, "dir")));
        auto disk_f1 = fs_read_text(path_join(out_dir_1, "dir/hello.txt"));
        TEST_CHECK(disk_f1.is_ok() && disk_f1->as_ref() == f1_text);
        auto disk_f2 = fs_read_file(path_join(out_dir_1, "data.bin"));
        TEST_CHECK(disk_f2.is_ok() && *disk_f2 == f2_bin);
        auto disk_f3 = fs_read_file(path_join(out_dir_1, "empty.txt"));
        TEST_CHECK(disk_f3.is_ok() && disk_f3->empty());

        // 2. overwrite = false must reject existing target files, overwrite = true must succeed
        TEST_CHECK(zip_extract_all_to_dir(archive.as_ref(), out_dir_1, ZipExtractOptions{.overwrite = false})
                       .code == ErrorCode::AlreadyExists);
        TEST_CHECK(zip_extract_all_to_dir(archive.as_ref(), out_dir_1,
                                          ZipExtractOptions{.overwrite = true, .atomic_writes = true})
                       .is_ok());

        // 3. Cumulative max_total_bytes and max_entries bomb caps
        const String out_bomb = path_join(*tmp_root, "out_bomb");
        TEST_CHECK(zip_extract_all_to_dir(archive.as_ref(), out_bomb, ZipExtractOptions{.max_total_bytes = 1024u})
                       .code == ErrorCode::OutOfRange);
        TEST_CHECK(zip_extract_all_to_dir(archive.as_ref(), out_bomb, ZipExtractOptions{.max_entries = 2u})
                       .code == ErrorCode::OutOfRange);

        // 4. Zip-Slip path traversal rejection (../outside.txt must never be written)
        {
            ZipWriter evil_zw;
            const u8 payload_b[] = {'p', 'w', 'n'};
            TEST_CHECK(evil_zw.add_file("../outside.txt", ByteRef(payload_b, 3u), 0).is_ok());
            Array<u8> evil_zip = evil_zw.finish();
            const String slip_sub = path_join(*tmp_root, "slip_target");
            TEST_CHECK(zip_extract_all_to_dir(evil_zip.as_ref(), slip_sub).code == ErrorCode::InvalidData);
            TEST_CHECK(!fs_exists(path_join(*tmp_root, "outside.txt")));
        }

        // 5. Symlink directory escape rejection (dest_dir/dir -> outside_secret)
        {
            const String secret_dir = path_join(*tmp_root, "outside_secret");
            const String sym_dest = path_join(*tmp_root, "sym_dest");
            TEST_CHECK(fs_create_dirs(secret_dir).is_ok());
            TEST_CHECK(fs_create_dirs(sym_dest).is_ok());
            const Error sym_ec = fs_create_symlink(secret_dir, path_join(sym_dest, "dir"));
            if (sym_ec.is_ok()) {
                TEST_CHECK(zip_extract_all_to_dir(archive.as_ref(), sym_dest).code == ErrorCode::InvalidData);
                TEST_CHECK(!fs_exists(path_join(secret_dir, "hello.txt")));
            }
        }

        // 6. Parallel multi-file extraction (>= 24 files, > 384 KiB total)
        {
            ZipWriter par_zw;
            constexpr usize kCount = 24u;
            constexpr usize kPerFile = 20000u;
            for (usize i = 0u; i < kCount; ++i) {
                Array<u8> content(kPerFile);
                for (usize k = 0u; k < kPerFile; ++k) {
                    content[k] = as<u8>((k * 13u + i * 37u) & 0xFFu);
                }
                const auto name = format_fixed<48>("mod_{}/sub_{}/item_{}.bin", i % 3u, i % 5u, i);
                TEST_CHECK(par_zw.add_file(name.as_ref(), content, (i % 2u == 0u) ? 6 : 1).is_ok());
            }
            Array<u8> par_zip = par_zw.finish();
            const String par_out = path_join(*tmp_root, "par_out");
            TEST_CHECK(zip_extract_all_to_dir(par_zip.as_ref(), par_out, ZipExtractOptions{.parallel = true}).is_ok());
            for (usize i = 0u; i < kCount; ++i) {
                const auto name = format_fixed<48>("mod_{}/sub_{}/item_{}.bin", i % 3u, i % 5u, i);
                auto got = fs_read_file(path_join(par_out, name.as_ref()));
                TEST_CHECK(got.is_ok() && got->size() == kPerFile && (*got)[123u] == as<u8>((123u * 13u + i * 37u) & 0xFFu));
            }
        }

        keel::discard(fs_remove_all(*tmp_root));
    }

    // Corrupted payload CRC must fail extraction
    Array<u8> corrupt = archive.clone();
    corrupt[archive.size() / 2u] ^= 0xFFu;
    auto zr_bad = ZipReader::open(corrupt);
    if (zr_bad.is_ok()) {
        bool any_failed = false;
        for (usize i = 0u; i < zr_bad->entry_count(); ++i) {
            if (zr_bad->extract(i).is_err()) any_failed = true;
        }
        TEST_CHECK(any_failed);
    }
}

void test_safety_and_fuzz_resilience() {
    // 1. Decompression bomb cap (OutOfRange)
    Array<u8> zeros(64u * 1024u, u8{0u});
    Array<u8> bomb = zlib_compress(zeros, 6);
    auto capped = zlib_decompress(bomb, InflateOptions{.max_output_bytes = 1024u});
    TEST_CHECK(capped.is_err() && capped.error().code == ErrorCode::OutOfRange);

    // 2. Truncated ZLIB stream & bad header/trailer
    TEST_CHECK(zlib_decompress(bomb.slice(0u, 3u)).error().code == ErrorCode::EndOfFile);
    TEST_CHECK(zlib_decompress(bomb.slice(0u, bomb.size() - 5u)).error().code == ErrorCode::EndOfFile);

    Array<u8> bad_hdr = bomb.clone();
    bad_hdr[0] ^= 0x01u;
    TEST_CHECK(zlib_decompress(bad_hdr).error().code == ErrorCode::InvalidData);

    Array<u8> fdict_hdr = bomb.clone();
    fdict_hdr[0] = 0x78u;
    fdict_hdr[1] = 0x20u; // FDICT=1, ((0x78 << 8) + 0x20) % 31 == 0
    TEST_CHECK(zlib_decompress(fdict_hdr).error().code == ErrorCode::NotSupported);

    Array<u8> bad_adler = bomb.clone();
    bad_adler[bad_adler.size() - 1u] ^= 0xFFu;
    TEST_CHECK(zlib_decompress(bad_adler).error().code == ErrorCode::InvalidData);

    const u8 bad_btype[] = {0x07u};
    TEST_CHECK(inflate_raw(bad_btype).error().code == ErrorCode::InvalidData);

    // 3. Deterministic fuzzing of all decoders with garbage / truncated inputs (ASan safety)
    u32 rng = 0xDEADBEEFu;
    InflateOptions cap{};
    cap.max_output_bytes = 64u * 1024u;
    for (usize iter = 0u; iter < 120u; ++iter) {
        const usize n = iter % 97u;
        Array<u8> junk(n);
        for (usize i = 0u; i < n; ++i) {
            rng = rng * 1664525u + 1013904223u;
            junk[i] = as<u8>(rng >> 24u);
        }
        keel::discard(inflate_raw(junk, cap));
        keel::discard(zlib_decompress(junk, cap));
        keel::discard(gzip_decompress(junk, cap));
        keel::discard(lz4_decompress_block(junk, cap.max_output_bytes));
        keel::discard(lz4_frame_decompress(junk, cap));
        auto zr = ZipReader::open(junk);
        if (zr.is_ok()) {
            for (usize e = 0u; e < zr->entry_count(); ++e) {
                keel::discard(zr->extract(e, cap));
            }
        }
    }
    ++g_tests_passed; // Reached cleanly without UB/crash

    // 4. Custom Arena allocator routing (verify zero temporary buffer leaks onto caller Arena)
    Arena custom_arena(1024u * 1024u);
    const usize before = custom_arena.used();
    Array<u8> arena_comp = zlib_compress(zeros.slice(0u, 512u), 6, custom_arena.allocator());
    TEST_CHECK(custom_arena.used() > before);
    auto arena_dec = zlib_decompress(arena_comp, InflateOptions{}, custom_arena.allocator());
    TEST_CHECK(arena_dec.is_ok() && arena_dec->size() == 512u);
    TEST_CHECK(arena_dec->allocator() == custom_arena.allocator());

    auto ex_res = inflate_raw_ex(deflate_raw(zeros.slice(0u, 128u), 6));
    TEST_CHECK(ex_res.is_ok() && ex_res->data.size() == 128u && ex_res->consumed > 0u);
}

} // namespace

int main(int argc, char** argv) {
    // CLI harness for tests/verify_reference.py:
    //   test_compress --checksums <in_file>
    //   test_compress --deflate-enc <level> <in_file> <out_file>
    //   test_compress --deflate-dec <in_file> <out_file>
    //   test_compress --zlib-enc <level> <in_file> <out_file>
    //   test_compress --zlib-dec <in_file> <out_file>
    //   test_compress --gzip-enc <level> <in_file> <out_file>
    //   test_compress --gzip-dec <in_file> <out_file>
    //   test_compress --lz4-frame-enc <block_id> <blk_crc> <cnt_crc> <in_file> <out_file>
    //   test_compress --lz4-frame-dec <in_file> <out_file>
    //   test_compress --zip-extract <zip_file> <entry_name> <out_file>
    //   test_compress --zip-create <zip_file> <entry_name> <level> <in_file>
    if (argc >= 2) {
        const StringRef cmd(argv[1]);
        if (cmd == "--checksums" && argc == 3) {
            auto in = fs_read_file(StringRef(argv[2]));
            if (in.is_err()) return 2;
            keel::println("{:08x} {:08x} {:08x} {:08x} {:016x}",
                          crc32(*in), crc32c(*in), adler32(*in), xxhash32(*in, 0u), xxhash64(*in, 0u));
            return 0;
        }
        if ((cmd == "--deflate-enc" || cmd == "--zlib-enc" || cmd == "--gzip-enc") && argc == 5) {
            auto lvl = parse_i64(StringRef(argv[2]));
            auto in = fs_read_file(StringRef(argv[3]));
            if (lvl.is_err() || in.is_err()) return 2;
            const i32 level = as<i32>(lvl.value());
            Array<u8> out = (cmd == "--deflate-enc")
                ? deflate_raw(*in, level)
                : ((cmd == "--zlib-enc") ? zlib_compress(*in, level) : gzip_compress(*in, level));
            return fs_write_file(StringRef(argv[4]), out.as_ref()).is_ok() ? 0 : 3;
        }
        if ((cmd == "--deflate-dec" || cmd == "--zlib-dec" || cmd == "--gzip-dec" || cmd == "--lz4-frame-dec") &&
            argc == 4) {
            auto in = fs_read_file(StringRef(argv[2]));
            if (in.is_err()) return 2;
            Result<Array<u8>> out = (cmd == "--deflate-dec")
                ? inflate_raw(*in)
                : ((cmd == "--zlib-dec")
                       ? zlib_decompress(*in)
                       : ((cmd == "--gzip-dec") ? gzip_decompress(*in) : lz4_frame_decompress(*in)));
            if (out.is_err()) return 4;
            return fs_write_file(StringRef(argv[3]), out->as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--lz4-block-enc" && argc == 4) {
            auto in = fs_read_file(StringRef(argv[2]));
            if (in.is_err()) return 2;
            Array<u8> out = lz4_compress_block(*in);
            return fs_write_file(StringRef(argv[3]), out.as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--lz4-block-dec" && argc == 4) {
            auto in = fs_read_file(StringRef(argv[2]));
            if (in.is_err()) return 2;
            auto out = lz4_decompress_block(*in);
            if (out.is_err()) return 4;
            return fs_write_file(StringRef(argv[3]), out->as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--inflate-stream" && argc == 6) {
            const StringRef fmt_s(argv[2]);
            auto step = parse_u64(StringRef(argv[3]));
            auto in = fs_read_file(StringRef(argv[4]));
            if (step.is_err() || step.value() == 0u || in.is_err()) return 2;
            const StreamFormat fmt = (fmt_s == "raw")
                ? StreamFormat::Raw
                : ((fmt_s == "zlib") ? StreamFormat::Zlib : StreamFormat::Gzip);
            InflateStream is(fmt);
            const usize chunk = as<usize>(step.value());
            for (usize off = 0u; off < in->size(); off += chunk) {
                const usize n = keel::min<usize>(in->size() - off, chunk);
                if (is.update(in->slice(off, n)).is_err()) return 4;
            }
            auto out = is.finish();
            if (out.is_err()) return 5;
            return fs_write_file(StringRef(argv[5]), out->as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--lz4-frame-enc" && argc == 7) {
            auto bid = parse_u64(StringRef(argv[2]));
            auto bcrc = parse_u64(StringRef(argv[3]));
            auto ccrc = parse_u64(StringRef(argv[4]));
            auto in = fs_read_file(StringRef(argv[5]));
            if (bid.is_err() || bcrc.is_err() || ccrc.is_err() || in.is_err()) return 2;
            Lz4FrameOptions opts{};
            opts.block_size = static_cast<Lz4BlockSize>(bid.value());
            opts.block_checksum = (bcrc.value() != 0u);
            opts.content_checksum = (ccrc.value() != 0u);
            Array<u8> out = lz4_frame_compress(*in, opts);
            return fs_write_file(StringRef(argv[6]), out.as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--zip-extract" && argc == 5) {
            auto in = fs_read_file(StringRef(argv[2]));
            auto ename = fs_read_text(StringRef(argv[3]));
            if (in.is_err() || ename.is_err()) return 2;
            auto zr = ZipReader::open(*in);
            if (zr.is_err()) return 4;
            auto ex = zr->extract(ename->as_ref());
            if (ex.is_err()) return 5;
            return fs_write_file(StringRef(argv[4]), ex->as_ref()).is_ok() ? 0 : 3;
        }
        if (cmd == "--zip-create" && argc == 6) {
            auto lvl = parse_i64(StringRef(argv[4]));
            auto ename = fs_read_text(StringRef(argv[3]));
            auto in = fs_read_file(StringRef(argv[5]));
            if (lvl.is_err() || ename.is_err() || in.is_err()) return 2;
            ZipWriter zw;
            if (zw.add_file(ename->as_ref(), *in, as<i32>(lvl.value())).is_err()) return 4;
            Array<u8> out = zw.finish("keel-zip");
            return fs_write_file(StringRef(argv[2]), out.as_ref()).is_ok() ? 0 : 3;
        }
        return 2;
    }

    test_checksums();
    test_deflate_zlib_and_streaming();
    test_gzip_rfc1952();
    test_lz4_block_and_frame();
    test_zip_archive();
    test_safety_and_fuzz_resilience();

    if (g_tests_failed != 0) {
        keel::eprintln("{} test check(s) FAILED ({} passed)", g_tests_failed, g_tests_passed);
        return 1;
    }
    keel::println("All {} keel::compress test checks passed.", g_tests_passed);
    return 0;
}
