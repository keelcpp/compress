#include "keel/compress/zip.h"

#include "compress_simd.h"
#include "keel/arena.h"
#include "keel/atomic.h"
#include "keel/bits.h"
#include "keel/compress/checksum.h"
#include "keel/fs.h"
#include "keel/hash_set.h"
#include "keel/memory.h"
#include "keel/sysinfo.h"
#include "keel/thread_pool.h"

namespace keel::compress {

namespace {

constexpr u32 kSigLocalFile = 0x04034B50u;
constexpr u32 kSigCentralDir = 0x02014B50u;
constexpr u32 kSigEocd = 0x06054B50u;
constexpr u32 kSigZip64Eocd = 0x06064B50u;
constexpr u32 kSigZip64Locator = 0x07064B50u;

constexpr u16 kFlagEncrypted = 1u << 0u;
constexpr u16 kFlagUtf8 = 1u << 11u;

#if defined(_WIN32) && !defined(KEEL_FREESTANDING)
constexpr bool kZipWin32Reader = true;
#else
constexpr bool kZipWin32Reader = false;
#endif

void push_le16(Array<u8>& out, u16 v) {
    u8 tmp[2];
    write_le16(tmp, v);
    out.append(ByteRef(tmp, 2u));
}

void push_le32(Array<u8>& out, u32 v) {
    u8 tmp[4];
    write_le32(tmp, v);
    out.append(ByteRef(tmp, 4u));
}

bool has_non_ascii(StringRef s) noexcept {
    for (usize i = 0u; i < s.size(); ++i) {
        if ((as<u8>(s.data()[i]) & 0x80u) != 0u) return true;
    }
    return false;
}

// Resolves the compressed payload slice of `e` (zero-copy from `archive`, or reading into `scratch` via `reader`).
Result<ByteRef> resolve_entry_payload(const ZipEntry& e, ByteRef archive,
                                      const ByteReader* reader, ArenaTemp& scratch) {
    if (reader != nullptr) {
        const u64 fsize = reader->size();
        if (e.local_header_offset > fsize || fsize - e.local_header_offset < 30ull) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        u8 lhdr[30]{};
        KEEL_TRY(reader->read_exact(e.local_header_offset, MutByteRef(lhdr, 30u)));
        if (read_le32(lhdr) != kSigLocalFile) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        const u64 l_hdr_size = 30ull + as<u64>(read_le16(lhdr + 26u)) + as<u64>(read_le16(lhdr + 28u));
        if (fsize - e.local_header_offset < l_hdr_size) [[unlikely]] {
            return ErrorCode::EndOfFile;
        }
        const u64 data_off = e.local_header_offset + l_hdr_size;
        if (e.compressed_size > fsize - data_off) [[unlikely]] {
            return ErrorCode::EndOfFile;
        }
        const usize csz = as<usize>(e.compressed_size);
        if (csz == 0u) {
            return ByteRef{};
        }
        u8* comp_buf = scratch.arena().try_alloc_array<u8>(csz);
        if (!comp_buf) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        KEEL_TRY(reader->read_exact(data_off, MutByteRef(comp_buf, csz)));
        return ByteRef(comp_buf, csz);
    }

    if (e.local_header_offset > as<u64>(archive.size())) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    const usize loff = as<usize>(e.local_header_offset);
    if (archive.size() - loff < 30u) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    const u8* lhdr = archive.data() + loff;
    if (read_le32(lhdr) != kSigLocalFile) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    const u16 l_name_len = read_le16(lhdr + 26u);
    const u16 l_extra_len = read_le16(lhdr + 28u);
    const usize l_hdr_size = 30u + as<usize>(l_name_len) + as<usize>(l_extra_len);
    if (archive.size() - loff < l_hdr_size) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }
    const usize data_off = loff + l_hdr_size;
    if (e.compressed_size > as<u64>(archive.size() - data_off)) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }
    return archive.slice(data_off, as<usize>(e.compressed_size));
}

// Normalizes `\` -> `/` and strips trailing `/` for directory entries into an arena-allocated `StringRef`.
StringRef normalize_rel_zip_path(StringRef raw_name, Arena& arena) {
    usize len = raw_name.size();
    while (len > 0u && (raw_name[len - 1u] == '/' || raw_name[len - 1u] == '\\')) {
        --len;
    }
    if (len == 0u) return StringRef{};
    char* buf = arena.alloc_array<char>(len);
    for (usize i = 0u; i < len; ++i) {
        const char c = raw_name[i];
        buf[i] = (c == '\\') ? '/' : c;
    }
    return StringRef(buf, len);
}

StringRef join_arena_path(StringRef base_norm, StringRef rel_norm, Arena& arena) {
    if (rel_norm.empty()) return base_norm;
    const bool need_sep = !base_norm.empty() && base_norm[base_norm.size() - 1u] != '/';
    const usize total = base_norm.size() + (need_sep ? 1u : 0u) + rel_norm.size();
    char* buf = arena.alloc_array<char>(total);
    usize wp = 0u;
    if (!base_norm.empty()) {
        mem_copy(buf, base_norm.data(), base_norm.size());
        wp += base_norm.size();
    }
    if (need_sep) {
        buf[wp++] = '/';
    }
    mem_copy(buf + wp, rel_norm.data(), rel_norm.size());
    return StringRef(buf, total);
}

// Ensures every directory segment of `rel_dir` under `base_prefix` exists as a real directory (not a symlink).
Error ensure_subdir_safe(StringRef full_dir, usize base_prefix_len, HashSet<StringRef>& verified_dirs) {
    if (full_dir.size() <= base_prefix_len) return ErrorCode::Ok;
    if (verified_dirs.contains(full_dir)) return ErrorCode::Ok;

    usize pos = base_prefix_len;
    while (pos <= full_dir.size()) {
        const bool at_end = (pos == full_dir.size());
        if (at_end || full_dir[pos] == '/') {
            if (pos > base_prefix_len) {
                const StringRef prefix = full_dir.substr(0u, pos);
                if (!verified_dirs.contains(prefix)) {
                    if (fs_is_symlink(prefix)) [[unlikely]] {
                        return ErrorCode::InvalidData;
                    }
                    if (fs_exists(prefix)) {
                        if (!fs_is_dir(prefix)) [[unlikely]] {
                            return ErrorCode::AlreadyExists;
                        }
                    } else {
                        KEEL_TRY(fs_create_dir(prefix));
                    }
                    verified_dirs.insert(prefix);
                }
            }
        }
        ++pos;
    }
    return ErrorCode::Ok;
}

} // namespace

bool is_safe_zip_path(StringRef path) noexcept {
    if (path.empty()) return false;
    if (path.data()[0] == '/' || path.data()[0] == '\\') return false;
    if (path.size() >= 2u && path.data()[1] == ':') return false;

    usize seg_start = 0u;
    for (usize i = 0u; i <= path.size(); ++i) {
        const bool is_end = (i == path.size());
        const char c = is_end ? '/' : path.data()[i];
        if (!is_end && c == '\0') return false;
        if (c == '/' || c == '\\') {
            const usize seg_len = i - seg_start;
            if (seg_len == 0u) {
                // Only a single trailing slash (marking a directory entry) may produce an empty final segment
                if (!is_end || i == 0u || path.data()[i - 1u] == '\0') {
                    return false;
                }
                if (i >= 2u && (path.data()[i - 2u] == '/' || path.data()[i - 2u] == '\\')) {
                    return false;
                }
            } else if (seg_len == 1u && path.data()[seg_start] == '.') {
                return false;
            } else if (seg_len == 2u && path.data()[seg_start] == '.' && path.data()[seg_start + 1u] == '.') {
                return false;
            }
            seg_start = i + 1u;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// ZipReader
// ---------------------------------------------------------------------------
Result<ZipReader> ZipReader::open(ByteRef archive, Allocator* alloc) {
    MemoryReader mr(archive);
    KEEL_TRY_ASSIGN(ZipReader r, open(static_cast<const ByteReader&>(mr), alloc));
    r.m_archive = archive;
    r.m_reader = nullptr;
    return r;
}

Result<ZipReader> ZipReader::open(const ByteReader& reader, Allocator* alloc) {
    const ByteRef contig = reader.contiguous_view();
    const u64 total_file_size = reader.size();
    constexpr u64 kMinEocdSize = 22ull;
    if (total_file_size < kMinEocdSize) [[unlikely]] {
        return ErrorCode::EndOfFile;
    }

    Allocator* a = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(a);

    const u64 max_tail = keel::min<u64>(total_file_size, 65535ull + kMinEocdSize + 96ull);
    const u64 tail_file_off = total_file_size - max_tail;
    const usize tail_len = as<usize>(max_tail);

    const u8* tail_ptr = nullptr;
    if (!contig.empty()) {
        tail_ptr = contig.data() + as<usize>(tail_file_off);
    } else {
        MutByteRef tail_buf = scratch.alloc_slice<u8>(tail_len);
        KEEL_TRY(reader.read_exact(tail_file_off, tail_buf));
        tail_ptr = tail_buf.data();
    }

    const usize eocd_window = as<usize>(keel::min<u64>(max_tail, 65535ull + kMinEocdSize));
    const usize search_start = tail_len - eocd_window;
    usize eocd_rel = kInvalidIndex;
    for (usize pos = tail_len - as<usize>(kMinEocdSize);; --pos) {
        if (read_le32(tail_ptr + pos) == kSigEocd) {
            const usize comment_len = as<usize>(read_le16(tail_ptr + pos + 20u));
            if (pos + as<usize>(kMinEocdSize) + comment_len == tail_len) {
                eocd_rel = pos;
                break;
            }
        }
        if (pos == search_start) break;
    }

    if (eocd_rel == kInvalidIndex) [[unlikely]] {
        return ErrorCode::InvalidData;
    }

    const u64 eocd_abs = tail_file_off + as<u64>(eocd_rel);
    const u8* eocd = tail_ptr + eocd_rel;
    u32 disk_num = read_le16(eocd + 4u);
    u32 cd_disk = read_le16(eocd + 6u);
    u64 disk_entries = read_le16(eocd + 8u);
    u64 total_entries = read_le16(eocd + 10u);
    u64 cd_size = read_le32(eocd + 12u);
    u64 cd_offset = read_le32(eocd + 16u);
    const u16 comment_len = read_le16(eocd + 20u);

    const bool needs_zip64 = (disk_num == 0xFFFFu || cd_disk == 0xFFFFu ||
                              disk_entries == 0xFFFFu || total_entries == 0xFFFFu ||
                              cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu);
    if (needs_zip64) {
        if (eocd_abs < 20ull) [[unlikely]] return ErrorCode::InvalidData;
        u8 loc[20]{};
        KEEL_TRY(reader.read_exact(eocd_abs - 20ull, MutByteRef(loc, 20u)));
        if (read_le32(loc) != kSigZip64Locator) [[unlikely]] return ErrorCode::InvalidData;
        const u32 loc_disk = read_le32(loc + 4u);
        const u64 z64_off = read_le64(loc + 8u);
        const u32 total_disks = read_le32(loc + 16u);
        if (loc_disk != 0u || total_disks > 1u) [[unlikely]] return ErrorCode::NotSupported;
        if (z64_off > eocd_abs - 20ull || (eocd_abs - 20ull) - z64_off < 56ull) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        u8 z64[56]{};
        KEEL_TRY(reader.read_exact(z64_off, MutByteRef(z64, 56u)));
        if (read_le32(z64) != kSigZip64Eocd) [[unlikely]] return ErrorCode::InvalidData;
        disk_num = read_le32(z64 + 16u);
        cd_disk = read_le32(z64 + 20u);
        disk_entries = read_le64(z64 + 24u);
        total_entries = read_le64(z64 + 32u);
        cd_size = read_le64(z64 + 40u);
        cd_offset = read_le64(z64 + 48u);
    }

    if (disk_num != 0u || cd_disk != 0u || disk_entries != total_entries) [[unlikely]] {
        return ErrorCode::NotSupported;
    }
    if (cd_offset > eocd_abs || cd_size > eocd_abs - cd_offset) [[unlikely]] {
        return ErrorCode::InvalidData;
    }
    if (cd_size > as<u64>(Limits<usize>::kMax / 2u)) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    if (total_entries > cd_size / 46ull) [[unlikely]] {
        return ErrorCode::InvalidData;
    }

    ZipReader zr;
    zr.m_alloc = a;
    if (!contig.empty()) {
        zr.m_archive = contig;
        zr.m_reader = nullptr;
    } else {
        zr.m_reader = &reader;
    }
    zr.m_entries = Array<ZipEntry>(a);
    zr.m_entries.reserve(as<usize>(total_entries));
    if (comment_len > 0u) {
        zr.m_comment = String::from(
            StringRef(reinterpret_cast<const char*>(eocd + as<usize>(kMinEocdSize)), as<usize>(comment_len)), a);
    } else {
        zr.m_comment = String(a);
    }

    const usize cd_len = as<usize>(cd_size);
    const u8* cd_ptr = nullptr;
    if (!contig.empty()) {
        cd_ptr = contig.data() + as<usize>(cd_offset);
    } else if (cd_len > 0u) {
        MutByteRef cd_buf = scratch.alloc_slice<u8>(cd_len);
        KEEL_TRY(reader.read_exact(cd_offset, cd_buf));
        cd_ptr = cd_buf.data();
    }

    usize pos = 0u;
    for (u64 idx = 0u; idx < total_entries; ++idx) {
        if (cd_len - pos < 46u) [[unlikely]] return ErrorCode::InvalidData;
        const u8* hdr = cd_ptr + pos;
        if (read_le32(hdr) != kSigCentralDir) [[unlikely]] return ErrorCode::InvalidData;

        const u16 flags = read_le16(hdr + 8u);
        const u16 method = read_le16(hdr + 10u);
        const u32 crc = read_le32(hdr + 16u);
        u64 comp_sz = read_le32(hdr + 20u);
        u64 uncomp_sz = read_le32(hdr + 24u);
        const u16 name_len = read_le16(hdr + 28u);
        const u16 extra_len = read_le16(hdr + 30u);
        const u16 cmt_len = read_le16(hdr + 32u);
        u64 local_off = read_le32(hdr + 42u);

        const usize rec_len = 46u + as<usize>(name_len) + as<usize>(extra_len) + as<usize>(cmt_len);
        if (cd_len - pos < rec_len) [[unlikely]] return ErrorCode::InvalidData;

        if (uncomp_sz == 0xFFFFFFFFu || comp_sz == 0xFFFFFFFFu || local_off == 0xFFFFFFFFu) {
            const u8* extra = hdr + 46u + as<usize>(name_len);
            usize epos = 0u;
            const usize eend = as<usize>(extra_len);
            while (eend - epos >= 4u) {
                const u16 eid = read_le16(extra + epos);
                const usize esz = as<usize>(read_le16(extra + epos + 2u));
                epos += 4u;
                if (eend - epos < esz) [[unlikely]] return ErrorCode::InvalidData;
                if (eid == 0x0001u) {
                    usize fpos = epos;
                    const usize fend = epos + esz;
                    if (uncomp_sz == 0xFFFFFFFFu) {
                        if (fend - fpos < 8u) return ErrorCode::InvalidData;
                        uncomp_sz = read_le64(extra + fpos);
                        fpos += 8u;
                    }
                    if (comp_sz == 0xFFFFFFFFu) {
                        if (fend - fpos < 8u) return ErrorCode::InvalidData;
                        comp_sz = read_le64(extra + fpos);
                        fpos += 8u;
                    }
                    if (local_off == 0xFFFFFFFFu) {
                        if (fend - fpos < 8u) return ErrorCode::InvalidData;
                        local_off = read_le64(extra + fpos);
                        fpos += 8u;
                    }
                    break;
                }
                epos += esz;
            }
        }

        ZipEntry entry{};
        entry.name = String::from(
            StringRef(reinterpret_cast<const char*>(hdr + 46u), as<usize>(name_len)), a);
        entry.method = method;
        entry.flags = flags;
        entry.crc32 = crc;
        entry.compressed_size = comp_sz;
        entry.uncompressed_size = uncomp_sz;
        entry.local_header_offset = local_off;

        zr.m_entries.push_back(keel::move(entry));
        pos += rec_len;
    }

    return zr;
}

Optional<usize> ZipReader::find(StringRef name) const noexcept {
    for (usize i = 0u; i < m_entries.size(); ++i) {
        if (m_entries[i].name.as_ref() == name) {
            return i;
        }
    }
    return Optional<usize>{};
}

Result<usize> ZipReader::extract_into(usize index, MutByteRef dst, Allocator* scratch_alloc) const {
    if (index >= m_entries.size()) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    const ZipEntry& e = m_entries[index];
    if ((e.flags & kFlagEncrypted) != 0u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }
    if (e.uncompressed_size > as<u64>(dst.size()) || e.compressed_size > as<u64>(Limits<usize>::kMax / 2u)) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }

    ArenaTemp scratch = get_scratch(scratch_alloc ? scratch_alloc : m_alloc);
    KEEL_TRY_ASSIGN(const ByteRef payload, resolve_entry_payload(e, m_archive, m_reader, scratch));

    const usize uncomp_len = as<usize>(e.uncompressed_size);
    if (e.method == as<u16>(ZipMethod::Store)) {
        if (e.compressed_size != e.uncompressed_size) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (crc32(payload) != e.crc32) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (uncomp_len > 0u) {
            mem_copy(dst.data(), payload.data(), uncomp_len);
        }
        return uncomp_len;
    }
    if (e.method == as<u16>(ZipMethod::Deflate)) {
        usize written = 0u;
        const ErrorCode ec = detail::inflate_raw_into_fast(
            payload, dst.data(), uncomp_len, &written, nullptr, scratch.allocator());
        if (ec != ErrorCode::Ok) [[unlikely]] {
            return (ec == ErrorCode::OutOfRange) ? ErrorCode::InvalidData : ec;
        }
        if (written != uncomp_len) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (crc32(ByteRef(dst.data(), written)) != e.crc32) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        return written;
    }
    return ErrorCode::NotSupported;
}

Result<Array<u8>> ZipReader::extract(usize index, const InflateOptions& opts, Allocator* alloc) const {
    if (index >= m_entries.size()) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    const ZipEntry& e = m_entries[index];
    if ((e.flags & kFlagEncrypted) != 0u) [[unlikely]] {
        return ErrorCode::NotSupported;
    }
    if (opts.max_output_bytes > 0u && e.uncompressed_size > as<u64>(opts.max_output_bytes)) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }
    if (e.uncompressed_size > as<u64>(Limits<usize>::kMax / 2u) ||
        e.compressed_size > as<u64>(Limits<usize>::kMax / 2u)) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }

    Allocator* dst_alloc = alloc ? alloc : m_alloc;
    ArenaTemp scratch = get_scratch(dst_alloc);
    KEEL_TRY_ASSIGN(const ByteRef payload, resolve_entry_payload(e, m_archive, m_reader, scratch));

    Array<u8> out(dst_alloc);
    if (e.method == as<u16>(ZipMethod::Store)) {
        if (e.compressed_size != e.uncompressed_size) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (crc32(payload) != e.crc32) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        out.append(payload);
        return out;
    }
    if (e.method == as<u16>(ZipMethod::Deflate)) {
        InflateOptions io = opts;
        if (io.expected_size_hint == 0u) io.expected_size_hint = as<usize>(e.uncompressed_size);
        KEEL_TRY_ASSIGN(out, inflate_raw(payload, io, dst_alloc));
        if (out.size() != as<usize>(e.uncompressed_size)) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (crc32(out.as_ref()) != e.crc32) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        return out;
    }
    return ErrorCode::NotSupported;
}

Result<Array<u8>> ZipReader::extract(StringRef name, const InflateOptions& opts, Allocator* alloc) const {
    auto idx = find(name);
    if (!idx.has_value()) [[unlikely]] {
        return ErrorCode::NotFound;
    }
    return extract(*idx, opts, alloc);
}

Error ZipReader::extract_to_file(usize index, StringRef dest_path, const ZipExtractOptions& opts) const {
    if (dest_path.empty()) return ErrorCode::InvalidArgument;
    if (index >= m_entries.size()) return ErrorCode::OutOfRange;

    const ZipEntry& e = m_entries[index];
    if (e.is_directory()) {
        return fs_create_dirs(dest_path);
    }
    if ((e.flags & kFlagEncrypted) != 0u) return ErrorCode::NotSupported;
    if (opts.max_entry_bytes > 0u && e.uncompressed_size > as<u64>(opts.max_entry_bytes)) {
        return ErrorCode::OutOfRange;
    }
    if (opts.max_total_bytes > 0u && e.uncompressed_size > opts.max_total_bytes) {
        return ErrorCode::OutOfRange;
    }
    if (e.uncompressed_size > as<u64>(Limits<usize>::kMax / 2u) ||
        e.compressed_size > as<u64>(Limits<usize>::kMax / 2u)) {
        return ErrorCode::OutOfRange;
    }

    if (fs_is_symlink(dest_path)) return ErrorCode::InvalidData;
    if (fs_exists(dest_path)) {
        if (fs_is_dir(dest_path) || !opts.overwrite) return ErrorCode::AlreadyExists;
    }

    const StringRef parent = path_dirname(dest_path);
    if (!parent.empty() && parent != ".") {
        KEEL_TRY(fs_create_dirs(parent));
    }

    auto write_fn = [&](ByteRef bytes) noexcept -> Error {
        return opts.atomic_writes ? fs_write_file_atomic(dest_path, bytes) : fs_write_file(dest_path, bytes);
    };

    ArenaTemp scratch = get_scratch(m_alloc);
    KEEL_TRY_ASSIGN(const ByteRef payload, resolve_entry_payload(e, m_archive, m_reader, scratch));
    const usize uncomp_len = as<usize>(e.uncompressed_size);

    if (e.method == as<u16>(ZipMethod::Store)) {
        if (e.compressed_size != e.uncompressed_size) return ErrorCode::InvalidData;
        if (crc32(payload) != e.crc32) return ErrorCode::InvalidData;
        return write_fn(payload);
    }
    if (e.method == as<u16>(ZipMethod::Deflate)) {
        // Fast zero-malloc path in thread-local scratch arena for files <= 8 MiB (+288B wildcard slack!)
        if (uncomp_len <= 8ULL * 1024u * 1024u) {
            u8* buf = scratch.arena().try_alloc_array<u8>(uncomp_len + 288u);
            if (buf != nullptr) {
                u8* dst_ptr = buf;
                usize cap = uncomp_len + 288u;
                usize wp = 0u;
                const ErrorCode ec = [&]() -> ErrorCode {
                    // Enforce exact upper bound `uncomp_len` while giving 280B physical slack for fast loop!
                    InflateOptions io{};
                    io.expected_size_hint = uncomp_len;
                    io.max_output_bytes = (uncomp_len == 0u) ? 0u : uncomp_len;
                    if (uncomp_len == 0u) {
                        return detail::inflate_raw_into_fast(payload, dst_ptr, 0u, &wp, nullptr, scratch.allocator());
                    }
                    usize written = 0u;
                    const ErrorCode iec = detail::inflate_raw_into_fast(
                        payload, dst_ptr, cap, &written, nullptr, scratch.allocator());
                    if (iec != ErrorCode::Ok) return iec;
                    wp = written;
                    return (wp == uncomp_len) ? ErrorCode::Ok : ErrorCode::InvalidData;
                }();
                if (ec != ErrorCode::Ok) {
                    return (ec == ErrorCode::OutOfRange) ? ErrorCode::InvalidData : ec;
                }
                if (crc32(ByteRef(buf, wp)) != e.crc32) return ErrorCode::InvalidData;
                return write_fn(ByteRef(buf, wp));
            }
        }
        InflateOptions io{};
        io.expected_size_hint = uncomp_len;
        io.max_output_bytes = opts.max_entry_bytes;
        KEEL_TRY_ASSIGN(Array<u8> dec, extract(index, io, m_alloc));
        return write_fn(dec.as_ref());
    }
    return ErrorCode::NotSupported;
}

Error ZipReader::extract_all_to_dir(StringRef dest_dir, const ZipExtractOptions& opts) const {
    if (dest_dir.empty()) [[unlikely]] {
        return ErrorCode::InvalidArgument;
    }
    const usize n = m_entries.size();
    if (opts.max_entries > 0u && n > opts.max_entries) [[unlikely]] {
        return ErrorCode::OutOfRange;
    }

    // Ensure root destination directory exists and is a directory
    if (fs_exists(dest_dir)) {
        if (!fs_is_dir(dest_dir)) [[unlikely]] {
            return ErrorCode::AlreadyExists;
        }
    } else {
        KEEL_TRY(fs_create_dirs(dest_dir));
    }

    if (n == 0u) {
        return ErrorCode::Ok;
    }

    ArenaTemp scratch = get_scratch(m_alloc);
    Arena& arena = scratch.arena();

    const PathBuf base_norm_buf = path_normalize_buf(dest_dir);
    StringRef base_norm = base_norm_buf.as_ref();
    while (base_norm.size() > 1u && base_norm[base_norm.size() - 1u] == '/') {
        base_norm = base_norm.substr(0u, base_norm.size() - 1u);
    }
    const usize base_prefix_len = (base_norm == "/") ? 1u : base_norm.size();

    StringRef* full_paths = arena.alloc_array<StringRef>(n);
    usize* file_indices = arena.alloc_array<usize>(n);
    usize num_files = 0u;

    HashSet<StringRef> verified_dirs(scratch.allocator());
    verified_dirs.reserve(n / 4u + 8u);
    HashSet<StringRef> seen_files(scratch.allocator());
    seen_files.reserve(n + 8u);
    bool has_duplicate_paths = false;
    u64 cumulative_uncomp = 0u;

    // Phase 1: Validate all paths, bounds, methods, symlinks, and create directory hierarchy sequentially.
    for (usize i = 0u; i < n; ++i) {
        const ZipEntry& e = m_entries[i];
        const StringRef raw_name = e.name.as_ref();
        if (!is_safe_zip_path(raw_name)) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if ((e.flags & kFlagEncrypted) != 0u) [[unlikely]] {
            return ErrorCode::NotSupported;
        }
        if (e.method != as<u16>(ZipMethod::Store) && e.method != as<u16>(ZipMethod::Deflate)) [[unlikely]] {
            return ErrorCode::NotSupported;
        }

        const StringRef rel_norm = normalize_rel_zip_path(raw_name, arena);
        if (rel_norm.empty()) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        const StringRef full_path = join_arena_path(base_norm, rel_norm, arena);
        full_paths[i] = full_path;

        if (e.is_directory()) {
            KEEL_TRY(ensure_subdir_safe(full_path, base_prefix_len, verified_dirs));
            continue;
        }

        if (opts.max_entry_bytes > 0u && e.uncompressed_size > as<u64>(opts.max_entry_bytes)) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        if (e.uncompressed_size > as<u64>(Limits<usize>::kMax / 2u) ||
            e.compressed_size > as<u64>(Limits<usize>::kMax / 2u)) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        const auto next_sum = checked_add<u64>(cumulative_uncomp, e.uncompressed_size);
        if (!next_sum.has_value()) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }
        cumulative_uncomp = *next_sum;
        if (opts.max_total_bytes > 0u && cumulative_uncomp > opts.max_total_bytes) [[unlikely]] {
            return ErrorCode::OutOfRange;
        }

        // Ensure parent directory hierarchy inside dest_dir is symlink-free and created
        const StringRef parent_dir = path_dirname(full_path);
        if (parent_dir.size() > base_prefix_len) {
            KEEL_TRY(ensure_subdir_safe(parent_dir, base_prefix_len, verified_dirs));
        }

        if (fs_is_symlink(full_path)) [[unlikely]] {
            return ErrorCode::InvalidData;
        }
        if (fs_exists(full_path)) {
            if (fs_is_dir(full_path) || !opts.overwrite) [[unlikely]] {
                return ErrorCode::AlreadyExists;
            }
        }

        if (!seen_files.insert(rel_norm)) {
            has_duplicate_paths = true;
        }
        file_indices[num_files++] = i;
    }

    if (num_files == 0u) {
        return ErrorCode::Ok;
    }

    // Worker helper: extracts, CRC-checks, and writes one validated file entry using thread-local scratch.
    auto extract_validated_file = [&](usize entry_idx) -> Error {
        const ZipEntry& e = m_entries[entry_idx];
        const StringRef dst_path = full_paths[entry_idx];
        const usize uncomp_len = as<usize>(e.uncompressed_size);

        auto write_out = [&](ByteRef bytes) noexcept -> Error {
            return opts.atomic_writes ? fs_write_file_atomic(dst_path, bytes) : fs_write_file(dst_path, bytes);
        };

        ArenaTemp worker_scratch = get_scratch();
        KEEL_TRY_ASSIGN(const ByteRef payload, resolve_entry_payload(e, m_archive, m_reader, worker_scratch));

        if (e.method == as<u16>(ZipMethod::Store)) {
            if (e.compressed_size != e.uncompressed_size) [[unlikely]] return ErrorCode::InvalidData;
            if (crc32(payload) != e.crc32) [[unlikely]] return ErrorCode::InvalidData;
            return write_out(payload);
        }

        // Deflate: use zero-malloc worker scratch buffer (+288B fast-loop wildcard slack) for <= 8 MiB entries
        if (uncomp_len <= 8ULL * 1024u * 1024u) {
            u8* buf = worker_scratch.arena().try_alloc_array<u8>(uncomp_len + 288u);
            if (buf != nullptr) {
                usize written = 0u;
                const usize dec_cap = (uncomp_len == 0u) ? 0u : (uncomp_len + 288u);
                const ErrorCode ec = detail::inflate_raw_into_fast(
                    payload, buf, dec_cap, &written, nullptr, worker_scratch.allocator());
                if (ec != ErrorCode::Ok) [[unlikely]] {
                    return (ec == ErrorCode::OutOfRange) ? ErrorCode::InvalidData : ec;
                }
                if (written != uncomp_len) [[unlikely]] return ErrorCode::InvalidData;
                if (crc32(ByteRef(buf, written)) != e.crc32) [[unlikely]] return ErrorCode::InvalidData;
                return write_out(ByteRef(buf, written));
            }
        }

        InflateOptions io{};
        io.expected_size_hint = uncomp_len;
        io.max_output_bytes = opts.max_entry_bytes;
        KEEL_TRY_ASSIGN(Array<u8> dec, inflate_raw(payload, io, m_alloc));
        if (dec.size() != uncomp_len) [[unlikely]] return ErrorCode::InvalidData;
        if (crc32(dec.as_ref()) != e.crc32) [[unlikely]] return ErrorCode::InvalidData;
        return write_out(dec.as_ref());
    };

    // Phase 2: Parallel work-stealing extraction when beneficial & safe, otherwise sequential.
    const bool reader_thread_safe = (m_reader == nullptr) || !kZipWin32Reader;
    const u32 phys_cores = sys_physical_cpu_count();
    const bool run_parallel = opts.parallel &&
                              !has_duplicate_paths &&
                              reader_thread_safe &&
                              phys_cores > 1u &&
                              num_files >= 4u &&
                              cumulative_uncomp >= 131072ull &&
                              !in_parallel_region();

    if (run_parallel) {
        const u32 team_size = keel::min<u32>(phys_cores, as<u32>(keel::min<usize>(num_files, 16u)));
        Atomic<usize> next_task{0u};
        Atomic<u32> has_err{0u};
        Error first_error = Error::ok();

        parallel_team(team_size, [&](u32 /*tid*/, u32 /*nt*/, TeamBarrier& /*barrier*/) {
            while (has_err.load(MemoryOrder::Relaxed) == 0u) {
                const usize t = next_task.fetch_add(1u, MemoryOrder::Relaxed);
                if (t >= num_files) break;
                const Error err = extract_validated_file(file_indices[t]);
                if (err.is_err()) [[unlikely]] {
                    u32 expected = 0u;
                    if (has_err.compare_exchange_strong(expected, 1u, MemoryOrder::AcqRel)) {
                        first_error = err;
                    }
                    break;
                }
            }
        });

        return first_error;
    }

    for (usize t = 0u; t < num_files; ++t) {
        KEEL_TRY(extract_validated_file(file_indices[t]));
    }
    return ErrorCode::Ok;
}

Error zip_extract_all_to_dir(StringRef zip_path, StringRef dest_dir, const ZipExtractOptions& opts) {
    if (zip_path.empty() || dest_dir.empty()) [[unlikely]] {
        return ErrorCode::InvalidArgument;
    }
    KEEL_TRY_ASSIGN(FileReader fr, FileReader::open(zip_path));
    KEEL_TRY_ASSIGN(ZipReader zr, ZipReader::open(fr));
    return zr.extract_all_to_dir(dest_dir, opts);
}

Error zip_extract_all_to_dir(ByteRef archive, StringRef dest_dir, const ZipExtractOptions& opts) {
    KEEL_TRY_ASSIGN(ZipReader zr, ZipReader::open(archive));
    return zr.extract_all_to_dir(dest_dir, opts);
}

Error zip_extract_all_to_dir(const ByteReader& reader, StringRef dest_dir, const ZipExtractOptions& opts) {
    KEEL_TRY_ASSIGN(ZipReader zr, ZipReader::open(reader));
    return zr.extract_all_to_dir(dest_dir, opts);
}

// ---------------------------------------------------------------------------
// ZipWriter
// ---------------------------------------------------------------------------
ZipWriter::ZipWriter(Allocator* alloc)
    : m_alloc(alloc ? alloc : default_allocator()),
      m_buf(m_alloc),
      m_entries(m_alloc) {}

Error ZipWriter::add_file(StringRef name, ByteRef data, i32 level) {
    if (m_finished) return ErrorCode::InvalidArgument;
    if (name.empty() || name.size() > 65535u) return ErrorCode::InvalidArgument;
    if (m_entries.size() >= 65534u) return ErrorCode::OutOfRange;
    if (as<u64>(data.size()) > 0xFFFFFFFFull || as<u64>(m_buf.size()) > 0xFFFFFFFFull) {
        return ErrorCode::OutOfRange;
    }

    const u32 crc = crc32(data);
    u16 method = as<u16>(ZipMethod::Store);
    ArenaTemp scratch = get_scratch(m_alloc);
    Array<u8> deflated(scratch.allocator());
    ByteRef payload = data;

    if (level > 0 && !data.empty()) {
        deflated = deflate_raw(data, level, scratch.allocator());
        if (deflated.size() < data.size()) {
            method = as<u16>(ZipMethod::Deflate);
            payload = deflated.as_ref();
        }
    }

    if (as<u64>(m_buf.size()) + 30ull + as<u64>(name.size()) + as<u64>(payload.size()) > 0xFFFFFFFFull) {
        return ErrorCode::OutOfRange;
    }

    const u16 flags = has_non_ascii(name) ? kFlagUtf8 : 0u;
    const u32 local_off = as<u32>(m_buf.size());

    push_le32(m_buf, kSigLocalFile);
    push_le16(m_buf, 20u);
    push_le16(m_buf, flags);
    push_le16(m_buf, method);
    push_le16(m_buf, 0u);
    push_le16(m_buf, 0u);
    push_le32(m_buf, crc);
    push_le32(m_buf, as<u32>(payload.size()));
    push_le32(m_buf, as<u32>(data.size()));
    push_le16(m_buf, as<u16>(name.size()));
    push_le16(m_buf, 0u);
    m_buf.append(ByteRef(reinterpret_cast<const u8*>(name.data()), name.size()));
    if (!payload.empty()) {
        m_buf.append(payload);
    }

    ZipEntry entry{};
    entry.name = String::from(name, m_alloc);
    entry.method = method;
    entry.flags = flags;
    entry.crc32 = crc;
    entry.compressed_size = as<u32>(payload.size());
    entry.uncompressed_size = as<u32>(data.size());
    entry.local_header_offset = local_off;
    m_entries.push_back(keel::move(entry));
    return ErrorCode::Ok;
}

Error ZipWriter::add_directory(StringRef name) {
    if (name.empty()) return ErrorCode::InvalidArgument;
    if (name.data()[name.size() - 1u] == '/') {
        return add_file(name, ByteRef{}, 0);
    }
    ArenaTemp scratch = get_scratch(m_alloc);
    String dir(scratch.allocator());
    dir.reserve(name.size() + 1u);
    dir.append(name);
    dir.push_back('/');
    return add_file(dir.as_ref(), ByteRef{}, 0);
}

Array<u8> ZipWriter::finish(StringRef comment) {
    if (m_finished) return Array<u8>(m_alloc);
    m_finished = true;

    const u32 cd_offset = as<u32>(m_buf.size());
    for (usize i = 0u; i < m_entries.size(); ++i) {
        const ZipEntry& e = m_entries[i];
        push_le32(m_buf, kSigCentralDir);
        push_le16(m_buf, 20u);
        push_le16(m_buf, 20u);
        push_le16(m_buf, e.flags);
        push_le16(m_buf, e.method);
        push_le16(m_buf, 0u);
        push_le16(m_buf, 0u);
        push_le32(m_buf, e.crc32);
        push_le32(m_buf, as<u32>(e.compressed_size));
        push_le32(m_buf, as<u32>(e.uncompressed_size));
        push_le16(m_buf, as<u16>(e.name.size()));
        push_le16(m_buf, 0u);
        push_le16(m_buf, 0u);
        push_le16(m_buf, 0u);
        push_le16(m_buf, 0u);
        push_le32(m_buf, e.is_directory() ? 0x10u : 0u);
        push_le32(m_buf, as<u32>(e.local_header_offset));
        m_buf.append(ByteRef(reinterpret_cast<const u8*>(e.name.data()), e.name.size()));
    }
    const u32 cd_size = as<u32>(m_buf.size()) - cd_offset;

    const usize cmt_len = keel::min<usize>(comment.size(), 65535u);
    push_le32(m_buf, kSigEocd);
    push_le16(m_buf, 0u);
    push_le16(m_buf, 0u);
    push_le16(m_buf, as<u16>(m_entries.size()));
    push_le16(m_buf, as<u16>(m_entries.size()));
    push_le32(m_buf, cd_size);
    push_le32(m_buf, cd_offset);
    push_le16(m_buf, as<u16>(cmt_len));
    if (cmt_len > 0u) {
        m_buf.append(ByteRef(reinterpret_cast<const u8*>(comment.data()), cmt_len));
    }

    Array<u8> out(keel::move(m_buf));
    m_buf = Array<u8>(m_alloc);
    return out;
}

} // namespace keel::compress
