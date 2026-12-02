#pragma once

#include "keel/array.h"
#include "keel/compress/deflate.h"
#include "keel/core.h"
#include "keel/io.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::compress {

enum class ZipMethod : u16 {
    Store = 0u,
    Deflate = 8u,
};

struct ZipEntry {
    String name;
    u16 method = 0u;
    u16 flags = 0u;
    u32 crc32 = 0u;
    u64 compressed_size = 0u;
    u64 uncompressed_size = 0u;
    u64 local_header_offset = 0u;

    ZipEntry() noexcept = default;
    explicit ZipEntry(Allocator* alloc) noexcept : name(alloc) {}

    [[nodiscard]] bool is_directory() const noexcept {
        if (name.empty()) return false;
        const char last = name[name.size() - 1u];
        return last == '/' || last == '\\';
    }
    [[nodiscard]] bool is_utf8() const noexcept {
        return (flags & 0x0800u) != 0u;
    }
};

struct ZipExtractOptions {
    // Maximum uncompressed bytes allowed for any single file entry (0 = unlimited).
    usize max_entry_bytes = kDefaultMaxDecompressBytes;
    // Maximum cumulative uncompressed bytes allowed across the entire archive (0 = unlimited).
    u64 max_total_bytes = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    // Maximum number of entries allowed in the archive (0 = unlimited).
    usize max_entries = 100'000u;
    // Allow overwriting existing regular files in the destination directory.
    bool overwrite = true;
    // Write each extracted file via sibling temp file + fsync + atomic rename.
    bool atomic_writes = false;
    // Decompress, CRC-verify, and write independent files in parallel across physical CPU cores.
    bool parallel = true;
};

// Returns true if `path` is a safe relative ZIP entry path (no leading '/', '\\',
// Windows drive letter, NUL byte, empty segment, '.', or '..' component — prevents Zip Slip).
[[nodiscard]] bool is_safe_zip_path(StringRef path) noexcept;

// ---------------------------------------------------------------------------
// ZIP archive reader (PKWARE APPNOTE, Store & Deflate, ZIP64)
// ---------------------------------------------------------------------------
class ZipReader {
public:
    ZipReader() noexcept = default;
    ~ZipReader() noexcept = default;
    ZipReader(const ZipReader&) = delete;
    ZipReader& operator=(const ZipReader&) = delete;
    ZipReader(ZipReader&&) noexcept = default;
    ZipReader& operator=(ZipReader&&) noexcept = default;

    // Parses the Central Directory of an in-memory `archive` or streaming `ByteReader` (`FileReader` / `MemoryReader`).
    // The backing buffer or `reader` must stay alive while calling extraction methods.
    [[nodiscard]] static Result<ZipReader> open(ByteRef archive, Allocator* alloc = nullptr);
    [[nodiscard]] static Result<ZipReader> open(const ByteReader& reader, Allocator* alloc = nullptr);

    [[nodiscard]] usize entry_count() const noexcept { return m_entries.size(); }
    [[nodiscard]] ArrayRef<ZipEntry> entries() const noexcept KEEL_LIFETIMEBOUND { return m_entries.as_ref(); }
    [[nodiscard]] const ZipEntry& entry(usize index) const noexcept KEEL_LIFETIMEBOUND { return m_entries[index]; }
    [[nodiscard]] StringRef comment() const noexcept KEEL_LIFETIMEBOUND { return m_comment.as_ref(); }

    [[nodiscard]] Optional<usize> find(StringRef name) const noexcept;

    [[nodiscard]] Result<Array<u8>> extract(usize index, const InflateOptions& opts = {},
                                            Allocator* alloc = nullptr) const;
    [[nodiscard]] Result<Array<u8>> extract(StringRef name, const InflateOptions& opts = {},
                                            Allocator* alloc = nullptr) const;

    // Extracts file entry `index` directly into caller-provided `dst` with zero output heap allocations.
    [[nodiscard]] Result<usize> extract_into(usize index, MutByteRef dst,
                                             Allocator* scratch_alloc = nullptr) const;

    // Extracts a single file entry to `dest_path` on disk (creating parent directories if needed).
    [[nodiscard]] Error extract_to_file(usize index, StringRef dest_path,
                                        const ZipExtractOptions& opts = {}) const;

    // Safely extracts all archive entries into `dest_dir` (enforcing Zip-Slip, symlink-escape,
    // entry-count, single-entry, and cumulative zip-bomb limits).
    [[nodiscard]] Error extract_all_to_dir(StringRef dest_dir, const ZipExtractOptions& opts = {}) const;

private:
    ByteRef m_archive{};
    const ByteReader* m_reader = nullptr;
    Array<ZipEntry> m_entries;
    String m_comment;
    Allocator* m_alloc = nullptr;
};

// Extracts all entries from a `.zip` file on disk, an in-memory `ByteRef`, or a `ByteReader` into `dest_dir`.
[[nodiscard]] Error zip_extract_all_to_dir(StringRef zip_path, StringRef dest_dir,
                                           const ZipExtractOptions& opts = {});
[[nodiscard]] Error zip_extract_all_to_dir(ByteRef archive, StringRef dest_dir,
                                           const ZipExtractOptions& opts = {});
[[nodiscard]] Error zip_extract_all_to_dir(const ByteReader& reader, StringRef dest_dir,
                                           const ZipExtractOptions& opts = {});

// ---------------------------------------------------------------------------
// In-memory ZIP archive writer (PKWARE APPNOTE, Store & Deflate)
// ---------------------------------------------------------------------------
class ZipWriter {
public:
    explicit ZipWriter(Allocator* alloc = nullptr);
    ~ZipWriter() noexcept = default;
    ZipWriter(const ZipWriter&) = delete;
    ZipWriter& operator=(const ZipWriter&) = delete;
    ZipWriter(ZipWriter&&) noexcept = default;
    ZipWriter& operator=(ZipWriter&&) noexcept = default;

    // Adds a file entry. level <= 0 stores uncompressed; level 1..9 uses Deflate
    // (automatically falling back to Store if Deflate does not shrink the payload).
    [[nodiscard]] Error add_file(StringRef name, ByteRef data, i32 level = 6);

    // Adds a directory entry (appends trailing '/' if not already present).
    [[nodiscard]] Error add_directory(StringRef name);

    // Writes the Central Directory and EOCD record, returning the complete .zip archive.
    [[nodiscard]] Array<u8> finish(StringRef comment = {});

    [[nodiscard]] usize entry_count() const noexcept { return m_entries.size(); }

private:
    Allocator* m_alloc = nullptr;
    Array<u8> m_buf;
    Array<ZipEntry> m_entries;
    bool m_finished = false;
};

} // namespace keel::compress
