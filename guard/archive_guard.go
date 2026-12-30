package guard

import (
	"github.com/cskwork/scopeweaver/locale"
	"path"
	"strings"
)

// Archive guard (pentest fork addition, #18 from the ARTEX fork survey).
//
// User-supplied ZIPs (skill uploads, and any future archive ingestion) are
// inspected from their metadata BEFORE extraction. This stops ZIP bombs and
// archive-sprawl attacks that would exhaust disk or memory:
//
//   - too many entries
//   - total uncompressed size over the cap
//   - expansion ratio (uncompressed/compressed) over the cap
//   - a single entry over the per-entry cap
//   - nested archives (a zip inside a zip is a classic bomb pattern)
//
// Sizes come from the central directory (fields the archiver writes), so the
// check itself never decompresses anything.

const (
	// MaxArchiveEntries caps the number of files in one uploaded archive.
	MaxArchiveEntries = 5000
	// MaxArchiveTotalUncompressed caps the sum of uncompressed entry sizes (512 MiB).
	MaxArchiveTotalUncompressed = 512 << 20
	// MaxArchiveEntryUncompressed caps one file's uncompressed size (256 MiB).
	MaxArchiveEntryUncompressed = 256 << 20
	// MaxArchiveExpansionRatio caps total uncompressed / total compressed.
	MaxArchiveExpansionRatio = 200
	// MaxArchiveNested caps how many nested archives (.zip/.jar/.tar/.gz/.7z/.rar)
	// may be present; the skill uploader expects flat file sets.
	MaxArchiveNested = 0
)

// ArchiveEntryInfo is the metadata subset the guard needs (zip.FileHeader fields).
type ArchiveEntryInfo struct {
	Name             string
	CompressedSize   uint64
	UncompressedSize uint64
}

// ArchiveStats summarizes an archive for error messages.
type ArchiveStats struct {
	Entries           int
	TotalCompressed   uint64
	TotalUncompressed uint64
}

// IsNestedArchive reports whether a file name inside an archive is itself an
// archive container (a common ZIP-bomb carrier).
func IsNestedArchive(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".zip", ".jar", ".war", ".ear", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst":
		return true
	}
	return false
}

// CheckArchiveStats validates archive metadata and returns a localized error
// when the archive looks like a bomb / sprawl. Nil means safe to extract.
func CheckArchiveStats(entries []ArchiveEntryInfo) error {
	st := ArchiveStats{Entries: len(entries)}
	nested := 0
	for _, e := range entries {
		st.TotalCompressed += e.CompressedSize
		st.TotalUncompressed += e.UncompressedSize
		if e.UncompressedSize > MaxArchiveEntryUncompressed {
			return locale.Errorf("archive entry %q expands to %d bytes, above the %d byte per-file limit; refusing to extract (possible zip bomb)",
				e.Name, e.UncompressedSize, MaxArchiveEntryUncompressed)
		}
		if IsNestedArchive(e.Name) {
			nested++
		}
	}
	if st.Entries > MaxArchiveEntries {
		return locale.Errorf("archive has %d files, above the %d file limit", st.Entries, MaxArchiveEntries)
	}
	if st.TotalUncompressed > MaxArchiveTotalUncompressed {
		return locale.Errorf("archive expands to %d bytes, above the %d byte limit; refusing to extract (possible zip bomb)",
			st.TotalUncompressed, MaxArchiveTotalUncompressed)
	}
	if st.TotalCompressed > 0 && st.TotalUncompressed/st.TotalCompressed > MaxArchiveExpansionRatio {
		return locale.Errorf("archive expansion ratio %d:1 is above the %d:1 limit; refusing to extract (possible zip bomb)",
			st.TotalUncompressed/st.TotalCompressed, MaxArchiveExpansionRatio)
	}
	if nested > MaxArchiveNested {
		return locale.Errorf("archive contains a nested archive (%d); nested archives are not allowed in uploaded skill packages", nested)
	}
	return nil
}
