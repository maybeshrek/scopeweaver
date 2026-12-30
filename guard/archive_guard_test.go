package guard

import "testing"

func TestCheckArchiveStatsAllowsNormalArchive(t *testing.T) {
	entries := []ArchiveEntryInfo{
		{Name: "skill/SKILL.md", CompressedSize: 500, UncompressedSize: 2000},
		{Name: "skill/scripts/run.py", CompressedSize: 800, UncompressedSize: 3000},
	}
	if err := CheckArchiveStats(entries); err != nil {
		t.Fatalf("normal archive rejected: %v", err)
	}
}

func TestCheckArchiveStatsRejectsBombPatterns(t *testing.T) {
	cases := map[string][]ArchiveEntryInfo{
		"ratio": {
			{Name: "a.txt", CompressedSize: 1, UncompressedSize: 100000},
		},
		"per-entry-size": {
			{Name: "big.bin", CompressedSize: 1 << 20, UncompressedSize: MaxArchiveEntryUncompressed + 1},
		},
		"total-size": func() []ArchiveEntryInfo {
			var e []ArchiveEntryInfo
			for i := 0; i < 4; i++ {
				e = append(e, ArchiveEntryInfo{Name: "p", CompressedSize: 100 << 20, UncompressedSize: 140 << 20})
			}
			return e
		}(),
		"too-many-files": func() []ArchiveEntryInfo {
			var e []ArchiveEntryInfo
			for i := 0; i < MaxArchiveEntries+1; i++ {
				e = append(e, ArchiveEntryInfo{Name: "f", CompressedSize: 10, UncompressedSize: 20})
			}
			return e
		}(),
		"nested": {
			{Name: "inner.zip", CompressedSize: 100, UncompressedSize: 200},
		},
	}
	for name, entries := range cases {
		if err := CheckArchiveStats(entries); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}
