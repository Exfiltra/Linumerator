package gtfobins

// Supplementary GTFOBins entries that are not in the generated gtfobins_data.go.
// They are kept in this hand-authored file so the generated data can be
// regenerated from upstream without losing them; an init adds them to the
// capability maps only when the generator has not already provided an entry.
//
// ht and mcedit are full-screen editors (GTFOBins functions: File read and File
// write; neither has a shell escape of its own). Run as another user via sudo or
// setuid they read or overwrite any file as that user - e.g. edit /etc/sudoers,
// /etc/passwd or /etc/shadow to obtain root. OSCP: ht on Kioptrix Level 3
// (sudo /usr/local/bin/ht). pip3 is the versioned alias of pip and shares its
// break-outs.
//
// Verified against the behaviour the tool relies on, not copied from the
// (currently unreachable) GTFOBins site; the commands are runnable as written.
func init() {
	editors := map[string][]rawCap{
		"ht": {
			{"file-write", "ht /path/to/output-file   # edit, then F2 to save and F10 to quit"},
			{"file-read", "ht /path/to/input-file"},
		},
		"mcedit": {
			{"file-write", "mcedit /path/to/output-file   # edit, then F2 to save and F10 to quit"},
			{"file-read", "mcedit /path/to/input-file"},
		},
	}
	for nameKey, caps := range editors {
		if _, ok := sudoCaps[nameKey]; !ok {
			sudoCaps[nameKey] = caps
		}
		if _, ok := suidCaps[nameKey]; !ok {
			suidCaps[nameKey] = caps
		}
	}

	// pip3 shares pip's break-outs (same program, versioned name).
	if _, ok := sudoCaps["pip3"]; !ok {
		if c, ok := sudoCaps["pip"]; ok {
			sudoCaps["pip3"] = c
		}
	}
	if _, ok := suidCaps["pip3"]; !ok {
		if c, ok := suidCaps["pip"]; ok {
			suidCaps["pip3"] = c
		}
	}
}
