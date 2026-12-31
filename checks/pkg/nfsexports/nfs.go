// Package nfsexports implements check T-13: NFS exports shared with
// no_root_squash, which let a root user on a client create root-owned setuid
// files on the server and so gain root on the server.
//
// This replaces a version whose Pass result carried an empty reason and that did
// not name the affected share.
package nfsexports

import (
	"sort"
	"strings"

	"linumerator/checks/probe"
)

const exportsFile = "/etc/exports"

// Check reports NFS exports that disable root squashing.
func Check() (bool, string) { return scan(probe.System()) }

func scan(t probe.Target) (bool, string) {
	content, err := t.Read(exportsFile)
	if err != nil {
		return false, "No NFS exports configured"
	}

	var findings []probe.Finding
	for _, raw := range strings.Split(content, "\n") {
		// A '#' introduces a comment to the end of the line (exports(5)), so strip
		// from the first '#' before parsing - otherwise a note like "# avoid
		// no_root_squash" on a safe export reads as a finding.
		line := raw
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		share := fields[0]
		// Each remaining field is a client spec: "client(opt,opt)". Report only a
		// client whose option list is BOTH writable and root-trusting, because the
		// setuid-file attack needs to WRITE a file AND keep root's uid:
		//   - the Linux export default is ro, so "rw" must be explicit; a read-only
		//     export cannot be written to, no_root_squash or not;
		//   - root is squashed by default, so "no_root_squash" must be explicit;
		//   - "all_squash" re-squashes every uid including root, which defeats it.
		for _, spec := range fields[1:] {
			client, opts := splitClientSpec(spec)
			if !opts["rw"] || !opts["no_root_squash"] || opts["all_squash"] {
				continue
			}
			findings = append(findings, probe.Finding{
				Path:     share,
				Evidence: "is exported rw,no_root_squash to " + client + " (" + exportsFile + ")",
				Actor:    "root on any client that can mount it",
				Gains:    "root",
				Effect:   "write a root-owned setuid shell onto the share and run it on the server",
				Command:  "export with root_squash (remove no_root_squash) in " + exportsFile,
				Exploit:  "mount -t nfs server:" + share + " /mnt && cp /bin/bash /mnt/rb && chmod +s /mnt/rb   # then on server: " + share + "/rb -p",
				// The precondition is the export entry's options, not the share
				// directory's mode, so show the export rather than the default `namei -l`.
				Confirm: "showmount -e localhost 2>/dev/null; grep " + probe.ShellQuote(share) + " " + probe.ShellQuote(exportsFile),
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Evidence < findings[j].Evidence
	})
	return probe.Verdict(t.Report(findings))
}

// splitClientSpec parses one export client spec "client(opt,opt,...)" into the
// client name and the set of options (lowercased). A spec with no parentheses is
// a bare client that takes the server defaults (ro, root_squash) and so carries
// no options. A field that begins with '(' is the dangerous space-before-parens
// form, where the options apply to everyone; its client is rendered as "* (world)".
func splitClientSpec(spec string) (client string, opts map[string]bool) {
	opts = map[string]bool{}
	open := strings.IndexByte(spec, '(')
	if open < 0 || !strings.HasSuffix(spec, ")") {
		return spec, opts // bare client: server defaults, no options
	}
	client = spec[:open]
	if client == "" {
		client = "* (world)"
	}
	for _, o := range strings.Split(spec[open+1:len(spec)-1], ",") {
		if o = strings.ToLower(strings.TrimSpace(o)); o != "" {
			opts[o] = true
		}
	}
	return client, opts
}
