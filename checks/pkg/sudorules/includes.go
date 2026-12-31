package sudorules

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"linumerator/checks/probe"
)

// maxIncludeDepth caps #include/@include recursion. sudo itself stops at 128
// nested files; real policies use one or two levels, and the cap only guards
// against a loop the seen-set does not catch.
const maxIncludeDepth = 8

// includeRe matches the four include directives: "#include FILE",
// "#includedir DIR" and the sudo >= 1.9.1 "@include FILE" / "@includedir DIR".
// The path may be double-quoted (sudo 1.9 allows spaces that way).
var includeRe = regexp.MustCompile(`^[#@](includedir|include)\s+(.+?)\s*$`)

// uidSpecRe matches a line that begins with a "#uid" user token ("#1004 ALL=..."):
// sudo parses it as a user specification, not a comment (visudo -c accepts it and
// sudo -l lists the grant; VM-verified on Ubuntu 16.04 / sudo 1.8.16).
var uidSpecRe = regexp.MustCompile(`^#[0-9]+[\s,]`)

// isCommentLine reports whether a trimmed sudoers line is a comment. A leading
// "#uid" user token, and the include directives, are not comments.
func isCommentLine(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "#") {
		return false
	}
	if uidSpecRe.MatchString(trimmed) {
		return false
	}
	return true
}

// isIncludeLine reports whether a trimmed line is an include directive.
func isIncludeLine(trimmed string) bool {
	return includeRe.MatchString(trimmed)
}

// expandIncludes returns content with each #include/@include and
// #includedir/@includedir directive replaced, in place, by the content of the
// file(s) it names, recursively. Relative paths resolve against the including
// file's directory (sudo >= 1.9.1 semantics); "%h" is replaced by the short host
// name. Files sudo would refuse (bad owner or mode) or ignore (names with a dot
// or trailing "~" inside an includedir) are skipped, as are unreadable ones.
// seen records every file pulled in, so the caller's /etc/sudoers.d pass does
// not read one twice, and so an include loop terminates.
func expandIncludes(t probe.Target, content, file string, depth int, seen map[string]bool) string {
	if depth > maxIncludeDepth || !strings.Contains(content, "include") {
		return content
	}
	var out strings.Builder
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\t", " "))
		m := includeRe.FindStringSubmatch(trimmed)
		if m == nil {
			out.WriteString(raw)
			out.WriteString("\n")
			continue
		}
		target := includeTarget(t, m[2], file)
		if target == "" {
			continue
		}
		if m[1] == "include" {
			out.WriteString(readIncluded(t, target, depth, seen))
			continue
		}
		var names []string
		for _, e := range t.Entries(target) {
			if e.IsDir() || ignored(e.Name()) {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names) // sudo reads an includedir in lexical order
		for _, n := range names {
			out.WriteString(readIncluded(t, path.Join(target, n), depth, seen))
		}
	}
	return out.String()
}

// readIncluded reads one included file (if sudo would honour it and it has not
// been read already) and expands its own includes.
func readIncluded(t probe.Target, p string, depth int, seen map[string]bool) string {
	if seen[p] || !sudoersHonoured(t, p) {
		return ""
	}
	seen[p] = true
	body, err := t.Read(p)
	if err != nil {
		return ""
	}
	return expandIncludes(t, body, p, depth+1, seen) + "\n"
}

// includeTarget resolves the path argument of an include directive.
func includeTarget(t probe.Target, arg, file string) string {
	arg = strings.TrimSpace(arg)
	if len(arg) >= 2 && strings.HasPrefix(arg, `"`) && strings.HasSuffix(arg, `"`) {
		arg = arg[1 : len(arg)-1]
	} else if f := strings.Fields(arg); len(f) > 0 {
		arg = f[0]
	}
	if arg == "" {
		return ""
	}
	if strings.Contains(arg, "%h") {
		host := ""
		if h, err := t.Read("/etc/hostname"); err == nil {
			host = strings.TrimSpace(h)
			if i := strings.IndexByte(host, '.'); i >= 0 {
				host = host[:i]
			}
		}
		if host == "" {
			return ""
		}
		arg = strings.ReplaceAll(arg, "%h", host)
	}
	if !strings.HasPrefix(arg, "/") {
		arg = path.Join(path.Dir(file), arg)
	}
	return path.Clean(arg)
}

// resolveUIDTokens rewrites "#uid" tokens in a rule's user and run-as lists to
// the account name, when the uid is in the target's passwd file, so evidence,
// actor matching and Defaults scoping see the real account. An unknown uid (for
// example a directory-service account) is kept as "#uid" and still reported.
func resolveUIDTokens(t probe.Target, rules []Rule) {
	for i := range rules {
		for j, u := range rules[i].Users {
			rules[i].Users[j] = resolveUIDToken(t, strings.TrimSpace(u))
		}
		for j, r := range rules[i].RunAs {
			rules[i].RunAs[j] = resolveUIDToken(t, strings.TrimSpace(r))
		}
	}
}
