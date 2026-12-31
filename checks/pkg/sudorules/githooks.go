package sudorules

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"linumerator/checks/probe"
)

// Bitlab: a sudo rule permitting git with a hook-triggering subcommand (pull,
// merge, checkout, ...) runs a repo-local hook as the victim. The attacker either
// crafts a repository they control with a malicious hook, or - if the permitted
// repository is root-owned - writes its .git/hooks or .git/config. Plain
// break-outs of a *bare* `git` (and a wildcarded `git *`) are already covered by
// the GTFOBins branch of commandCaps; this file adds the pinned-subcommand case
// that branch does not reach.
//
// This is version-dependent (VM-verified on git 2.7.4 and 2.52.0):
//   - `git pull` runs post-merge as root; `git checkout <branch>` runs
//     post-checkout; core.hooksPath (writable .git/config) works from git 2.9 on;
//     core.fsmonitor works on newer git; none fire on 2.7.4 for the config routes.
//   - safe.directory ownership checks (git >= 2.35.2): running git as root on a
//     repository owned by the attacker is refused ("detected dubious ownership"),
//     so the attacker-crafts-own-repo route is blocked on modern git unless a
//     covering `safe.directory` is configured, or the permitted repository is
//     root-owned with an actor-writable hook surface.
//
// So: git < 2.35.2 => confirmed; git >= 2.35.2 without a `safe.directory = *` =>
// LOW unconfirmed; git version unknown => LOW unconfirmed.

// gitHookSubcommands maps a git subcommand that runs a client-side hook to the
// hook it triggers (for the finding). fetch is intentionally absent: it does not
// merge and runs no hook on its own (VM-verified).
var gitHookSubcommands = map[string]string{
	"pull": "post-merge", "merge": "post-merge", "rebase": "post-rewrite",
	"checkout": "post-checkout", "switch": "post-checkout", "clone": "post-checkout",
	"commit": "post-commit", "cherry-pick": "post-commit", "revert": "post-commit",
	"am": "post-applypatch",
}

var gitVersionRe = regexp.MustCompile(`git version (\d+)\.(\d+)(?:\.(\d+))?`)

// gitValueOpts are global git options that consume the next separate argument
// as their value when not written in attached/equals form.
var gitValueOpts = map[string]bool{
	"-C": true, "-c": true,
	"--git-dir": true, "--work-tree": true,
	"--namespace": true, "--super-prefix": true, "--exec-path": true,
}

type gitParsed struct {
	sub     string // hook-triggering subcommand ("pull", "checkout", ...)
	hook    string // hook name ("post-merge", "post-checkout", ...)
	repoDir string // from -C <dir>
	gitDir  string // from --git-dir <dir> or --git-dir=<dir>
}

// gitHookFindings reports the git-hook vector for every rule that permits a git
// hook-triggering subcommand. It mirrors the main loop's suppression logic
// (denied commands, noexec, actor filtering) so it never reports what T-01's main
// pass would consider inert.
func gitHookFindings(t probe.Target, policy Policy) []probe.Finding {
	// Only pay for `git --version` (and the config read) when a rule actually
	// permits a git hook subcommand.
	if !anyGitRule(policy) {
		return nil
	}
	ver, verKnown := gitVersion(t)
	safeDirAll := verKnown && ver.atLeast(2, 35, 2) && gitSafeDirectoryWildcard(t)
	var out []probe.Finding
	for i, rule := range policy.Rules {
		for _, victim := range victims(rule) {
			for _, cmnd := range rule.Cmnds {
				p, ok := parseGitSpec(cmnd.Spec)
				if !ok {
					continue
				}
				if deniedLater(policy, i, rule, cmnd.Spec) {
					continue
				}
				for _, u := range rule.Users {
					// A hook is an exec of a new process, which NOEXEC/INTERCEPT blocks.
					if effectiveNoExec(t, policy, u, cmnd) {
						continue
					}
					if p.hasPinnedRepo() {
						if f, ok := pinnedGitHookFinding(t, policy.Source, u, cmnd.Spec, victim, p, ver, verKnown, safeDirAll); ok {
							for _, actor := range actors(t, policy, []string{u}, victim, cmnd.NoPasswd) {
								ff := f
								ff.Actor = actor
								ff.Evidence = actor + " " + ff.Evidence
								out = append(out, ff)
							}
						}
						continue
					}
					for _, actor := range actors(t, policy, []string{u}, victim, cmnd.NoPasswd) {
						out = append(out, gitHookFinding(policy.Source, actor, victim, p.sub, p.hook, ver, verKnown, safeDirAll))
					}
				}
			}
		}
	}
	return out
}

func (p gitParsed) hasPinnedRepo() bool {
	return strings.HasPrefix(p.repoDir, "/") || strings.HasPrefix(p.gitDir, "/")
}

// resolveGitDir resolves the .git directory (or bare repo dir) for a pinned
// git command. Returns "" when no existing repo directory is found.
func resolveGitDir(t probe.Target, p gitParsed) string {
	if p.gitDir != "" {
		abs := p.gitDir
		if !strings.HasPrefix(abs, "/") && strings.HasPrefix(p.repoDir, "/") {
			abs = path.Join(p.repoDir, abs)
		}
		if strings.HasPrefix(abs, "/") {
			abs = path.Clean(abs)
			if perm, err := t.Stat(abs); err == nil && perm.IsDir {
				return abs
			}
		}
		return ""
	}
	if !strings.HasPrefix(p.repoDir, "/") {
		return ""
	}
	repo := path.Clean(p.repoDir)
	dotGit := path.Join(repo, ".git")
	if perm, err := t.Stat(dotGit); err == nil {
		if perm.IsDir {
			return dotGit
		}
		if body, err := t.Read(dotGit); err == nil {
			for _, line := range strings.Split(body, "\n") {
				if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:"); ok {
					target := strings.TrimSpace(rest)
					if !strings.HasPrefix(target, "/") {
						target = path.Join(repo, target)
					}
					target = path.Clean(target)
					if tp, err := t.Stat(target); err == nil && tp.IsDir {
						return target
					}
				}
			}
		}
	}
	// Bare repository check: directory contains hooks/ or config + HEAD.
	if perm, err := t.Stat(repo); err == nil && perm.IsDir {
		if hp, err := t.Stat(path.Join(repo, "hooks")); err == nil && hp.IsDir {
			return repo
		}
		if _, ok, _ := t.StatFile(path.Join(repo, "config")); ok {
			if _, ok, _ := t.StatFile(path.Join(repo, "HEAD")); ok {
				return repo
			}
		}
	}
	return ""
}

// pinnedGitHookFinding checks a pinned-repository git command (via -C or
// --git-dir) for an invoker-writable .git/config, .git/hooks dir, or executable
// hook file. It never emits an unapplicable mktemp -d suggestion for a clean
// pinned repository.
func pinnedGitHookFinding(t probe.Target, source, invoker, spec, victim string, p gitParsed, ver gitVer, verKnown, safeDirAll bool) (probe.Finding, bool) {
	gitdir := resolveGitDir(t, p)
	if gitdir == "" {
		return probe.Finding{}, false
	}
	gitDirPerm, err := t.Stat(gitdir)
	if err != nil || !gitDirPerm.IsDir {
		return probe.Finding{}, false
	}

	hooksDir := path.Join(gitdir, "hooks")
	configPath := path.Join(gitdir, "config")
	targetHook := path.Join(hooksDir, p.hook)

	hooksCreatable := false
	hooksExists := false
	if hp, err := t.Stat(hooksDir); err == nil && hp.IsDir {
		hooksExists = true
		if f, ok := t.CanCreateIn(hooksDir, victim, ""); ok && invokerCanAccess(t, invoker, hp, f.Actor, victim) {
			hooksCreatable = true
		}
	}

	configWritable := false
	if cp, ok, _ := t.StatFile(configPath); ok {
		if f, ok := t.WritableFor(cp, victim, ""); ok && invokerCanAccess(t, invoker, cp, f.Actor, victim) {
			configWritable = true
		}
	}

	targetHookWritable := false
	otherExecHook := ""
	if hooksExists {
		for _, entry := range t.Entries(hooksDir) {
			name := entry.Name()
			if entry.IsDir() || strings.HasSuffix(name, ".sample") {
				continue
			}
			hp := path.Join(hooksDir, name)
			perm, ok, _ := t.StatFile(hp)
			if !ok {
				continue
			}
			f, writable := t.WritableFor(perm, victim, "")
			if !writable || !invokerCanAccess(t, invoker, perm, f.Actor, victim) {
				continue
			}
			if name == p.hook {
				targetHookWritable = true
			} else if perm.Mode&0o111 != 0 && otherExecHook == "" {
				otherExecHook = hp
			}
		}
	}

	// If .git/hooks does not exist yet, a writable .git directory lets the
	// invoker create it (or write .git/config).
	gitDirCreatable := false
	if !hooksExists {
		if f, ok := t.CanCreateIn(gitdir, victim, ""); ok && invokerCanAccess(t, invoker, gitDirPerm, f.Actor, victim) {
			gitDirCreatable = true
		}
	}

	if !hooksCreatable && !targetHookWritable && !configWritable && otherExecHook == "" && !gitDirCreatable {
		return probe.Finding{}, false
	}

	runas := ""
	if victim != "" && victim != "root" && victim != "ALL" {
		runas = "-u " + victim + " "
	}

	var surface, cmd string
	switch {
	case hooksCreatable || targetHookWritable || gitDirCreatable:
		surface = targetHook
		if gitDirCreatable && !hooksExists {
			cmd = "mkdir -p " + hooksDir + " && printf '#!/bin/sh\\n/bin/sh' > " + targetHook +
				" && chmod +x " + targetHook + " && sudo " + runas + spec + "   # " + p.hook + " runs as " + victim
		} else {
			cmd = "printf '#!/bin/sh\\n/bin/sh' > " + targetHook +
				" && chmod +x " + targetHook + " && sudo " + runas + spec + "   # " + p.hook + " runs as " + victim
		}
	case configWritable:
		surface = configPath
		cmd = "mkdir -p /tmp/hooks && printf '#!/bin/sh\\n/bin/sh' > /tmp/hooks/" + p.hook +
			" && chmod +x /tmp/hooks/" + p.hook +
			" && printf '[core]\\n\\thooksPath = /tmp/hooks\\n' >> " + configPath +
			" && sudo " + runas + spec + "   # core.hooksPath requires git >= 2.9"
	default:
		surface = otherExecHook
		cmd = "printf '#!/bin/sh\\n/bin/sh' > " + otherExecHook +
			" && chmod +x " + otherExecHook + " && sudo " + runas + spec + "   # hook runs as " + victim
	}

	ownedByRootOrVictim := gitDirPerm.UID == 0 || gitDirPerm.Owner == "root" || gitDirPerm.Owner == victim
	confirmed := ownedByRootOrVictim || (verKnown && (!ver.atLeast(2, 35, 2) || safeDirAll))

	if confirmed {
		why := "git < 2.35.2 has no safe.directory ownership check"
		switch {
		case ownedByRootOrVictim:
			why = gitdir + " is owned by " + gitDirPerm.OwnerString() + ", so safe.directory permits it"
		case verKnown && ver.atLeast(2, 35, 2):
			why = "a `safe.directory = *` is configured, bypassing the ownership check"
		}
		return probe.Finding{
			Path:     source,
			Evidence: "may run '" + spec + "' as " + victim + ", and " + surface + " is writable (" + why + ")",
			Gains:    victim,
			Effect:   "run code as " + victim + " via a hook in the pinned git repository " + gitdir,
			Command:  "drop the git sudo grant, or make the target a fixed root-owned repo with root-only .git (no actor-writable .git/hooks or .git/config)",
			Exploit:  cmd,
		}, true
	}

	verDesc := "git version unknown"
	if verKnown {
		verDesc = "git " + ver.String()
	}
	return probe.Finding{
		Path:     source,
		Evidence: "may run '" + spec + "' as " + victim + ", and " + surface + " is writable, but " + gitdir + " is owned by " + gitDirPerm.OwnerString() + " and " + verDesc + " may block it via safe.directory (unconfirmed)",
		Gains:    victim,
		Effect:   "run code as " + victim + " only if a `safe.directory` covers " + gitdir,
		Command:  "drop the git sudo grant, or make the target a fixed root-owned repo with root-only .git (no actor-writable .git/hooks or .git/config)",
		Exploit:  cmd,
		Sev:      probe.SevLow,
	}, true
}

// anyGitRule reports whether any rule grants git with a hook-triggering subcommand.
func anyGitRule(policy Policy) bool {
	for _, rule := range policy.Rules {
		for _, cmnd := range rule.Cmnds {
			if _, ok := parseGitSpec(cmnd.Spec); ok {
				return true
			}
		}
	}
	return false
}

// gitHookFinding builds one git-hook finding, confirmed or LOW-unconfirmed by git
// version and safe.directory.
func gitHookFinding(source, actor, victim, sub, hook string, ver gitVer, verKnown, safeDirAll bool) probe.Finding {
	runas := ""
	if victim != "" && victim != "root" && victim != "ALL" {
		runas = "-u " + victim + " "
	}
	confirmed := !verKnown || !ver.atLeast(2, 35, 2) || safeDirAll
	// git < 2.35.2, or a `safe.directory = *` on modern git: the attacker's own
	// repository is honoured, so the hook runs as the victim.
	if !verKnown {
		// Unknown version: cannot derive whether safe.directory blocks it.
		confirmed = false
	}
	craft := "cd $(mktemp -d) && git init -q . && git commit -q --allow-empty -m x && git branch feature && " +
		"printf '#!/bin/sh\\n/bin/sh' > .git/hooks/" + hook + " && chmod +x .git/hooks/" + hook +
		" && sudo " + runas + "git " + sub + "   # " + hook + " runs as " + victim

	if confirmed {
		why := "git < 2.35.2 has no safe.directory ownership check"
		if verKnown && ver.atLeast(2, 35, 2) {
			why = "a `safe.directory = *` is configured, bypassing the ownership check"
		}
		return probe.Finding{
			Path:     source,
			Evidence: actor + " may run 'git " + sub + "' as " + victim + ", which runs the repo-local " + hook + " hook (" + why + ")",
			Actor:    actor,
			Gains:    victim,
			Effect:   "run code as " + victim + " via a " + hook + " hook in a git repository the actor controls",
			Command:  "drop the git sudo grant, or restrict it to a fixed root-owned repo (git >= 2.35.2 safe.directory ownership check) with no actor-writable .git",
			Exploit:  craft,
		}
	}
	// git >= 2.35.2, no covering safe.directory: the attacker-owned-repo route is
	// blocked. Still a path against a root-owned repo with an actor-writable
	// .git/hooks or .git/config, or if safe.directory is broadened - report LOW.
	return probe.Finding{
		Path:     source,
		Evidence: actor + " may run 'git " + sub + "' as " + victim + "; git " + ver.String() + " runs the " + hook + " hook, but its safe.directory ownership check (git >= 2.35.2) blocks an attacker-owned repo (unconfirmed)",
		Actor:    actor,
		Gains:    victim,
		Effect:   "run code as " + victim + " only if a `safe.directory` covers the repo, or the permitted repo is root-owned with an actor-writable .git/hooks or .git/config",
		Command:  "check: git config --system --get-all safe.directory; and whether a fixed root-owned repo with a writable .git/hooks is the target of 'git " + sub + "'",
		Sev:      probe.SevLow,
	}
}

// parseGitSpec parses a sudo command spec for a git invocation with a
// hook-triggering subcommand, consuming option arguments (-C, -c, --git-dir,
// --work-tree, --namespace, --super-prefix, --exec-path) and capturing any
// pinned repo/git-dir path. Only a pinned subcommand counts; a bare `git` or
// `git *` is handled by the GTFOBins branch instead.
func parseGitSpec(spec string) (gitParsed, bool) {
	fields := strings.Fields(strings.TrimSpace(spec))
	if len(fields) == 0 || strings.ToLower(path.Base(fields[0])) != "git" {
		return gitParsed{}, false
	}
	var p gitParsed
	setRepoDir := func(val string) {
		val = strings.Trim(val, `"'`)
		if strings.HasPrefix(val, "/") || p.repoDir == "" {
			p.repoDir = val
		} else {
			p.repoDir = path.Join(p.repoDir, val)
		}
	}
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		if f == "--" {
			break
		}
		if gitValueOpts[f] {
			if i+1 < len(fields) {
				val := fields[i+1]
				switch f {
				case "-C":
					setRepoDir(val)
				case "--git-dir":
					p.gitDir = strings.Trim(val, `"'`)
				}
				i++
			}
			continue
		}
		switch {
		case strings.HasPrefix(f, "--git-dir="):
			p.gitDir = strings.Trim(strings.TrimPrefix(f, "--git-dir="), `"'`)
			continue
		case strings.HasPrefix(f, "-C") && len(f) > 2:
			setRepoDir(strings.TrimPrefix(f, "-C"))
			continue
		case strings.HasPrefix(f, "--work-tree="),
			strings.HasPrefix(f, "--namespace="),
			strings.HasPrefix(f, "--super-prefix="),
			strings.HasPrefix(f, "--exec-path="),
			strings.HasPrefix(f, "-c") && len(f) > 2:
			continue
		case strings.HasPrefix(f, "-"):
			continue
		}
		if h, found := gitHookSubcommands[strings.ToLower(f)]; found {
			p.sub = strings.ToLower(f)
			p.hook = h
			return p, true
		}
		return gitParsed{}, false // first non-option token is not a hook subcommand
	}
	return gitParsed{}, false
}

type gitVer struct{ major, minor, patch int }

func (v gitVer) atLeast(ma, mi, pa int) bool {
	if v.major != ma {
		return v.major > ma
	}
	if v.minor != mi {
		return v.minor > mi
	}
	return v.patch >= pa
}

func (v gitVer) String() string {
	return strconv.Itoa(v.major) + "." + strconv.Itoa(v.minor) + "." + strconv.Itoa(v.patch)
}

// gitVersion returns the installed git version, parsed from `git --version`.
func gitVersion(t probe.Target) (gitVer, bool) {
	out, err := t.Command("git", "--version")
	if err != nil {
		return gitVer{}, false
	}
	m := gitVersionRe.FindStringSubmatch(out)
	if m == nil {
		return gitVer{}, false
	}
	ma, _ := strconv.Atoi(m[1])
	mi, _ := strconv.Atoi(m[2])
	pa, _ := strconv.Atoi(m[3]) // "" -> 0
	return gitVer{ma, mi, pa}, true
}

// gitSafeDirectoryWildcard reports whether the system or root global gitconfig
// sets `safe.directory = *`, which disables the ownership check that otherwise
// blocks `sudo git` in an attacker-owned repository.
func gitSafeDirectoryWildcard(t probe.Target) bool {
	for _, p := range []string{"/etc/gitconfig", "/root/.gitconfig", "/root/.config/git/config"} {
		body, err := t.Read(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(body, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "directory") {
				if v := strings.TrimSpace(strings.TrimPrefix(line, "directory")); strings.HasPrefix(v, "=") {
					if strings.TrimSpace(strings.Trim(strings.TrimSpace(v[1:]), `"'`)) == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}
