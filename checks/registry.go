// Package checks runs the Linux security checks and collects their
// results. Every check is a registry entry below; the implementation lives
// in its own package under checks/pkg, is written as a pure scan(Target) so
// it can be unit tested against a sandbox filesystem, and is documented one file
// per case under docs.
//
// The cases are grouped by theme so related checks sit together:
//
//	T-01..T-03  sudo policy      (rules, LD_PRELOAD, token hijack)
//	T-04..T-06  setuid & caps    (exploitable suid, planted suid, capabilities)
//	T-07..T-08  scheduled exec   (cron, systemd units & ELF RPATH/RUNPATH)
//	T-09..T-11  writable files   (account DBs, ld.so.preload, login profiles)
//	T-12..T-13  remote/container (Docker/Podman/containerd/CRI-O/privileged container, NFS)
//	T-14        privileged groups (lxd/lxc, disk, libvirt, incus-admin, microk8s, adm, shadow, …)
//	T-15..T-16  escalation config (writable PATH dirs, doas)
//	T-17        credential hygiene (histories, SSH keys, credential & config stores, process cmdlines)
//	T-18        writable critical root configuration
//	T-19        system security configuration (kernel sysctls, ASLR, MAC, login.defs)
//	T-20        sshd configuration
//	T-21        SysV / inetd     (writable init.d scripts, inetd/xinetd config & server binaries, Postfix pipes)
//	T-22        process programs (writable binaries & interpreter scripts of running processes)
//	T-23        session sockets  (connectable tmux server sockets)
//	T-24        database trust   (passwordless PostgreSQL/Redis/MySQL)
//
// IDs are sequential, in output order.
package checks

import (
	"linumerator/checks/pkg/authfiles"
	capabilitiespkg "linumerator/checks/pkg/capabilities"
	"linumerator/checks/pkg/credexposure"
	crontabpkg "linumerator/checks/pkg/crontab"
	"linumerator/checks/pkg/dbconfig"
	"linumerator/checks/pkg/doasconf"
	"linumerator/checks/pkg/docker"
	"linumerator/checks/pkg/dynamicloader"
	"linumerator/checks/pkg/groupprivesc"
	"linumerator/checks/pkg/loginprofiles"
	"linumerator/checks/pkg/nfsexports"
	"linumerator/checks/pkg/pathdirs"
	"linumerator/checks/pkg/procprograms"
	"linumerator/checks/pkg/sessionsockets"
	"linumerator/checks/pkg/sshdconfig"
	"linumerator/checks/pkg/sudorules"
	"linumerator/checks/pkg/sudotoken"
	"linumerator/checks/pkg/suidbins"
	"linumerator/checks/pkg/suidscope"
	"linumerator/checks/pkg/sysconfig"
	"linumerator/checks/pkg/systemctlservices"
	"linumerator/checks/pkg/sysvinit"
	"linumerator/checks/pkg/writableconfigs"
)

// Entry is one check in the registry.
type Entry struct {
	ID   string // reports identifier, e.g. "T-09"
	Ref  string // MITRE ATT&CK technique, empty when the case has no mapping
	Name string // what the case looks for
	Doc  string // basename of the case document under docs, empty when it is not written yet
	Run  func() (bool, string)
}

// registry is the complete set of Linux checks, executed in order.
var registry = []Entry{
	// --- sudo policy -------------------------------------------------------
	{
		ID: "T-01", Ref: "T1548.003",
		Name: "Sudo rules that allow privilege escalation",
		Doc:  "T-01-sudo-rules.md",
		Run:  sudorules.Check,
	},
	{
		ID: "T-02", Ref: "T1574.006",
		Name: "LD_PRELOAD allowed through sudoers",
		Doc:  "T-02-ld-preload-sudoers.md",
		Run:  sudorules.CheckPreload,
	},
	{
		ID: "T-03", Ref: "T1548.003",
		Name: "Sudo token hijack via ptrace (sudo caching)",
		Doc:  "T-03-sudo-token-hijack.md",
		Run:  sudotoken.Check,
	},
	// --- setuid & capabilities --------------------------------------------
	{
		ID: "T-04", Ref: "T1548.001",
		Name: "Exploitable SUID/SGID binaries",
		Doc:  "T-04-exploitable-suid-binaries.md",
		Run:  suidbins.Check,
	},
	{
		ID: "T-05", Ref: "T1548.001",
		Name: "Setuid binaries in attacker-controlled locations",
		Doc:  "T-05-setuid-binary-locations.md",
		Run:  suidscope.Check,
	},
	{
		ID: "T-06", Ref: "T1548.001",
		Name: "Dangerous Linux file capabilities",
		Doc:  "T-06-dangerous-file-capabilities.md",
		Run:  capabilitiespkg.Check,
	},
	// --- scheduled / service execution ------------------------------------
	{
		ID: "T-07", Ref: "T1053.003",
		Name: "Writable crontab entries and scripts",
		Doc:  "T-07-writable-cron.md",
		Run:  crontabpkg.Check,
	},
	{
		ID: "T-08", Ref: "T1543.002",
		Name: "Writable systemd service files, targets, and ELF RPATH/RUNPATH",
		Doc:  "T-08-writable-systemd-services.md",
		Run:  systemctlservices.Check,
	},
	// --- writable sensitive files -----------------------------------------
	{
		ID: "T-09", Ref: "T1098.001",
		Name: "Writable account databases",
		Doc:  "T-09-writable-account-databases.md",
		Run:  authfiles.Check,
	},
	{
		ID: "T-10", Ref: "T1574.006",
		Name: "Writable dynamic-loader config (ld.so.preload, ld.so.conf.d)",
		Doc:  "T-10-writable-ld-so-preload.md",
		Run:  dynamicloader.Check,
	},
	{
		ID: "T-11", Ref: "T1546.004",
		Name: "Writable login and boot profiles",
		Doc:  "T-11-writable-login-profiles.md",
		Run:  loginprofiles.Check,
	},
	// --- remote / container -----------------------------------------------
	{
		ID: "T-12", Ref: "TA0004",
		Name: "Container runtime privilege escalation (Docker, Podman, containerd, CRI-O, privileged container)",
		Doc:  "T-12-docker-privilege-escalation.md",
		Run:  docker.Check,
	},
	{
		ID:   "T-13",
		Name: "NFS exports without root squash",
		Doc:  "T-13-nfs-root-squash.md",
		Run:  nfsexports.Check,
	},
	// --- privileged group membership --------------------------------------
	{
		ID: "T-14", Ref: "TA0004",
		Name: "Privileged group membership (lxd/lxc, disk, libvirt, incus-admin, microk8s, adm, shadow, …)",
		Doc:  "T-14-privileged-groups.md",
		Run:  groupprivesc.Check,
	},
	// --- escalation configuration -----------------------------------------
	{
		ID: "T-15", Ref: "T1574.007",
		Name: "Writable directories on the command search path",
		Doc:  "T-15-writable-path-dirs.md",
		Run:  pathdirs.Check,
	},
	{
		ID: "T-16", Ref: "T1548.003",
		Name: "Permissive or writable doas configuration",
		Doc:  "T-16-doas-configuration.md",
		Run:  doasconf.Check,
	},
	// --- credential exposure & SSH hygiene --------------------------------
	{
		ID: "T-17", Ref: "T1552",
		Name: "Exposed credentials in shell history, SSH keys, config stores and process command lines",
		Doc:  "T-17-exposed-credentials.md",
		Run:  credexposure.Check,
	},
	// --- writable privileged files ----------------------------------------
	{
		ID: "T-18", Ref: "T1556.003",
		Name: "Writable critical root configuration (sudoers, PAM, polkit, udev, hooks, GRUB)",
		Doc:  "T-18-writable-critical-configs.md",
		Run:  writableconfigs.Check,
	},
	// --- system security configuration ----------------------------------
	{
		ID:   "T-19",
		Name: "System security configuration (kernel sysctls, ASLR, SELinux/AppArmor, login.defs)",
		Doc:  "T-19-system-security-configuration.md",
		Run:  sysconfig.Check,
	},
	{
		ID: "T-20", Ref: "T1021.004",
		Name: "SSH daemon configuration and writable sshd config files",
		Doc:  "T-20-sshd-configuration.md",
		Run:  sshdconfig.Check,
	},
	// --- SysV / inetd service execution -----------------------------------
	{
		ID: "T-21", Ref: "T1037",
		Name: "Writable SysV init scripts, inetd/xinetd configuration and server binaries, and Postfix pipe transports",
		Doc:  "T-21-sysv-inetd-services.md",
		Run:  sysvinit.Check,
	},
	// --- running process executables & scripts ----------------------------
	{
		ID: "T-22", Ref: "T1574",
		Name: "Writable binaries and interpreter scripts of running processes",
		Doc:  "T-22-running-process-programs.md",
		Run:  procprograms.Check,
	},
	// --- session / agent sockets ------------------------------------------
	{
		ID: "T-23", Ref: "T1563",
		Name: "Connectable tmux session sockets",
		Doc:  "T-23-session-sockets.md",
		Run:  sessionsockets.Check,
	},
	// --- passwordless local databases -------------------------------------
	{
		ID: "T-24", Ref: "T1552.001",
		Name: "Local databases accepting passwordless connections (PostgreSQL trust, Redis, MongoDB, MySQL)",
		Doc:  "T-24-database-trust.md",
		Run:  dbconfig.Check,
	},
}
