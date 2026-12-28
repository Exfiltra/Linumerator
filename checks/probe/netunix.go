package probe

import (
	"strconv"
	"strings"
)

// soAcceptCon is the SO_ACCEPTCON flag in /proc/net/unix: the socket is
// listening (a bound server), not merely a connected endpoint. A session socket
// is only a takeover target while a server is actually accepting on it.
const soAcceptCon = 0x10000

// ListeningUnixSockets returns the set of filesystem paths of Unix-domain
// sockets that are currently listening (SO_ACCEPTCON) on the target. Abstract
// sockets (names beginning with '@', which have no filesystem path and no mode
// to abuse) are excluded. The map is empty when /proc/net/unix cannot be read.
//
// /proc/net/unix is world-readable, so this works from any account. Each line is:
//
//	Num RefCount Protocol Flags Type St Inode Path
//
// with Flags at field 3 (hex) and the optional Path at field 7.
func (t Target) ListeningUnixSockets() map[string]bool {
	data, err := t.Read("/proc/net/unix")
	if err != nil {
		return map[string]bool{}
	}
	out := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue // no path, or a header/short line
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&soAcceptCon == 0 {
			continue // not a listening server
		}
		path := fields[7]
		if path == "" || strings.HasPrefix(path, "@") {
			continue // unnamed or abstract socket: no filesystem path to abuse
		}
		out[path] = true
	}
	return out
}
