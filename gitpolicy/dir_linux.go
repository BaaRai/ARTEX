package gitpolicy

import "golang.org/x/sys/unix"

// Traversal needs a directory handle, not permission to list ancestors such
// as / under Landlock. Actual reads and writes still check their own grants.
const dirAccess = unix.O_PATH
