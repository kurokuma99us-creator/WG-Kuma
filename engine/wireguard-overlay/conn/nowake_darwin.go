/* SPDX-License-Identifier: MIT
 *
 * VPNonly addition: keep tunnel traffic from waking a sleeping Mac.
 *
 * While a Mac sleeps, its Wi-Fi chip wakes it for any packet sent to a local
 * port that has an open socket, unless that socket opted out with
 * SO_NOWAKEFROMSLEEP (XNU, bsd/netinet/in_pcblist.c). Every packet for every
 * app on the VPN arrives on this one UDP port, so a closed lid with a busy
 * app on the VPN woke the Mac again and again, all night, until the battery
 * ran out. With the option set, the Wi-Fi chip drops those packets while the
 * Mac sleeps, and TCP sends them again once it's awake.
 */

package conn

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// soNoWakeFromSleep is SO_NOWAKEFROMSLEEP from XNU's sys/socket_private.h.
// The public headers and x/sys/unix leave it out.
const soNoWakeFromSleep = 0x10000

func init() {
	controlFns = append(controlFns,
		func(network, address string, c syscall.RawConn) error {
			// Best effort, like the buffer sizes: the tunnel works without it.
			return c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, soNoWakeFromSleep, 1)
			})
		},
	)
}
