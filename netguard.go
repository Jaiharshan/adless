package main

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// localGuard decides whether an address belongs to the local network. A home
// server often has a public IPv6 address, so without this check a machine with
// no firewall would answer DNS for, and show its login page to, the internet.
type localGuard struct {
	mu   sync.Mutex
	nets []netip.Prefix // subnets of our own interfaces
	next time.Time      // when to read them again
}

var lan localGuard

func (g *localGuard) allows(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, n := range g.subnets() {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// allowsHostPort is allows for a "host:port" string; anything unreadable is refused.
func (g *localGuard) allowsHostPort(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && g.allows(ap.Addr())
}

// subnets lists our interface networks, re-read now and then because the
// provider can change a home's IPv6 prefix at any time.
func (g *localGuard) subnets() []netip.Prefix {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := time.Now(); now.After(g.next) {
		g.next = now.Add(30 * time.Second)
		if addrs, err := net.InterfaceAddrs(); err == nil {
			g.nets = nil
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					g.nets = append(g.nets, p.Masked())
				}
			}
		}
	}
	return g.nets
}
