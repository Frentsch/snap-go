// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package udpsock

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// mmsghdr is the kernel's struct mmsghdr.
type mmsghdr struct {
	hdr unix.Msghdr
	len uint32
}

// batch holds the arguments of a recvmmsg or sendmmsg call. It is reused, so
// that a call allocates nothing.
type batch struct {
	hdrs  [MaxBatch]mmsghdr
	iovs  [MaxBatch]unix.Iovec
	names [MaxBatch]unix.RawSockaddrInet6 // large enough for IPv4 also

	// trap is the number of the system call. The call transfers the first
	// count messages; n and errno are its result.
	trap  uintptr
	count int
	n     int
	errno syscall.Errno
	// call is b.do, bound once because binding it allocates.
	call func(fd uintptr) bool
}

func newBatch(trap uintptr) *batch {
	b := &batch{trap: trap}
	b.call = b.do
	for i := range b.hdrs {
		b.hdrs[i].hdr.Iov = &b.iovs[i]
		b.hdrs[i].hdr.SetIovlen(1)
		b.hdrs[i].hdr.Name = (*byte)(unsafe.Pointer(&b.names[i]))
	}
	return b
}

// do makes the system call. It returns false if the socket is not ready, so
// that the runtime waits until it is and calls it again.
func (b *batch) do(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall6(b.trap, fd, uintptr(unsafe.Pointer(&b.hdrs[0])),
			uintptr(b.count), unix.MSG_DONTWAIT, 0, 0)
		switch errno {
		case unix.EINTR:
			continue
		case unix.EAGAIN:
			return false
		}
		b.n, b.errno = int(n), errno
		return true
	}
}

func (b *batch) setBuf(i int, buf []byte) {
	b.iovs[i].Base = unsafe.SliceData(buf)
	b.iovs[i].SetLen(len(buf))
}

// writeBatches holds the batches of WriteBatch, which is called
// concurrently.
var writeBatches = sync.Pool{New: func() any { return newBatch(unix.SYS_SENDMMSG) }}

type batchConn struct {
	raw syscall.RawConn
	// inet6 is set for an IPv6 socket, which takes IPv4 addresses in their
	// IPv4-mapped form.
	inet6 bool
	read  *batch
}

func (c *batchConn) init(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var domain int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		domain, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return os.NewSyscallError("getsockopt", sockErr)
	}
	c.raw = raw
	c.inet6 = domain == unix.AF_INET6
	c.read = newBatch(unix.SYS_RECVMMSG)
	return nil
}

func (c *batchConn) readBatch(_ *net.UDPConn, ms []Message) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	b := c.read
	for i := range ms {
		b.setBuf(i, ms[i].Buf)
		b.hdrs[i].hdr.Namelen = unix.SizeofSockaddrInet6
	}
	b.count = len(ms)
	if err := c.raw.Read(b.call); err != nil {
		return 0, err
	}
	if b.errno != 0 {
		return 0, os.NewSyscallError("recvmmsg", b.errno)
	}
	for i := range ms[:b.n] {
		ms[i].N = int(b.hdrs[i].len)
		if b.hdrs[i].hdr.Flags&unix.MSG_TRUNC != 0 {
			ms[i].N = 0
		}
		ms[i].Addr = addrPort(&b.names[i])
	}
	return b.n, nil
}

func (c *batchConn) writeBatch(conn *net.UDPConn, ms []Message) (sent int, firstErr error) {
	for i := range ms {
		if ms[i].Addr.Addr().Zone() != "" || !c.inet6 && !ms[i].Addr.Addr().Unmap().Is4() {
			// Leave zones, and the error for a wrong address, to net.
			return writeEach(conn, ms)
		}
	}
	b := writeBatches.Get().(*batch)
	defer writeBatches.Put(b)
	for len(ms) > 0 {
		chunk := ms[:min(len(ms), MaxBatch)]
		for i := range chunk {
			b.setBuf(i, chunk[i].Buf)
			b.hdrs[i].hdr.Namelen = c.putAddr(&b.names[i], chunk[i].Addr)
		}
		b.count = len(chunk)
		err := c.raw.Write(b.call)
		clear(b.iovs[:len(chunk)]) // do not keep the buffers alive
		if err != nil {
			return sent, err // the socket is closed
		}
		if b.errno != 0 {
			// The error is that of the first message. An error of a later
			// one ends the call early, without an error.
			if firstErr == nil {
				firstErr = os.NewSyscallError("sendmmsg", b.errno)
			}
			ms = ms[1:]
			continue
		}
		sent += b.n
		ms = ms[b.n:]
	}
	return sent, firstErr
}

// addrPort returns the address that the kernel stored in sa.
func addrPort(sa *unix.RawSockaddrInet6) netip.AddrPort {
	if sa.Family == unix.AF_INET {
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port(&sa4.Port))
	}
	ip := netip.AddrFrom16(sa.Addr).Unmap()
	if sa.Scope_id != 0 && ip.Is6() {
		ip = ip.WithZone(strconv.FormatUint(uint64(sa.Scope_id), 10))
	}
	return netip.AddrPortFrom(ip, port(&sa.Port))
}

// putAddr stores ap in sa in the form that the socket takes and returns its
// length.
func (c *batchConn) putAddr(sa *unix.RawSockaddrInet6, ap netip.AddrPort) uint32 {
	if c.inet6 {
		*sa = unix.RawSockaddrInet6{Family: unix.AF_INET6, Addr: ap.Addr().As16()}
		putPort(&sa.Port, ap.Port())
		return unix.SizeofSockaddrInet6
	}
	sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
	*sa4 = unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: ap.Addr().Unmap().As4()}
	putPort(&sa4.Port, ap.Port())
	return unix.SizeofSockaddrInet4
}

// The port in a socket address is in network byte order.

func port(p *uint16) uint16 {
	return binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(p))[:])
}

func putPort(p *uint16, port uint16) {
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(p))[:], port)
}
