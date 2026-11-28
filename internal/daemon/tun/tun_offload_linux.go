//go:build linux

package tun

import (
	"io"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	cIFFVnetHdr      = 0x4000
	cTUNSETOFFLOAD   = 0x400454d0
	cTUNSETVNETHDRSZ = 0x400454d8
	cTUNFCSUM        = 0x01
	cTUNFTSO4        = 0x02
	cTUNFTSO6        = 0x04
)

type linuxTUNOffload struct {
	file    *os.File
	raw     syscall.RawConn
	rawBuf  []byte
	gso     virtioGSOReader
	readErr error
	writeMu sync.Mutex
	iovecs  [maxGROVecs]unix.Iovec
}

func createLinuxOffloadedTUN(ifName string, mtu int) (*linuxTUN, error) {
	fd, err := syscall.Open("/dev/net/tun", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}

	var req ifReq
	copy(req.Name[:15], ifName)
	req.Flags = cIFFTUN | cIFFNOPI | cIFFVnetHdr
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(cTUNSETIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, errno
	}
	hdrSize := int32(virtioNetHdrLen)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(cTUNSETVNETHDRSZ), uintptr(unsafe.Pointer(&hdrSize))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, errno
	}
	offloads := uintptr(cTUNFCSUM | cTUNFTSO4 | cTUNFTSO6)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(cTUNSETOFFLOAD), offloads); errno != 0 {
		_ = syscall.Close(fd)
		return nil, errno
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	off := &linuxTUNOffload{
		file:   file,
		raw:    raw,
		rawBuf: make([]byte, virtioNetHdrLen+65535),
	}
	off.gso.done = true
	return &linuxTUN{
		name:    cString(req.Name[:]),
		mtu:     mtu,
		file:    file,
		raw:     raw,
		offload: off,
	}, nil
}

func (o *linuxTUNOffload) readPacket(dst []byte, block bool) (int, error) {
	for {
		if o.gso.hasMore() {
			n, err := o.gso.next(dst)
			if err != nil {
				continue
			}
			return n, nil
		}
		if err := o.readErr; err != nil {
			o.readErr = nil
			return 0, err
		}
		var n int
		var err error
		if block {
			n, err = o.file.Read(o.rawBuf)
		} else {
			n, err = o.tryReadRaw()
			if n == 0 && err == nil {
				return 0, nil
			}
		}
		if n == 0 {
			return 0, err
		}
		if splitErr := o.gso.reset(o.rawBuf[:n]); splitErr != nil {
			if err != nil {
				return 0, err
			}
			continue
		}
		o.readErr = err
	}
}

func (o *linuxTUNOffload) tryReadRaw() (int, error) {
	var n int
	var readErr error
	err := o.raw.Control(func(fd uintptr) {
		for {
			n, readErr = unix.Read(int(fd), o.rawBuf)
			if readErr != unix.EINTR {
				break
			}
		}
	})
	switch {
	case err != nil:
		return 0, err
	case readErr == unix.EAGAIN:
		return 0, nil
	case readErr != nil:
		return 0, readErr
	case n == 0:
		return 0, io.EOF
	default:
		return n, nil
	}
}

var linuxTUNSingleWriteBufs = sync.Pool{
	New: func() any { return new([virtioNetHdrLen + 65535]byte) },
}

func (o *linuxTUNOffload) writePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	if len(pkt) > 65535 {
		return io.ErrShortBuffer
	}
	buf := linuxTUNSingleWriteBufs.Get().(*[virtioNetHdrLen + 65535]byte)
	defer linuxTUNSingleWriteBufs.Put(buf)
	frame := buf[:virtioNetHdrLen+len(pkt)]
	encodeVirtioNetHdr(frame[:virtioNetHdrLen], virtioNetHdr{gsoType: virtioNetHdrGSONone})
	copy(frame[virtioNetHdrLen:], pkt)
	_, err := o.file.Write(frame)
	return err
}

func (o *linuxTUNOffload) writePacketBatch(packets [][]byte, offset int) error {
	if len(packets) == 0 {
		return nil
	}
	return coalesceVirtioGROVec(packets, offset, o.writeVec)
}

func (o *linuxTUNOffload) writeVec(vecs [][]byte) error {
	if len(vecs) == 1 {
		_, err := o.file.Write(vecs[0])
		return err
	}
	o.writeMu.Lock()
	defer o.writeMu.Unlock()
	if len(vecs) > len(o.iovecs) {
		vecs = vecs[:len(o.iovecs)]
	}
	n := 0
	for _, v := range vecs {
		if len(v) == 0 {
			continue
		}
		o.iovecs[n].Base = &v[0]
		o.iovecs[n].SetLen(len(v))
		n++
	}
	if n == 0 {
		return nil
	}
	var writeErr error
	err := o.raw.Write(func(fd uintptr) bool {
		for {
			_, _, errno := unix.Syscall(unix.SYS_WRITEV, fd, uintptr(unsafe.Pointer(&o.iovecs[0])), uintptr(n))
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN {
				return false
			}
			if errno != 0 {
				writeErr = errno
			}
			return true
		}
	})
	if err != nil {
		return err
	}
	return writeErr
}
