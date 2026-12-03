//go:build windows

package localapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// pipeRejectRemoteClients (PIPE_REJECT_REMOTE_CLIENTS = 0x00000008) instructs the
	// Windows kernel to reject remote SMB/RPC pipe connections unconditionally.
	pipeRejectRemoteClients = 0x00000008

	// localPipeSDDL grants full access to LocalSystem (SY), Administrators (BA), and
	// Creator Owner (CO), and read/write IPC access to locally Authenticated Users (AU),
	// while blocking anonymous, guest, and untrusted callers.
	localPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;CO)(A;;GRGW;;;AU)"

	pipeBufferSize = 64 * 1024
)

// DefaultIPCAddr returns the default kernel IPC endpoint URI on Windows.
func DefaultIPCAddr() string {
	return "pipe://" + DefaultWindowsPipe
}

// DefaultIPCDialCandidates returns ordered kernel IPC endpoints to probe when no explicit URL is set.
func DefaultIPCDialCandidates() []string {
	return []string{DefaultIPCAddr()}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func newPipeSecurityAttributes() (*windows.SecurityAttributes, *windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.SecurityDescriptorFromString(localPipeSDDL)
	if err != nil {
		return nil, nil, err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	return sa, sd, nil
}

func createServerPipeInstance(pipePath string, first bool) (windows.Handle, error) {
	name16, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		return windows.InvalidHandle, err
	}
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		openMode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | pipeRejectRemoteClients)

	sa, sd, sdErr := newPipeSecurityAttributes()
	if sdErr != nil {
		sa = nil
	}

	h, err := windows.CreateNamedPipe(
		name16,
		openMode,
		pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES,
		pipeBufferSize,
		pipeBufferSize,
		0,
		sa,
	)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(sa)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("create named pipe %s: %w", pipePath, err)
	}
	return h, nil
}

// ListenIPC binds a Windows Named Pipe listener with local-user DACL isolation.
func ListenIPC(addr string) (net.Listener, string, error) {
	target := DefaultWindowsPipe
	if addr != "" {
		kind, parsed := ParseEndpoint(addr)
		if kind != "pipe" {
			return nil, "", fmt.Errorf("unsupported Windows IPC endpoint %q", addr)
		}
		target = parsed
	}
	firstHandle, err := createServerPipeInstance(target, true)
	if err != nil {
		return nil, "", err
	}
	closeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(firstHandle)
		return nil, "", err
	}
	ln := &winPipeListener{
		path:       target,
		nextHandle: firstHandle,
		closeEvent: closeEvent,
	}
	return ln, FormatIPCEndpoint("pipe", target), nil
}

type winPipeListener struct {
	path       string
	mu         sync.Mutex
	acceptMu   sync.Mutex
	nextHandle windows.Handle
	closeEvent windows.Handle
	closed     bool
}

func (l *winPipeListener) Addr() net.Addr {
	return pipeAddr(l.path)
}

func (l *winPipeListener) Accept() (net.Conn, error) {
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()

	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	h := l.nextHandle
	if h == windows.InvalidHandle {
		var err error
		h, err = createServerPipeInstance(l.path, false)
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.nextHandle = h
	}
	l.mu.Unlock()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	err = windows.ConnectNamedPipe(h, &ov)
	switch err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		// Client already connected before ConnectNamedPipe returned.
	case windows.ERROR_IO_PENDING:
		events := []windows.Handle{ev, l.closeEvent}
		waitRes, waitErr := windows.WaitForMultipleObjects(events, false, windows.INFINITE)
		if waitErr != nil {
			_ = windows.CancelIoEx(h, &ov)
			_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
			return nil, waitErr
		}
		if waitRes == windows.WAIT_OBJECT_0+1 {
			_ = windows.CancelIoEx(h, &ov)
			_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
			return nil, net.ErrClosed
		}
		var transferred uint32
		if resErr := windows.GetOverlappedResult(h, &ov, &transferred, false); resErr != nil && !errors.Is(resErr, windows.ERROR_PIPE_CONNECTED) {
			l.mu.Lock()
			l.nextHandle = windows.InvalidHandle
			l.mu.Unlock()
			_ = windows.CloseHandle(h)
			return nil, resErr
		}
	default:
		l.mu.Lock()
		l.nextHandle = windows.InvalidHandle
		l.mu.Unlock()
		_ = windows.CloseHandle(h)
		return nil, err
	}

	// Pre-create the next pipe instance immediately so concurrent clients never hit FILE_NOT_FOUND.
	l.mu.Lock()
	if l.closed {
		l.nextHandle = windows.InvalidHandle
		l.mu.Unlock()
		_ = windows.CloseHandle(h)
		return nil, net.ErrClosed
	}
	standby, standbyErr := createServerPipeInstance(l.path, false)
	if standbyErr == nil {
		l.nextHandle = standby
	} else {
		l.nextHandle = windows.InvalidHandle
	}
	l.mu.Unlock()

	return newWinPipeConn(h, l.path)
}

func (l *winPipeListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	h := l.nextHandle
	l.nextHandle = windows.InvalidHandle
	_ = windows.SetEvent(l.closeEvent)
	l.mu.Unlock()

	if h != windows.InvalidHandle {
		_ = windows.CancelIoEx(h, nil)
	}
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()
	if h != windows.InvalidHandle {
		_ = windows.CloseHandle(h)
	}
	_ = windows.CloseHandle(l.closeEvent)
	return nil
}

// DialIPC connects to a local Windows Named Pipe endpoint with SQOS impersonation protection.
func DialIPC(ctx context.Context, addr string) (net.Conn, error) {
	kind, target := ParseEndpoint(addr)
	if kind != "pipe" {
		return nil, fmt.Errorf("expected Windows pipe endpoint, got %q", addr)
	}
	name16, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	flags := uint32(windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(
			name16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			flags,
			0,
		)
		if err == nil {
			return newWinPipeConn(h, target)
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, err
		}
		waitNamedPipe(name16, 50)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

var (
	modkernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipe = modkernel32.NewProc("WaitNamedPipeW")
)

func waitNamedPipe(name16 *uint16, timeoutMs uint32) {
	_, _, _ = procWaitNamedPipe.Call(uintptr(unsafe.Pointer(name16)), uintptr(timeoutMs))
}

type winPipeConn struct {
	path          string
	mu            sync.Mutex
	ioWg          sync.WaitGroup
	handle        windows.Handle
	closeEvent    windows.Handle
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
}

func newWinPipeConn(h windows.Handle, path string) (*winPipeConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &winPipeConn{
		path:       path,
		handle:     h,
		closeEvent: closeEv,
	}, nil
}

func (c *winPipeConn) LocalAddr() net.Addr  { return pipeAddr(c.path) }
func (c *winPipeConn) RemoteAddr() net.Addr { return pipeAddr(c.path) }

func (c *winPipeConn) beginIO(write bool) (windows.Handle, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return windows.InvalidHandle, time.Time{}, net.ErrClosed
	}
	dl := c.readDeadline
	if write {
		dl = c.writeDeadline
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return windows.InvalidHandle, time.Time{}, os.ErrDeadlineExceeded
	}
	c.ioWg.Add(1)
	return c.handle, dl, nil
}

func (c *winPipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, dl, err := c.beginIO(false)
	if err != nil {
		return 0, err
	}
	defer c.ioWg.Done()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.ReadFile(h, b, &n, &ov)
	return c.finishOverlapped(h, &ov, ev, n, err, dl)
}

func (c *winPipeConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h, dl, err := c.beginIO(true)
	if err != nil {
		return 0, err
	}
	defer c.ioWg.Done()

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.WriteFile(h, b, &n, &ov)
	return c.finishOverlapped(h, &ov, ev, n, err, dl)
}

func (c *winPipeConn) finishOverlapped(h windows.Handle, ov *windows.Overlapped, ev windows.Handle, immediate uint32, opErr error, dl time.Time) (int, error) {
	if opErr == nil {
		return int(immediate), nil
	}
	if !errors.Is(opErr, windows.ERROR_IO_PENDING) {
		return int(immediate), mapPipeError(opErr)
	}

	timeoutMillis := uint32(windows.INFINITE)
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			_ = windows.CancelIoEx(h, ov)
			_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
			return 0, os.ErrDeadlineExceeded
		}
		ms := rem.Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		if ms < int64(windows.INFINITE) {
			timeoutMillis = uint32(ms)
		}
	}

	events := []windows.Handle{ev, c.closeEvent}
	waitRes, waitErr := windows.WaitForMultipleObjects(events, false, timeoutMillis)
	if waitErr != nil {
		_ = windows.CancelIoEx(h, ov)
		_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
		if errors.Is(waitErr, syscallTimeoutErr()) {
			return 0, os.ErrDeadlineExceeded
		}
		return 0, waitErr
	}
	if waitRes == windows.WAIT_OBJECT_0+1 {
		_ = windows.CancelIoEx(h, ov)
		_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
		return 0, net.ErrClosed
	}

	var transferred uint32
	resErr := windows.GetOverlappedResult(h, ov, &transferred, false)
	if resErr != nil {
		return int(transferred), mapPipeError(resErr)
	}
	return int(transferred), nil
}

func syscallTimeoutErr() error {
	return windows.Errno(windows.WAIT_TIMEOUT)
}

func mapPipeError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, windows.ERROR_BROKEN_PIPE),
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED),
		errors.Is(err, windows.ERROR_HANDLE_EOF):
		return io.EOF
	case errors.Is(err, windows.ERROR_OPERATION_ABORTED):
		return net.ErrClosed
	default:
		return err
	}
}

func (c *winPipeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *winPipeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *winPipeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *winPipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	h := c.handle
	_ = windows.SetEvent(c.closeEvent)
	c.mu.Unlock()

	_ = windows.CancelIoEx(h, nil)
	c.ioWg.Wait()
	_ = windows.CloseHandle(h)
	_ = windows.CloseHandle(c.closeEvent)
	return nil
}
