//go:build android

/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
import "C"

import (
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

type AndroidLogger struct {
	level C.int
	tag   *C.char
}

func cstring(s string) *C.char {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		b := [1]C.char{}
		return &b[0]
	}
	return (*C.char)(unsafe.Pointer(b))
}

func (l AndroidLogger) Printf(format string, args ...interface{}) {
	C.__android_log_write(l.level, l.tag, cstring(fmt.Sprintf(format, args...)))
}

type UAPISession struct {
	mu          sync.Mutex
	closed      bool
	connections map[net.Conn]struct{}
	handlers    sync.WaitGroup
	serveDone   chan struct{}
}

func newUAPISession() *UAPISession {
	return &UAPISession{
		connections: make(map[net.Conn]struct{}),
		serveDone:   make(chan struct{}),
	}
}

// serve owns every accepted connection until its IpcHandle goroutine exits.
// Registration and shutdown share mu so Close cannot miss a connection
// accepted concurrently with listener shutdown.
func (s *UAPISession) serve(listener net.Listener, dev *device.Device) {
	defer close(s.serveDone)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.connections[conn] = struct{}{}
		s.handlers.Add(1)
		s.mu.Unlock()

		go func(conn net.Conn) {
			defer s.handlers.Done()
			defer func() {
				s.mu.Lock()
				delete(s.connections, conn)
				s.mu.Unlock()
			}()
			dev.IpcHandle(conn)
		}(conn)
	}
}

// close prevents new handlers, closes all active sockets to unblock reads and
// writes inside IpcHandle, and waits until every handler has exited.
func (s *UAPISession) close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for conn := range s.connections {
			_ = conn.Close()
		}
	}
	s.mu.Unlock()
	// The listener is closed before close() is called. Wait for the accept
	// loop too, so a connection accepted just before shutdown cannot outlive
	// this session's teardown.
	<-s.serveDone
	s.handlers.Wait()
}

type TunnelHandle struct {
	device      *device.Device
	uapi        net.Listener
	uapiFile    *os.File
	uapiSession *UAPISession
}

var (
	tunnelHandlesMu sync.RWMutex
	tunnelHandles   map[int32]TunnelHandle
)

func init() {
	tunnelHandles = make(map[int32]TunnelHandle)
	signals := make(chan os.Signal)
	signal.Notify(signals, unix.SIGUSR2)
	go func() {
		buf := make([]byte, os.Getpagesize())
		for {
			select {
			case <-signals:
				n := runtime.Stack(buf, true)
				if n == len(buf) {
					n--
				}
				buf[n] = 0
				C.__android_log_write(C.ANDROID_LOG_ERROR, cstring("AmneziaWG/Stacktrace"), (*C.char)(unsafe.Pointer(&buf[0])))
			}
		}
	}()
}

//export awgTurnOn
func awgTurnOn(interfaceName string, tunFd int32, settings string) int32 {
	tag := cstring("AmneziaWG/" + interfaceName)
	logger := &device.Logger{
		Verbosef: AndroidLogger{level: C.ANDROID_LOG_DEBUG, tag: tag}.Printf,
		Errorf:   AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: tag}.Printf,
	}

	if tunFd < 0 {
		logger.Errorf("Invalid TUN file descriptor: %d", tunFd)
		return -1
	}
	// The currently pinned Go revision does not close fd when its initial
	// SetNonblock call fails. Preflight it here so that failure cannot leak the
	// detached Android descriptor before the Go code wraps it in os.File.
	if err := unix.SetNonblock(int(tunFd), true); err != nil {
		_ = unix.Close(int(tunFd))
		logger.Errorf("SetNonblock(TUN fd): %v", err)
		return -1
	}
	tun, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		// After the preflight succeeds, the pinned implementation wraps fd in
		// os.File before its remaining initialization steps; that wrapper owns
		// cleanup if a later initialization step fails.
		logger.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return -1
	}

	logger.Verbosef("Attaching to interface %v", name)
	device := device.NewDevice(tun, conn.NewStdNetBind(), logger)

	err = device.IpcSet(settings)
	if err != nil {
		// NewDevice starts its worker goroutines before the UAPI config is applied.
		// Close the device, not only its TUN, so all queues and workers are stopped.
		device.Close()
		logger.Errorf("IpcSet: %v", err)
		return -1
	}
	device.DisableSomeRoamingForBrokenMobileSemantics()

	var uapi net.Listener
	var uapiFile *os.File
	var uapiSession *UAPISession

	uapiFile, err = ipc.UAPIOpen(name)
	if err != nil {
		logger.Errorf("UAPIOpen: %v", err)
	} else {
		// Android owns this UAPI socket's lifetime. A plain FileListener
		// avoids the separate inotify watcher used by ipc.UAPIListen; closing
		// this listener reliably unblocks the session's Accept loop.
		uapi, err = net.FileListener(uapiFile)
		if err != nil {
			_ = uapiFile.Close()
			uapiFile = nil
			logger.Errorf("UAPI FileListener: %v", err)
		} else {
			if unixListener, ok := uapi.(*net.UnixListener); ok {
				unixListener.SetUnlinkOnClose(true)
			}
			uapiSession = newUAPISession()
			go uapiSession.serve(uapi, device)
		}
	}

	err = device.PrepareUp()
	if err != nil {
		logger.Errorf("Unable to prepare device: %v", err)
		if uapi != nil {
			_ = uapi.Close()
		}
		if uapiSession != nil {
			uapiSession.close()
		}
		if uapiFile != nil {
			_ = uapiFile.Close()
		}
		device.Close()
		return -1
	}
	logger.Verbosef("Device started")

	tunnelHandlesMu.Lock()
	defer tunnelHandlesMu.Unlock()
	var i int32
	for i = 0; i < math.MaxInt32; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			break
		}
	}
	if i == math.MaxInt32 {
		logger.Errorf("Unable to find empty handle")
		if uapi != nil {
			_ = uapi.Close()
		}
		if uapiSession != nil {
			uapiSession.close()
		}
		if uapiFile != nil {
			_ = uapiFile.Close()
		}
		device.Close()
		return -1
	}
	tunnelHandles[i] = TunnelHandle{
		device:      device,
		uapi:        uapi,
		uapiFile:    uapiFile,
		uapiSession: uapiSession,
	}
	return i
}

//export awgFinishUp
func awgFinishUp(tunnelHandle int32) int32 {
	tunnelHandlesMu.RLock()
	defer tunnelHandlesMu.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -2
	}
	if err := handle.device.FinishUp(); err != nil {
		return -1
	}
	return 0
}

//export awgTurnOff
func awgTurnOff(tunnelHandle int32) {
	tunnelHandlesMu.Lock()
	handle, ok := tunnelHandles[tunnelHandle]
	if ok {
		delete(tunnelHandles, tunnelHandle)
	}
	tunnelHandlesMu.Unlock()
	if !ok {
		return
	}
	if handle.uapi != nil {
		_ = handle.uapi.Close()
	}
	if handle.uapiSession != nil {
		handle.uapiSession.close()
	}
	if handle.uapiFile != nil {
		_ = handle.uapiFile.Close()
	}
	handle.device.Close()
}

//export awgGetSocketV4
func awgGetSocketV4(tunnelHandle int32) int32 {
	tunnelHandlesMu.RLock()
	defer tunnelHandlesMu.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -2
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -2
	}
	fd, err := bind.PeekLookAtSocketFd4()
	if err != nil {
		return -2
	}
	return int32(fd)
}

//export awgGetSocketV6
func awgGetSocketV6(tunnelHandle int32) int32 {
	tunnelHandlesMu.RLock()
	defer tunnelHandlesMu.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -2
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -2
	}
	fd, err := bind.PeekLookAtSocketFd6()
	if err != nil {
		return -2
	}
	return int32(fd)
}

//export awgGetConfig
func awgGetConfig(tunnelHandle int32) *C.char {
	tunnelHandlesMu.RLock()
	defer tunnelHandlesMu.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	settings, err := handle.device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export awgVersion
func awgVersion() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

func main() {}
