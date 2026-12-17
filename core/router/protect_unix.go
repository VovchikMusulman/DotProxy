package router

import (
	"net"
	"os"
	"sync"
	"syscall"
)

// ProtectServer listens on a filesystem AF_UNIX SOCK_STREAM socket (used by ByeDPI `-P`),
// receives outbound socket file descriptors via SCM_RIGHTS, calls VpnService.protect(fd),
// closes the duplicated local fd, and replies with 1 byte.
type ProtectServer struct {
	path      string
	listener  *net.UnixListener
	protector Protector
	wg        sync.WaitGroup
}

func StartProtectServer(path string, protector Protector) (*ProtectServer, error) {
	_ = os.Remove(path)
	addr, err := net.ResolveUnixAddr("unix", path)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0600)

	srv := &ProtectServer{
		path:      path,
		listener:  ln,
		protector: protector,
	}
	srv.wg.Add(1)
	go srv.acceptLoop()
	return srv, nil
}

func (s *ProtectServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *ProtectServer) handleConn(conn *net.UnixConn) {
	defer conn.Close()

	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil || oobn <= 0 {
		return
	}

	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return
	}

	ok := true
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if s.protector != nil && !s.protector.Protect(int32(fd)) {
				ok = false
			}
			_ = syscall.Close(fd)
		}
	}

	if ok {
		_, _ = conn.Write([]byte{1})
	} else {
		_, _ = conn.Write([]byte{0})
	}
}

func (s *ProtectServer) Close() {
	if s == nil {
		return
	}
	_ = s.listener.Close()
	_ = os.Remove(s.path)
	s.wg.Wait()
}
