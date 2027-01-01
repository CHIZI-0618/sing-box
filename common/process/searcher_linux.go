//go:build linux

package process

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const (
	pathProc = "/proc"

	processCandidatesPerUID = 32
	processScanAllUsers     = ^uint32(0)
)

var _ Searcher = (*linuxSearcher)(nil)

type linuxSearcher struct {
	logger          log.ContextLogger
	packageManager  tun.PackageManager
	diagConns       [4]*socketDiagConn
	euid            uint32
	crossUserAccess bool

	candidateAccess sync.Mutex
	candidates      map[uint32][]int

	scanAccess     sync.Mutex
	scanGeneration uint64
	currentScan    *processScan
}

type processScan struct {
	uid        uint32
	generation uint64
	done       chan struct{}
	owners     map[uint32][]int
	err        error
}

func NewSearcher(config Config) (Searcher, error) {
	searcher := &linuxSearcher{
		logger:          config.Logger,
		packageManager:  config.PackageManager,
		euid:            uint32(os.Geteuid()),
		crossUserAccess: hasCrossUserProcessAccess(),
		candidates:      make(map[uint32][]int),
	}
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			searcher.diagConns[socketDiagConnIndex(family, protocol)] = &socketDiagConn{
				family:   family,
				protocol: protocol,
				fd:       -1,
			}
		}
	}
	return searcher, nil
}

func hasCrossUserProcessAccess() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if unix.Capget(&header, &data[0]) != nil {
		return false
	}
	return data[0].Effective&(1<<unix.CAP_SYS_PTRACE) != 0
}

func (s *linuxSearcher) ResetCache() {
	s.candidateAccess.Lock()
	clear(s.candidates)
	s.candidateAccess.Unlock()
}

func (s *linuxSearcher) Close() error {
	var errs []error
	for _, conn := range s.diagConns {
		if conn == nil {
			continue
		}
		errs = append(errs, conn.Close())
	}
	return E.Errors(errs...)
}

func (s *linuxSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	if level >= FindLevelPath {
		processPaths, err := s.findProcessPaths(inode, uid)
		if err != nil {
			s.logger.DebugContext(ctx, "find process path: ", err)
		} else {
			processInfo.ProcessPaths = filterProcessPaths(processPaths)
		}
	}
	completePackageNames(processInfo, s.packageManager)
	return processInfo, nil
}

// Android applications are forked from zygote, so their executable is
// app_process and identifies no application.
func filterProcessPaths(processPaths []string) []string {
	if !C.IsAndroid {
		return processPaths
	}
	return common.Filter(processPaths, func(processPath string) bool {
		return !strings.HasPrefix(processPath, "/system/bin/app_process")
	})
}

func completePackageNames(info *adapter.ConnectionOwner, packageManager tun.PackageManager) {
	if packageManager == nil || info.UserId == -1 {
		return
	}
	appID := uint32(info.UserId) % 100000
	var packageNames []string
	if sharedPackage, loaded := packageManager.SharedPackageByID(appID); loaded {
		packageNames = append(packageNames, sharedPackage)
	}
	if packages, loaded := packageManager.PackagesByID(appID); loaded {
		packageNames = append(packageNames, packages...)
	}
	info.PackageNames = common.Uniq(packageNames)
}

func (s *linuxSearcher) resolveSocketByNetlink(network string, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, 0, err
	}
	conn := s.diagConns[socketDiagConnIndex(family, protocol)]
	if conn == nil {
		return 0, 0, E.New("missing socket diag connection for family=", family, " protocol=", protocol)
	}
	if destination.IsValid() && source.Addr().BitLen() == destination.Addr().BitLen() {
		inode, uid, err = conn.query(source, destination)
		if err == nil {
			return inode, uid, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return 0, 0, err
		}
	}
	return dumpSocketDiag(family, protocol, source, destination)
}

func (s *linuxSearcher) findProcessPaths(inode, uid uint32) ([]string, error) {
	if !s.crossUserAccess && uid != s.euid {
		return nil, E.New("missing CAP_SYS_PTRACE to inspect processes of uid ", uid)
	}
	processPaths := s.searchCandidates(inode, uid)
	if len(processPaths) > 0 {
		return processPaths, nil
	}
	// The socket keeps the uid it was created with, while /proc reflects the current uid
	// of the process, so a socket created before a privilege drop is only found by a scan
	// of all users. On Android, netd chowns the DNS sockets it opens on behalf of an app
	// to the app's uid, so only processes of the socket uid are accepted and scanned.
	scanUID := processScanAllUsers
	if C.IsAndroid {
		scanUID = uid
	}
	scan := s.scanProcesses(scanUID)
	if scan.err != nil {
		return nil, scan.err
	}
	var pids []int
	for _, pid := range scan.owners[inode] {
		exePath, err := readProcessExe(pid)
		if err != nil {
			continue
		}
		pids = append(pids, pid)
		if !slices.Contains(processPaths, exePath) {
			processPaths = append(processPaths, exePath)
		}
	}
	if len(processPaths) == 0 {
		return nil, E.New("process of uid(", uid, "), inode(", inode, ") not found")
	}
	s.updateCandidates(uid, pids, nil)
	return processPaths, nil
}

func (s *linuxSearcher) searchCandidates(inode, uid uint32) []string {
	s.candidateAccess.Lock()
	pids := slices.Clone(s.candidates[uid])
	s.candidateAccess.Unlock()
	if len(pids) == 0 {
		return nil
	}
	var (
		processPaths []string
		matched      []int
		stale        []int
		buffer       = make([]byte, syscall.PathMax)
	)
	for _, pid := range pids {
		var found bool
		err := scanProcessSockets(pid, buffer, func(candidate uint32) bool {
			found = candidate == inode
			return !found
		})
		if err != nil {
			stale = append(stale, pid)
			continue
		}
		if !found {
			continue
		}
		exePath, err := readProcessExe(pid)
		if err != nil {
			stale = append(stale, pid)
			continue
		}
		matched = append(matched, pid)
		if !slices.Contains(processPaths, exePath) {
			processPaths = append(processPaths, exePath)
		}
	}
	if len(matched) > 0 || len(stale) > 0 {
		s.updateCandidates(uid, matched, stale)
	}
	return processPaths
}

func (s *linuxSearcher) updateCandidates(uid uint32, promoted []int, removed []int) {
	s.candidateAccess.Lock()
	defer s.candidateAccess.Unlock()
	candidates := slices.Clone(promoted)
	for _, pid := range s.candidates[uid] {
		if len(candidates) >= processCandidatesPerUID {
			break
		}
		if !slices.Contains(promoted, pid) && !slices.Contains(removed, pid) {
			candidates = append(candidates, pid)
		}
	}
	if len(candidates) > processCandidatesPerUID {
		candidates = candidates[:processCandidatesPerUID]
	}
	if len(candidates) == 0 {
		delete(s.candidates, uid)
	} else {
		s.candidates[uid] = candidates
	}
}

func (s *linuxSearcher) scanProcesses(scanUID uint32) *processScan {
	s.scanAccess.Lock()
	minGeneration := s.scanGeneration + 1
	for s.currentScan != nil {
		scan := s.currentScan
		s.scanAccess.Unlock()
		<-scan.done
		if scan.uid == scanUID && scan.generation >= minGeneration {
			return scan
		}
		s.scanAccess.Lock()
	}
	s.scanGeneration++
	scan := &processScan{
		uid:        scanUID,
		generation: s.scanGeneration,
		done:       make(chan struct{}),
	}
	s.currentScan = scan
	s.scanAccess.Unlock()
	scan.owners, scan.err = s.buildSocketOwners(scanUID)
	s.scanAccess.Lock()
	s.currentScan = nil
	s.scanAccess.Unlock()
	close(scan.done)
	return scan
}

func (s *linuxSearcher) buildSocketOwners(scanUID uint32) (map[uint32][]int, error) {
	dir, err := os.Open(pathProc)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	buffer := make([]byte, syscall.PathMax)
	dirFD := int(dir.Fd())
	owners := make(map[uint32][]int)
	err = visitProcEntries(dirFD, func(name string) bool {
		pid, err := strconv.Atoi(name)
		if err != nil {
			return true
		}
		var stat unix.Stat_t
		if unix.Fstatat(dirFD, name, &stat, 0) != nil {
			return true
		}
		if scanUID != processScanAllUsers && stat.Uid != scanUID {
			return true
		}
		if !s.crossUserAccess && stat.Uid != s.euid {
			return true
		}
		_ = scanProcessSockets(pid, buffer, func(inode uint32) bool {
			inodeOwners := owners[inode]
			if len(inodeOwners) == 0 || inodeOwners[len(inodeOwners)-1] != pid {
				owners[inode] = append(inodeOwners, pid)
			}
			return true
		})
		return true
	})
	if err != nil {
		return nil, err
	}
	return owners, nil
}

// Stream procfs entries in bounded chunks. Candidate searches can
// stop before parsing the rest of a large descriptor table.
func visitProcEntries(fd int, visit func(string) bool) error {
	var entries [4096]byte
	var names [32]string
	for {
		n, err := unix.ReadDirent(fd, entries[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return err
		}
		for remaining := entries[:n]; len(remaining) > 0; {
			consumed, _, batch := unix.ParseDirent(remaining, len(names), names[:0])
			if consumed == 0 {
				return unix.EIO
			}
			remaining = remaining[consumed:]
			for _, name := range batch {
				if !visit(name) {
					return nil
				}
			}
		}
	}
}

// Keep the directory open so each readlinkat uses the same procfs entry.
// Returning false stops this PID only. Other PIDs may share the socket.
func scanProcessSockets(pid int, buffer []byte, visit func(uint32) bool) error {
	dir, err := os.Open(filepath.Join(pathProc, strconv.Itoa(pid), "fd"))
	if err != nil {
		return err
	}
	defer dir.Close()
	dirFD := int(dir.Fd())
	return visitProcEntries(dirFD, func(fd string) bool {
		n, err := unix.Readlinkat(dirFD, fd, buffer)
		if err != nil {
			return true
		}
		inode, ok := parseSocketInode(buffer[:n])
		return !ok || visit(inode)
	})
}

func readProcessExe(pid int) (string, error) {
	exePath, err := os.Readlink(filepath.Join(pathProc, strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(exePath, " (deleted)"), nil
}

func readDirNames(path string) ([]string, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Readdirnames(-1)
}

func parseSocketInode(link []byte) (uint32, bool) {
	const socketPrefix = "socket:["
	if len(link) <= len(socketPrefix) || string(link[:len(socketPrefix)]) != socketPrefix || link[len(link)-1] != ']' {
		return 0, false
	}
	var inode uint64
	for _, char := range link[len(socketPrefix) : len(link)-1] {
		if char < '0' || char > '9' {
			return 0, false
		}
		inode = inode*10 + uint64(char-'0')
		if inode > uint64(^uint32(0)) {
			return 0, false
		}
	}
	return uint32(inode), true
}
