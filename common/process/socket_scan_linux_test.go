//go:build linux

package process

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func openProcessSocket(t testing.TB) uint32 {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil {
		t.Fatal(err)
	}
	return uint32(stat.Ino)
}

func BenchmarkProcessCandidates(b *testing.B) {
	first := openProcessSocket(b)
	for range 126 {
		openProcessSocket(b)
	}
	last := openProcessSocket(b)
	for _, tc := range []struct {
		name  string
		inode uint32
	}{{"first", first}, {"last", last}, {"miss", 0}} {
		b.Run(tc.name, func(b *testing.B) {
			s := &linuxSearcher{candidates: map[uint32][]int{0: {os.Getpid()}}}
			b.ReportAllocs()
			for b.Loop() {
				if got := s.searchCandidates(tc.inode, 0); (len(got) > 0) != (tc.inode != 0) {
					b.Fatal(got)
				}
			}
		})
	}
}

func TestProcessSocketScan(t *testing.T) {
	inode := openProcessSocket(t)
	pid := os.Getpid()
	s := &linuxSearcher{candidates: map[uint32][]int{0: {-1, pid}}}
	if paths := s.searchCandidates(inode, 0); len(paths) != 1 {
		t.Fatal(paths)
	}
	if pids := s.candidates[0]; len(pids) != 1 || pids[0] != pid {
		t.Fatal(pids)
	}
	if paths := s.searchCandidates(0, 0); len(paths) != 0 {
		t.Fatal(paths)
	}
}

func TestProcessSocketScanBatches(t *testing.T) {
	// Span both the name batches and multiple getdents buffers.
	first := openProcessSocket(t)
	for range 192 {
		openProcessSocket(t)
	}
	last := openProcessSocket(t)
	s := linuxSearcher{euid: uint32(os.Geteuid()), candidates: map[uint32][]int{uint32(os.Geteuid()): {os.Getpid()}}}
	if paths := s.searchCandidates(last, s.euid); len(paths) != 1 {
		t.Fatal(paths)
	}
	if paths := s.searchCandidates(0, s.euid); len(paths) != 0 {
		t.Fatal(paths)
	}
	owners, err := s.buildSocketOwners(s.euid)
	if err != nil {
		t.Fatal(err)
	}
	for _, inode := range []uint32{first, last} {
		if pids := owners[inode]; len(pids) != 1 || pids[0] != os.Getpid() {
			t.Fatalf("inode %d: %v", inode, pids)
		}
	}
}

func TestVisitProcEntriesStopsOnRequest(t *testing.T) {
	if err := visitProcEntries(-1, func(string) bool { return true }); err != unix.EBADF {
		t.Fatal(err)
	}
	dir, err := os.Open("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	visits := 0
	err = visitProcEntries(int(dir.Fd()), func(string) bool { visits++; return false })
	if err != nil || visits != 1 {
		t.Fatal(visits, err)
	}
}
