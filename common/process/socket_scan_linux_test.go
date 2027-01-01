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
