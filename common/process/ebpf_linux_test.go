//go:build with_ebpf && linux

package process

import (
	"os"
	"strings"
	"testing"
)

func TestFindProcessInfoByPID(t *testing.T) {
	processInfo, err := FindProcessInfoByPID(uint32(os.Getpid()), uint32(os.Getuid()), nil, FindLevelPath)
	if err != nil {
		t.Fatal(err)
	}
	if processInfo.ProcessID != uint32(os.Getpid()) || processInfo.UserId != int32(os.Getuid()) {
		t.Fatalf("unexpected process identity: %+v", processInfo)
	}
	if len(processInfo.ProcessPaths) == 0 || processInfo.ProcessPaths[0] == "" {
		t.Fatal("missing process path")
	}
	if strings.HasSuffix(processInfo.ProcessPaths[0], " (deleted)") {
		t.Fatalf("unexpected deleted suffix in process path: %q", processInfo.ProcessPaths[0])
	}
}

func TestMissingProcessRetainsOwner(t *testing.T) {
	info, err := FindProcessInfoByPID(0, uint32(os.Getuid()), nil, FindLevelPath)
	if err == nil || info.ProcessID != 0 || info.UserId != int32(os.Getuid()) || len(info.ProcessPaths) != 0 {
		t.Fatalf("missing process: owner=%+v err=%v", info, err)
	}
}

// Track the number of full procfs scans as well as lookup time. The
// candidate case must find the socket again without another global scan.
func BenchmarkProcessPathResolution(b *testing.B) {
	inode := openProcessSocket(b)
	uid := uint32(os.Geteuid())
	for _, name := range []string{"candidate", "cold"} {
		b.Run(name, func(b *testing.B) {
			s := &linuxSearcher{euid: uid, candidates: make(map[uint32][]int)}
			if _, err := s.findProcessPaths(inode, uid); err != nil {
				b.Fatal(err)
			}
			before := s.scanGeneration
			b.ReportAllocs()
			for b.Loop() {
				if name == "cold" {
					s.ResetCache()
				}
				if _, err := s.findProcessPaths(inode, uid); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(s.scanGeneration-before)/float64(b.N), "scans/op")
		})
	}
}

func TestProcessPathScanBoundaries(t *testing.T) {
	uid := uint32(os.Geteuid())
	s := &linuxSearcher{euid: uid, candidates: make(map[uint32][]int)}
	first := openProcessSocket(t)
	if _, err := s.findProcessPaths(first, uid+1); err == nil || s.scanGeneration != 0 {
		t.Fatalf("unauthorized search: scans=%d err=%v", s.scanGeneration, err)
	}
	if _, err := s.findProcessPaths(first, uid); err != nil || s.scanGeneration != 1 {
		t.Fatalf("cold search: scans=%d err=%v", s.scanGeneration, err)
	}
	second := openProcessSocket(t)
	if _, err := s.findProcessPaths(second, uid); err != nil || s.scanGeneration != 1 {
		t.Fatalf("new socket of known process: scans=%d err=%v", s.scanGeneration, err)
	}
}
