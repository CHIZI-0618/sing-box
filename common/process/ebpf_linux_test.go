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
