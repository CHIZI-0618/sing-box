//go:build linux

package process

import (
	"slices"
	"testing"

	C "github.com/sagernet/sing-box/constant"
)

func TestFilterProcessPaths(t *testing.T) {
	input := []string{
		"/system/bin/app_process",
		"/system/bin/app_process64",
		"/usr/bin/curl",
	}
	got := filterProcessPaths(input)
	if C.IsAndroid {
		want := []string{"/usr/bin/curl"}
		if !slices.Equal(got, want) {
			t.Fatalf("filterProcessPaths on Android = %v, want %v", got, want)
		}
		return
	}
	if !slices.Equal(got, input) {
		t.Fatalf("filterProcessPaths on Linux = %v, want %v", got, input)
	}
}
