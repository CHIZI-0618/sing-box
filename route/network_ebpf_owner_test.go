//go:build with_ebpf && (linux || android)

package route

import (
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func TestSelfBypassOwnerHandoff(t *testing.T) {
	m := new(NetworkManager)
	if m.EBPFLocalSocketAssign() {
		t.Fatal("socket assignment enabled before installation")
	}
	install := func() *commonEBPF.SelfBypass {
		b, err := commonEBPF.NewSelfBypass()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.Close() })
		if err = m.SetEBPFSelfBypass(b, true); err != nil {
			t.Fatal(err)
		}

		return b
	}
	a := install()
	if !m.ClaimEBPFSelfBypass(a) {
		t.Fatal("claim")
	}
	if err := m.SetEBPFSelfBypass(a, true); err != nil {
		t.Fatal(err)
	}
	if err := m.CloseUnclaimedEBPFSelfBypass(); err != nil || a.IsClosed() {
		t.Fatal("claimed owner closed", err)
	}
	m.ClearEBPFSelfBypass(a)
	if m.EBPFLocalSocketAssign() {
		t.Error("socket mode survived owner")
	}
	b := install()
	m.ClearEBPFSelfBypass(a)
	if m.EBPFSelfBypass() != b || !m.EBPFLocalSocketAssign() {
		t.Fatal("stale cleanup removed new owner")
	}
	if err := m.CloseUnclaimedEBPFSelfBypass(); err != nil || !b.IsClosed() || m.EBPFSelfBypass() != nil || m.EBPFLocalSocketAssign() {
		t.Fatal("unclaimed replacement retained", err)
	}
}
