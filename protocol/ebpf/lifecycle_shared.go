//go:build with_ebpf && (linux || android)

package ebpf

import (
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type sharedOwner struct {
	sharedRewrite       *sharedRewrite
	sharedRewriteAccess sync.RWMutex
}

func (i *sharedOwner) sharedRewriteInstance() *sharedRewrite {
	i.sharedRewriteAccess.RLock()
	defer i.sharedRewriteAccess.RUnlock()
	return i.sharedRewrite
}

func (i *sharedOwner) setSharedRewrite(shared *sharedRewrite) {
	i.sharedRewriteAccess.Lock()
	i.sharedRewrite = shared
	i.sharedRewriteAccess.Unlock()
}

func (i *sharedOwner) takeSharedRewrite() *sharedRewrite {
	i.sharedRewriteAccess.Lock()
	shared := i.sharedRewrite
	i.sharedRewrite = nil
	i.sharedRewriteAccess.Unlock()
	return shared
}

func (i *sharedOwner) closeSharedRewriteOwner() error {
	shared := i.takeSharedRewrite()
	if shared == nil {
		return nil
	}
	closeErr := shared.Close()
	if !shared.IsClosed() {
		i.setSharedRewrite(shared)
		if closeErr == nil {
			closeErr = E.New("shared packet-rewrite runtime remained open after close")
		}
	}
	return closeErr
}
